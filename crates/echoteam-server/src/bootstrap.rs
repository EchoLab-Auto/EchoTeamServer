//! 首次启动的种子数据与示例 Agent 令牌。
//!
//! 三件容易做错的事：
//!
//! - **密钥只生成一次**：`token_secret` 为空时生成并写回配置文件，否则每次
//!   重启都会让已发出的登录令牌全部失效；
//! - **Agent 令牌只在创建时可见**：库里只存 sha256，明文写进
//!   `data/agent-token.txt`（0600）供示例 Agent 读取；
//! - **多工作区**：首次启动建一个默认工作区，但 `bootstrap` 逻辑必须能被
//!   "再建一个工作区"复用，而不是写死在启动路径里。

use std::path::Path;

use echoteam_domain::id::{mint, now_millis};
use echoteam_domain::model::{
    AgentCapabilities, AgentCredential, AgentProfile, AgentTool, Member, Role, Workspace,
};
use echoteam_domain::Store;
use sha2::{Digest, Sha256};

use crate::config::Config;

/// Agent 令牌的存储形状（只存摘要）。
pub fn token_hash(token: &str) -> String {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    hex::encode(h.finalize())
}

/// 示例 Agent 的用户名。
pub const DEMO_AGENT_USERNAME: &str = "echo";

/// 初始化结果（供 main 打印启动提示）。
#[derive(Debug, Default)]
pub struct BootstrapReport {
    pub created_workspace: bool,
    pub created_admin: bool,
    /// 本次新建/轮换的 Agent 明文令牌（仅用于写文件与日志）。
    pub demo_agent_token: Option<String>,
    pub demo_agent_created: bool,
}

/// 保证库里有：至少一个工作区 + 初始管理员 + 公开频道 +（可选）示例 Agent。
pub fn bootstrap(store: &Store, config: &Config) -> anyhow::Result<BootstrapReport> {
    let mut report = BootstrapReport::default();

    if !store.workspaces().is_empty() {
        // 已有库：只补齐示例 Agent
        report.demo_agent_token = ensure_demo_agent(store, config, &mut report)?;
        return Ok(report);
    }

    let (workspace, owner, general) =
        store.bootstrap_workspace(&config.workspace_name, &config.admin_username, &config.admin_password)?;
    report.created_workspace = true;
    report.created_admin = true;
    tracing::debug!(
        workspace = %workspace.id,
        owner = %owner.id,
        channel = %general.id,
        "初始工作区已建立"
    );
    report.demo_agent_token = ensure_demo_agent(store, config, &mut report)?;
    Ok(report)
}

/// 再建一个工作区（M3 的 `POST /api/workspaces` 与启动种子共用）。
///
/// 规则：同一用户名在新工作区里成为 **owner**（他是创建者），密码材料沿用
/// 他在旧工作区的（因为成员记录是分开的，这里显式复制一份）。
pub fn create_workspace_for(
    store: &Store,
    name: &str,
    creator: &Member,
    with_demo_agent: bool,
) -> anyhow::Result<(Workspace, Member)> {
    let owner = Member::new_human(&creator.username, &creator.display_name)
        .with_role(Role::Owner);
    let workspace = store.create_workspace(name, &owner.id)?;
    let owner = owner.in_workspace(&workspace.id);
    store.add_member(&owner)?;
    // 复制密码材料：新工作区里同一个自然人可以沿用同一套密码
    if let Some(cred) = store.credential(&creator.id) {
        store.set_password(&owner.id, &cred.salt, &cred.hash, cred.iterations)?;
    }
    let general = store.create_channel(
        &workspace.id,
        "general",
        echoteam_domain::model::ChannelKind::Public,
        vec![],
    )?;
    store.add_channel_members(&general.id, std::slice::from_ref(&owner.id))?;

    if with_demo_agent {
        let token = mint("atk");
        let hash = token_hash(&token);
        let agent = Member::new_agent(DEMO_AGENT_USERNAME, "Echo", demo_profile()).in_workspace(&workspace.id);
        let agent_id = agent.id.clone();
        store.add_member(&agent)?;
        store.set_agent_credential(&AgentCredential {
            member_id: agent_id,
            token_hash: hash,
            created_at: now_millis(),
            last_seen_at: None,
        })?;
        tracing::info!(
            workspace = %workspace.name,
            agent = DEMO_AGENT_USERNAME,
            token = %token,
            "新工作区的示例 Agent 令牌（仅本次可见）"
        );
    }

    Ok((workspace, owner))
}

fn demo_profile() -> AgentProfile {
    AgentProfile {
        description: "示例 Agent：复述你的消息，并演示推理与工具调用块。".to_string(),
        model: Some("echoteam-demo-v1".to_string()),
        capabilities: AgentCapabilities {
            streaming: true,
            reasoning: true,
            tool_calls: true,
            multi_turn: true,
            proactive: false,
        },
        tools: vec![
            AgentTool {
                name: "echo".to_string(),
                description: "原样返回输入".to_string(),
                requires_approval: false,
            },
            AgentTool {
                name: "clock".to_string(),
                description: "读取服务端时间".to_string(),
                requires_approval: false,
            },
            AgentTool {
                name: "cleanup".to_string(),
                description: "删除临时文件（需要人工审批）".to_string(),
                requires_approval: true,
            },
        ],
        subscriptions: vec![],
    }
}

/// 确保示例 Agent 存在，并返回可用的明文令牌（轮换时是新令牌）。
fn ensure_demo_agent(
    store: &Store,
    config: &Config,
    report: &mut BootstrapReport,
) -> anyhow::Result<Option<String>> {
    if !config.demo_agent {
        return Ok(None);
    }
    let Some(workspace) = store.workspaces().into_iter().next() else {
        return Ok(None);
    };
    let existing = store.member_by_username(&workspace.id, DEMO_AGENT_USERNAME);

    if let Some(agent) = existing {
        // 已有 Agent：优先复用已生成的令牌文件，只有文件丢失才轮换
        if let Some(token) = read_agent_token(&config.agent_token_path()) {
            if store.has_agent_credential(&agent.id, &token_hash(&token)) {
                return Ok(Some(token));
            }
        }
        let token = mint("atk");
        store.set_agent_credential(&AgentCredential {
            member_id: agent.id.clone(),
            token_hash: token_hash(&token),
            created_at: now_millis(),
            last_seen_at: None,
        })?;
        write_agent_token(&config.agent_token_path(), &token)?;
        return Ok(Some(token));
    }

    let token = mint("atk");
    let agent = Member::new_agent(DEMO_AGENT_USERNAME, "Echo", demo_profile()).in_workspace(&workspace.id);
    let agent_id = agent.id.clone();
    store.add_member(&agent)?;
    store.set_agent_credential(&AgentCredential {
        member_id: agent_id,
        token_hash: token_hash(&token),
        created_at: now_millis(),
        last_seen_at: None,
    })?;
    write_agent_token(&config.agent_token_path(), &token)?;
    report.demo_agent_created = true;
    Ok(Some(token))
}

/// 读 Agent 令牌文件（去掉首尾空白）。
pub fn read_agent_token(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let t = raw.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// 写 Agent 令牌文件，权限 0600。
pub fn write_agent_token(path: &Path, token: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, token)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// 生成一个新 Agent 的明文令牌与凭证记录。
pub fn mint_agent_credential(member_id: &str) -> (String, AgentCredential) {
    let token = mint("atk");
    let cred = AgentCredential {
        member_id: member_id.to_string(),
        token_hash: token_hash(&token),
        created_at: now_millis(),
        last_seen_at: None,
    };
    (token, cred)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_creates_workspace_owner_and_channel() {
        let store = Store::in_memory();
        let config = Config {
            demo_agent: false,
            ..Default::default()
        };
        let report = bootstrap(&store, &config).unwrap();
        assert!(report.created_workspace);
        assert!(report.created_admin);
        let workspaces = store.workspaces();
        assert_eq!(workspaces.len(), 1);
        let owner = store.member(&workspaces[0].owner_id).unwrap();
        assert_eq!(owner.role, Role::Owner);
        assert!(store.credential(&owner.id).is_some());
        assert!(!store.all_channels(&workspaces[0].id).is_empty());
    }

    #[test]
    fn bootstrap_is_idempotent() {
        let store = Store::in_memory();
        let config = Config {
            demo_agent: false,
            ..Default::default()
        };
        bootstrap(&store, &config).unwrap();
        let report2 = bootstrap(&store, &config).unwrap();
        assert!(!report2.created_workspace, "第二次不应重建");
        assert_eq!(store.workspaces().len(), 1);
    }

    #[test]
    fn second_workspace_copies_password_and_makes_creator_owner() {
        let store = Store::in_memory();
        let config = Config {
            demo_agent: false,
            ..Default::default()
        };
        bootstrap(&store, &config).unwrap();
        let first = store.workspaces()[0].clone();
        let creator = store.member(&first.owner_id).unwrap();
        let (ws2, owner2) = create_workspace_for(&store, "第二队", &creator, false).unwrap();
        assert_ne!(ws2.id, first.id);
        assert_eq!(owner2.role, Role::Owner);
        assert_eq!(owner2.workspace_id, ws2.id);
        assert_ne!(owner2.id, creator.id, "跨工作区是独立身份");
        // 密码材料可复用
        let cred = store.credential(&owner2.id).expect("应有凭证");
        assert!(echoteam_domain::auth::verify_password(
            "admin123",
            &cred.salt,
            &cred.hash,
            cred.iterations
        ));
        // 两个工作区各自有自己的 general
        assert_eq!(store.all_channels(&ws2.id).len(), 1);
    }

    #[test]
    fn agent_token_hash_roundtrip() {
        let token = mint("atk");
        let hash = token_hash(&token);
        let store = Store::in_memory();
        let config = Config {
            demo_agent: false,
            ..Default::default()
        };
        bootstrap(&store, &config).unwrap();
        let ws = store.workspaces()[0].clone();
        let agent = Member::new_agent("probe", "Probe", demo_profile()).in_workspace(&ws.id);
        let agent_id = agent.id.clone();
        store.add_member(&agent).unwrap();
        store
            .set_agent_credential(&AgentCredential {
                member_id: agent_id.clone(),
                token_hash: hash.clone(),
                created_at: now_millis(),
                last_seen_at: None,
            })
            .unwrap();
        assert_eq!(
            store.member_by_agent_token(&hash).map(|m| m.id),
            Some(agent_id)
        );
        assert!(store.member_by_agent_token(&token_hash("wrong")).is_none());
    }
}
