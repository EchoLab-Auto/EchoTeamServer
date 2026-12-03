//! 首次启动的种子数据与示例 Agent 令牌。
//!
//! 两件容易做错的事：
//!
//! - **密钥只生成一次**：`token_secret` 为空时生成并写回配置文件，否则每次
//!   重启都会让已发出的登录令牌全部失效。
//! - **Agent 令牌只在创建时可见**：库里只存 sha256，明文写进
//!   `data/agent-token.txt`（0600）供示例 Agent 读取；轮换就是重新生成一条
//!   凭证并覆盖该文件。

use std::path::Path;

use echoteam_domain::auth::hash_password;
use echoteam_domain::id::{mint, now_millis};
use echoteam_domain::model::{
    AgentCapabilities, AgentCredential, AgentProfile, AgentTool, ChannelKind, Credential, Id,
    Member,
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

/// 保证库里有：工作区 + 初始管理员 + 至少一个公开频道 +（可选）示例 Agent。
pub fn bootstrap(store: &Store, config: &Config) -> anyhow::Result<BootstrapReport> {
    let mut report = BootstrapReport::default();

    let has_workspace = store.read(|doc| doc.workspace.is_some());
    if has_workspace {
        // 已有库：只做"示例 Agent 是否存在"的补齐
        report.demo_agent_token = ensure_demo_agent(store, config, &mut report)?;
        return Ok(report);
    }

    // 全新库：一次性建齐
    let admin_password = config.admin_password.clone();
    let admin_username = config.admin_username.clone();
    let ws_name = config.workspace_name.clone();
    store.mutate(|doc| {
        let admin = Member::new_human(&admin_username, &admin_username);
        let admin_id = admin.id.clone();
        let (salt, hash, iterations) = hash_password(&admin_password);
        doc.add_member(admin)?;
        doc.init_workspace(&ws_name, doc.member(&admin_id).expect("刚插入").clone());
        doc.credentials.push(Credential {
            member_id: admin_id.clone(),
            salt,
            hash,
            iterations,
        });
        doc.create_channel("general", ChannelKind::Public, vec![])?;
        Ok(())
    })?;
    report.created_workspace = true;
    report.created_admin = true;
    report.demo_agent_token = ensure_demo_agent(store, config, &mut report)?;
    Ok(report)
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
    let existing = store.read(|doc| {
        doc.members
            .iter()
            .find(|m| m.username == DEMO_AGENT_USERNAME)
            .map(|m| m.id.clone())
    });

    if let Some(agent_id) = existing {
        // 已有 Agent：优先复用已生成的令牌文件，只有文件丢失才轮换
        if let Some(token) = read_agent_token(&config.agent_token_path()) {
            let hash = token_hash(&token);
            let matches = store.read(|doc| {
                doc.agent_credentials
                    .iter()
                    .any(|c| c.member_id == agent_id && c.token_hash == hash)
            });
            if matches {
                return Ok(Some(token));
            }
        }
        let token = mint("atk");
        let hash = token_hash(&token);
        store.mutate(|doc| {
            doc.agent_credentials.retain(|c| c.member_id != agent_id);
            doc.agent_credentials.push(AgentCredential {
                member_id: agent_id.clone(),
                token_hash: hash.clone(),
                created_at: now_millis(),
                last_seen_at: None,
            });
            Ok(())
        })?;
        write_agent_token(&config.agent_token_path(), &token)?;
        return Ok(Some(token));
    }

    let token = mint("atk");
    let hash = token_hash(&token);
    store.mutate(|doc| {
        let profile = AgentProfile {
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
            ],
            subscriptions: vec![],
        };
        let agent = Member::new_agent(DEMO_AGENT_USERNAME, "Echo", profile);
        let agent_id: Id = agent.id.clone();
        doc.add_member(agent)?;
        doc.agent_credentials.push(AgentCredential {
            member_id: agent_id,
            token_hash: hash,
            created_at: now_millis(),
            last_seen_at: None,
        });
        // 频道成员关系：公开频道已由 add_member 自动纳入
        Ok(())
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

/// 生成一个新 Agent 的明文令牌与凭证记录（供 `POST /api/agents` 用）。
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
