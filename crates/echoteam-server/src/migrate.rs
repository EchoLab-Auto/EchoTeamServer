//! 从 M0 的 JSON 文档迁移到 SQLite。
//!
//! ## 为什么必须做
//!
//! M0 把整个工作区写成一份 `echoteam.json`。升级到 SQLite 后如果不迁移，
//! 那台机器上的所有消息、成员、密码**静默消失**——启动日志里只会说"建了
//! 初始管理员"，而管理员会发现自己的密码不对。这是丢数据级别的退化，
//! 不能靠 README 提示用户手动处理。
//!
//! ## 迁移策略
//!
//! - 只在"库是空的、且 JSON 存在"时执行一次；
//! - 迁移完把 JSON 改名成 `echoteam.json.migrated`（保留原件，不做删除）；
//! - 任何一步失败都整体放弃（SQLite 事务），并明确记日志——宁可让用户手动
//!   处理，也不留半迁移的库。

use serde::Deserialize;

use crate::config::Config;

/// M0 文档的形状（只需要能反序列化，不做校验）。
#[derive(Debug, Deserialize)]
struct LegacyDocument {
    #[serde(default)]
    workspace: Option<LegacyWorkspace>,
    #[serde(default)]
    members: Vec<LegacyMember>,
    #[serde(default)]
    credentials: Vec<LegacyCredential>,
    #[serde(default)]
    agent_credentials: Vec<LegacyAgentCredential>,
    #[serde(default)]
    channels: Vec<LegacyChannel>,
    #[serde(default)]
    messages: Vec<LegacyMessage>,
}

#[derive(Debug, Deserialize)]
struct LegacyWorkspace {
    id: String,
    name: String,
    #[serde(default)]
    description: String,
    owner_id: String,
    created_at: i64,
}

#[derive(Debug, Deserialize)]
struct LegacyMember {
    id: String,
    username: String,
    display_name: String,
    kind: String,
    #[serde(default)]
    presence: String,
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    title: Option<String>,
    created_at: i64,
    #[serde(default)]
    agent: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct LegacyCredential {
    member_id: String,
    salt: String,
    hash: String,
    iterations: u32,
}

#[derive(Debug, Deserialize)]
struct LegacyAgentCredential {
    member_id: String,
    token_hash: String,
    created_at: i64,
    #[serde(default)]
    last_seen_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct LegacyChannel {
    id: String,
    name: String,
    #[serde(default)]
    topic: String,
    kind: String,
    #[serde(default)]
    member_ids: Vec<String>,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    archived: bool,
    created_at: i64,
    last_message_at: i64,
    #[serde(default)]
    last_seq: i64,
}

#[derive(Debug, Deserialize)]
struct LegacyMessage {
    id: String,
    channel_id: String,
    seq: i64,
    sender_id: String,
    #[serde(default)]
    blocks: serde_json::Value,
    #[serde(default)]
    state: String,
    created_at: i64,
    updated_at: i64,
    #[serde(default)]
    reply_to: Option<String>,
    #[serde(default)]
    meta: serde_json::Value,
}

/// 若需要且可能，执行迁移。返回迁移的消息数（0 = 没迁移）。
pub fn maybe_migrate(store: &echoteam_domain::Store, config: &Config) -> anyhow::Result<usize> {
    let json_path = config.legacy_json_path();
    if !json_path.exists() {
        return Ok(0);
    }
    // 库非空就不动（避免把线上数据覆盖成旧快照）
    if !store.workspaces().is_empty() {
        return Ok(0);
    }
    let raw = std::fs::read_to_string(&json_path)?;
    let doc: LegacyDocument = serde_json::from_str(&raw)
        .map_err(|e| anyhow::anyhow!("旧 JSON 文档解析失败（不迁移，请手动处理）: {e}"))?;
    let Some(workspace) = doc.workspace else {
        return Ok(0);
    };

    let count = doc.messages.len();
    store.tx(|tx| {
        tx.execute(
            "INSERT INTO workspaces (id,name,description,owner_id,created_at) VALUES (?1,?2,?3,?4,?5)",
            rusqlite::params![
                workspace.id,
                workspace.name,
                workspace.description,
                workspace.owner_id,
                workspace.created_at
            ],
        )?;
        for m in &doc.members {
            // 旧文档没有角色字段：所有者升为 owner，其余按 member
            let role = if m.id == workspace.owner_id { "owner" } else { "member" };
            let profile = m
                .agent
                .as_ref()
                .map(|v| serde_json::to_string(v))
                .transpose()?;
            tx.execute(
                "INSERT INTO members (id,workspace_id,username,display_name,kind,presence,avatar,title,\
                 role,disabled,created_at,agent_profile) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,0,?10,?11)",
                rusqlite::params![
                    m.id,
                    workspace.id,
                    m.username,
                    m.display_name,
                    m.kind,
                    if m.presence.is_empty() { "offline" } else { &m.presence },
                    m.avatar,
                    m.title,
                    role,
                    m.created_at,
                    profile
                ],
            )?;
        }
        for c in &doc.credentials {
            tx.execute(
                "INSERT INTO credentials (member_id,salt,hash,iterations) VALUES (?1,?2,?3,?4)",
                rusqlite::params![c.member_id, c.salt, c.hash, c.iterations],
            )?;
        }
        for c in &doc.agent_credentials {
            tx.execute(
                "INSERT INTO agent_credentials (member_id,token_hash,created_at,last_seen_at) \
                 VALUES (?1,?2,?3,?4)",
                rusqlite::params![c.member_id, c.token_hash, c.created_at, c.last_seen_at],
            )?;
        }
        for ch in &doc.channels {
            tx.execute(
                "INSERT INTO channels (id,workspace_id,name,topic,kind,encrypted,pinned,archived,\
                 created_at,last_message_at,last_seq) VALUES (?1,?2,?3,?4,?5,0,?6,?7,?8,?9,?10)",
                rusqlite::params![
                    ch.id,
                    workspace.id,
                    ch.name,
                    ch.topic,
                    ch.kind,
                    ch.pinned as i64,
                    ch.archived as i64,
                    ch.created_at,
                    ch.last_message_at,
                    ch.last_seq
                ],
            )?;
            for member_id in &ch.member_ids {
                tx.execute(
                    "INSERT OR IGNORE INTO channel_members (channel_id,member_id,joined_at) \
                     VALUES (?1,?2,?3)",
                    rusqlite::params![ch.id, member_id, ch.created_at],
                )?;
            }
        }
        for msg in &doc.messages {
            let blocks = serde_json::to_string(&msg.blocks)?;
            let mentions = msg
                .meta
                .get("mentions")
                .map(|v| serde_json::to_string(v))
                .transpose()?
                .unwrap_or_else(|| "[]".to_string());
            let agent_run = msg
                .meta
                .get("agent_run")
                .filter(|v| !v.is_null())
                .map(|v| serde_json::to_string(v))
                .transpose()?;
            let client_msg_id = msg
                .meta
                .get("client_msg_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            tx.execute(
                "INSERT INTO messages (id,workspace_id,channel_id,seq,sender_id,blocks,state,\
                 created_at,updated_at,reply_to,agent_run,mentions,client_msg_id,depth) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,0)",
                rusqlite::params![
                    msg.id,
                    workspace.id,
                    msg.channel_id,
                    msg.seq,
                    msg.sender_id,
                    blocks,
                    if msg.state.is_empty() { "final" } else { &msg.state },
                    msg.created_at,
                    msg.updated_at,
                    msg.reply_to,
                    agent_run,
                    mentions,
                    client_msg_id
                ],
            )?;
        }
        Ok(())
    })
    .map_err(|e| anyhow::anyhow!("迁移写入失败（已回滚，原 JSON 未改动）: {e}"))?;

    // 保留原件：改名而不是删除，出问题还能人工回捞
    let backup = json_path.with_extension("json.migrated");
    std::fs::rename(&json_path, &backup).ok();
    tracing::warn!(
        messages = count,
        backup = %backup.display(),
        "已从 M0 的 JSON 文档迁移到 SQLite"
    );
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一份最小的 M0 文档（形状照抄 M0 的 `WorkspaceDocument`）。
    fn legacy_json() -> String {
        serde_json::json!({
            "version": 1,
            "workspace": {
                "id": "wsp_old",
                "name": "旧工作区",
                "description": "",
                "owner_id": "usr_old",
                "created_at": 1_700_000_000_000i64
            },
            "members": [
                {
                    "id": "usr_old", "username": "admin", "display_name": "管理员",
                    "kind": "human", "presence": "offline",
                    "avatar": null, "title": null,
                    "created_at": 1_700_000_000_000i64, "agent": null
                },
                {
                    "id": "agt_old", "username": "echo", "display_name": "Echo",
                    "kind": "agent", "presence": "offline",
                    "created_at": 1_700_000_000_000i64,
                    "agent": { "description": "旧 Agent", "model": null,
                               "capabilities": { "streaming": true },
                               "tools": [], "subscriptions": [] }
                }
            ],
            "credentials": [
                { "member_id": "usr_old", "salt": "s", "hash": "h", "iterations": 12000 }
            ],
            "agent_credentials": [
                { "member_id": "agt_old", "token_hash": "deadbeef",
                  "created_at": 1_700_000_000_000i64, "last_seen_at": null }
            ],
            "channels": [
                { "id": "chn_old", "name": "general", "topic": "",
                  "kind": "public", "member_ids": ["usr_old", "agt_old"],
                  "pinned": false, "archived": false,
                  "created_at": 1_700_000_000_000i64,
                  "last_message_at": 1_700_000_001_000i64, "last_seq": 1 }
            ],
            "messages": [
                { "id": "msg_old", "channel_id": "chn_old", "seq": 1,
                  "sender_id": "usr_old",
                  "blocks": [{ "type": "text", "text": "@echo 老消息" }],
                  "state": "final",
                  "created_at": 1_700_000_001_000i64, "updated_at": 1_700_000_001_000i64,
                  "reply_to": null,
                  "meta": { "mentions": ["agt_old"], "client_msg_id": "c1" } }
            ]
        })
        .to_string()
    }

    #[test]
    fn migrates_members_channels_messages_and_keeps_owner_role() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        std::fs::write(config.legacy_json_path(), legacy_json()).unwrap();

        let store = echoteam_domain::Store::open(Some(config.document_path())).unwrap();
        let migrated = maybe_migrate(&store, &config).unwrap();
        assert_eq!(migrated, 1, "应迁移 1 条消息");

        // 工作区
        let ws = store.workspace("wsp_old").expect("工作区应存在");
        assert_eq!(ws.name, "旧工作区");

        // 成员与角色：旧数据没有 role，owner_id 应被提升为 owner
        let owner = store.member("usr_old").unwrap();
        assert_eq!(owner.role, echoteam_domain::model::Role::Owner);
        let agent = store.member("agt_old").unwrap();
        assert!(agent.is_agent());
        assert_eq!(
            agent.agent.as_ref().map(|p| p.description.as_str()),
            Some("旧 Agent")
        );

        // 凭证与 Agent 令牌
        assert!(store.credential("usr_old").is_some());
        assert_eq!(
            store.member_by_agent_token("deadbeef").map(|m| m.id),
            Some("agt_old".to_string())
        );

        // 频道与成员关系
        let ch = store.channel("chn_old").unwrap();
        assert_eq!(ch.member_ids.len(), 2);

        // 消息（含 mentions 与 client_msg_id）
        let msg = store.message("msg_old").unwrap();
        assert_eq!(msg.plain_text(), "@echo 老消息");
        assert_eq!(msg.meta.mentions, vec!["agt_old".to_string()]);
        assert_eq!(msg.meta.client_msg_id.as_deref(), Some("c1"));
        assert_eq!(store.channel(&ch.id).unwrap().last_seq, 1);
    }

    #[test]
    fn does_not_touch_non_empty_database() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        std::fs::write(config.legacy_json_path(), legacy_json()).unwrap();
        let store = echoteam_domain::Store::open(Some(config.document_path())).unwrap();
        // 先建一个新工作区，模拟"库已经有数据"
        store
            .bootstrap_workspace("新库", "admin", "pw")
            .expect("bootstrap");
        assert_eq!(maybe_migrate(&store, &config).unwrap(), 0, "库非空时不该迁移");
        assert!(store.workspace("wsp_old").is_none());
        // 原 JSON 未被改名
        assert!(config.legacy_json_path().exists());
    }

    #[test]
    fn backs_up_json_after_successful_migration() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        std::fs::write(config.legacy_json_path(), legacy_json()).unwrap();
        let store = echoteam_domain::Store::open(Some(config.document_path())).unwrap();
        maybe_migrate(&store, &config).unwrap();
        assert!(!config.legacy_json_path().exists(), "迁移后原文件应改名");
        assert!(
            dir.path().join("echoteam.json.migrated").exists(),
            "备份必须保留"
        );
        // 再次调用是幂等的（原文件已不在）
        assert_eq!(maybe_migrate(&store, &config).unwrap(), 0);
    }
}
