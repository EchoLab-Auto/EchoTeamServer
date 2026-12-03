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
