//! 存储：一份可序列化的 `Document` + 原子落盘。
//!
//! M0 用 JSON 单文件（`data/echoteam.json`）。选择它不是因为"简单"，而是
//! 因为**领域操作是纯函数**（`Document` 上的方法），把持久化关在一个
//! `RwLock + 原子写` 的壳里；将来换 SQLite 时只替换 [`Store`] 内部，业务层
//! 与协议层不动。
//!
//! 原子写：`tmp → fsync → rename`。中途崩溃只会留下 `.tmp`，不会写坏主文件。

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::id::{mint, now_millis};
use crate::model::{
    AgentCredential, Block, Channel, ChannelKind, Credential, Id, Member, Message,
    MessageMeta, MessageState, Presence, ReadCursors, Workspace,
};

/// 文档格式版本（升级时用于迁移）。
pub const DOCUMENT_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("存储 IO 失败: {0}")]
    Io(String),
    #[error("文档解析失败: {0}")]
    Parse(String),
    #[error("实体不存在: {0}")]
    NotFound(String),
    #[error("操作被拒绝: {0}")]
    Rejected(String),
}

/// 整份工作区文档。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Document {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<Workspace>,
    #[serde(default)]
    pub members: Vec<Member>,
    #[serde(default)]
    pub credentials: Vec<Credential>,
    #[serde(default)]
    pub agent_credentials: Vec<AgentCredential>,
    #[serde(default)]
    pub channels: Vec<Channel>,
    #[serde(default)]
    pub messages: Vec<Message>,
    /// member_id → channel_id → 已读到的 seq。
    #[serde(default)]
    pub read_cursors: ReadCursors,
}

impl Default for Document {
    fn default() -> Self {
        Self {
            version: DOCUMENT_VERSION,
            workspace: None,
            members: Vec::new(),
            credentials: Vec::new(),
            agent_credentials: Vec::new(),
            channels: Vec::new(),
            messages: Vec::new(),
            read_cursors: ReadCursors::new(),
        }
    }
}

impl Document {
    // ───────────────── 查询 ─────────────────

    pub fn member(&self, id: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.id == id)
    }

    pub fn member_mut(&mut self, id: &str) -> Option<&mut Member> {
        self.members.iter_mut().find(|m| m.id == id)
    }

    pub fn member_by_username(&self, username: &str) -> Option<&Member> {
        self.members
            .iter()
            .find(|m| m.username.eq_ignore_ascii_case(username))
    }

    pub fn channel(&self, id: &str) -> Option<&Channel> {
        self.channels.iter().find(|c| c.id == id)
    }

    pub fn channel_mut(&mut self, id: &str) -> Option<&mut Channel> {
        self.channels.iter_mut().find(|c| c.id == id)
    }

    pub fn message(&self, id: &str) -> Option<&Message> {
        self.messages.iter().find(|m| m.id == id)
    }

    pub fn message_mut(&mut self, id: &str) -> Option<&mut Message> {
        self.messages.iter_mut().find(|m| m.id == id)
    }

    /// 某成员可见的频道（公开频道 + 自己是成员的私有/DM）。
    pub fn visible_channels(&self, member_id: &str) -> Vec<Channel> {
        let mut list: Vec<Channel> = self
            .channels
            .iter()
            .filter(|c| !c.archived)
            .filter(|c| match c.kind {
                ChannelKind::Public => true,
                ChannelKind::Private | ChannelKind::Dm => c.has_member(member_id),
            })
            .cloned()
            .collect();
        // DM 排前面，其余按最近活跃
        list.sort_by(|a, b| {
            let rank = |c: &Channel| if c.kind == ChannelKind::Dm { 0 } else { 1 };
            rank(a)
                .cmp(&rank(b))
                .then(b.last_message_at.cmp(&a.last_message_at))
        });
        list
    }

    /// 频道内消息（升序）。`before_seq` 为 `None` 表示取最新的 `limit` 条。
    pub fn channel_messages(
        &self,
        channel_id: &str,
        before_seq: Option<u64>,
        limit: usize,
    ) -> (Vec<Message>, bool) {
        let limit = limit.clamp(1, 500);
        let mut picked: Vec<Message> = self
            .messages
            .iter()
            .filter(|m| m.channel_id == channel_id)
            .filter(|m| before_seq.is_none_or(|b| m.seq < b))
            .cloned()
            .collect();
        picked.sort_by_key(|m| m.seq);
        let has_more = picked.len() > limit;
        if has_more {
            picked.drain(..picked.len() - limit);
        }
        (picked, has_more)
    }

    // ───────────────── 变更 ─────────────────

    /// 建工作区（只允许一次）。
    pub fn init_workspace(&mut self, name: &str, owner: Member) -> &Workspace {
        if self.workspace.is_some() {
            panic!("workspace 已存在时不应重复初始化");
        }
        let ws = Workspace {
            id: mint("wsp"),
            name: name.to_string(),
            description: String::new(),
            owner_id: owner.id.clone(),
            created_at: now_millis(),
        };
        self.workspace = Some(ws);
        self.workspace.as_ref().expect("刚写入")
    }

    /// 新增成员（用户名大小写不敏感唯一）。
    ///
    /// 新成员自动加入全部公开频道——读写两侧都要维持这条语义：
    /// [`Self::visible_channels`] 也把 public 视为全员可见，`member_ids`
    /// 只用于 DM/私有频道与 Agent 派发，两边不一致会让"频道成员列表"撒谎。
    pub fn add_member(&mut self, member: Member) -> Result<&Member, StoreError> {
        if self.member_by_username(&member.username).is_some() {
            return Err(StoreError::Rejected(format!(
                "用户名 {} 已存在",
                member.username
            )));
        }
        let id = member.id.clone();
        self.members.push(member);
        for ch in self.channels.iter_mut() {
            if ch.kind == ChannelKind::Public && !ch.has_member(&id) {
                ch.member_ids.push(id.clone());
            }
        }
        Ok(self.member(&id).expect("刚插入"))
    }

    /// 建频道并同步成员关系。
    pub fn create_channel(
        &mut self,
        name: &str,
        kind: ChannelKind,
        member_ids: Vec<Id>,
    ) -> Result<Channel, StoreError> {
        if self.workspace.is_none() {
            return Err(StoreError::Rejected("工作区尚未初始化".into()));
        }
        if self.channels.iter().any(|c| c.name == name && c.kind != ChannelKind::Dm) {
            return Err(StoreError::Rejected(format!("频道名 {name} 已存在")));
        }
        let mut channel = Channel::new(name, kind, member_ids);
        // 公开频道自动纳入全部成员，语义上"新成员自动加入"由读取侧兜底
        if kind == ChannelKind::Public {
            for m in &self.members {
                if !channel.has_member(&m.id) {
                    channel.member_ids.push(m.id.clone());
                }
            }
        }
        self.channels.push(channel.clone());
        Ok(channel)
    }

    /// 追加一条消息：分配 seq、更新频道水位、解析 @ 提及。
    ///
    /// `state` 传 [`MessageState::Streaming`] 可先落一条空壳，后续用
    /// [`Self::apply_delta`] / [`Self::set_block`] 填充。
    pub fn push_message(
        &mut self,
        channel_id: &str,
        sender_id: &str,
        blocks: Vec<Block>,
        state: MessageState,
        reply_to: Option<Id>,
        meta: MessageMeta,
    ) -> Result<Message, StoreError> {
        if self.channel(channel_id).is_none() {
            return Err(StoreError::NotFound(format!("频道 {channel_id}")));
        }
        if self.member(sender_id).is_none() {
            return Err(StoreError::NotFound(format!("成员 {sender_id}")));
        }
        let seq = {
            let ch = self.channel_mut(channel_id).expect("上面已校验");
            ch.last_seq += 1;
            ch.last_seq
        };
        let now = now_millis();
        let mut meta = meta;
        meta.mentions = self.resolve_mentions(&blocks);
        let message = Message {
            id: mint("msg"),
            channel_id: channel_id.to_string(),
            seq,
            sender_id: sender_id.to_string(),
            blocks,
            state,
            created_at: now,
            updated_at: now,
            reply_to,
            meta,
        };
        self.messages.push(message.clone());
        if let Some(ch) = self.channel_mut(channel_id) {
            ch.last_message_at = now;
        }
        Ok(message)
    }

    /// 把 `delta` 追加到指定 text/reasoning 块的末尾。
    pub fn apply_delta(
        &mut self,
        message_id: &str,
        block_index: usize,
        delta: &str,
    ) -> Result<(), StoreError> {
        let msg = self
            .message_mut(message_id)
            .ok_or_else(|| StoreError::NotFound(format!("消息 {message_id}")))?;
        match msg.blocks.get_mut(block_index) {
            Some(Block::Text { text }) | Some(Block::Reasoning { text }) => {
                text.push_str(delta);
                msg.updated_at = now_millis();
                Ok(())
            }
            Some(_) => Err(StoreError::Rejected(format!(
                "块 {block_index} 不支持增量追加"
            ))),
            None => Err(StoreError::NotFound(format!("块 {block_index}"))),
        }
    }

    /// 追加一个新块并返回其下标（Agent 中途开新段时用）。
    pub fn push_block(&mut self, message_id: &str, block: Block) -> Result<usize, StoreError> {
        let msg = self
            .message_mut(message_id)
            .ok_or_else(|| StoreError::NotFound(format!("消息 {message_id}")))?;
        msg.blocks.push(block);
        msg.updated_at = now_millis();
        Ok(msg.blocks.len() - 1)
    }

    pub fn set_block(
        &mut self,
        message_id: &str,
        block_index: usize,
        block: Block,
    ) -> Result<(), StoreError> {
        let msg = self
            .message_mut(message_id)
            .ok_or_else(|| StoreError::NotFound(format!("消息 {message_id}")))?;
        match msg.blocks.get_mut(block_index) {
            Some(slot) => {
                *slot = block;
                msg.updated_at = now_millis();
                Ok(())
            }
            None => Err(StoreError::NotFound(format!("块 {block_index}"))),
        }
    }

    pub fn set_message_state(
        &mut self,
        message_id: &str,
        state: MessageState,
    ) -> Result<Message, StoreError> {
        let msg = self
            .message_mut(message_id)
            .ok_or_else(|| StoreError::NotFound(format!("消息 {message_id}")))?;
        msg.state = state;
        msg.updated_at = now_millis();
        Ok(msg.clone())
    }

    pub fn replace_blocks(
        &mut self,
        message_id: &str,
        blocks: Vec<Block>,
    ) -> Result<Message, StoreError> {
        let mentions = self.resolve_mentions(&blocks);
        let msg = self
            .message_mut(message_id)
            .ok_or_else(|| StoreError::NotFound(format!("消息 {message_id}")))?;
        msg.blocks = blocks;
        msg.meta.mentions = mentions;
        msg.updated_at = now_millis();
        Ok(msg.clone())
    }

    pub fn set_presence(&mut self, member_id: &str, presence: Presence) -> Option<Presence> {
        let m = self.member_mut(member_id)?;
        let old = m.presence;
        m.presence = presence;
        (old != presence).then_some(old)
    }

    /// 解析文本块里的 `@username`，返回被提及的成员 id（去重、保持出现顺序）。
    ///
    /// 规则刻意简单：`@` 后允许 `[A-Za-z0-9_-]`（Agent 用户名常带连字符），
    /// 大小写不敏感。中文名不被支持——换成 `@` + 成员 id 前缀也留到 M2。
    pub fn resolve_mentions(&self, blocks: &[Block]) -> Vec<Id> {
        let mut out: Vec<Id> = Vec::new();
        for block in blocks {
            let Block::Text { text } = block else { continue };
            let mut cursor = 0usize;
            while let Some(pos) = text[cursor..].find('@') {
                let start = cursor + pos + 1;
                let mut end = start;
                for (i, ch) in text[start..].char_indices() {
                    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                        end = start + i + ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if end > start {
                    let name = &text[start..end];
                    if let Some(m) = self.member_by_username(name) {
                        if !out.contains(&m.id) {
                            out.push(m.id.clone());
                        }
                    }
                }
                cursor = end.max(start).min(text.len());
                if cursor >= text.len() {
                    break;
                }
            }
        }
        out
    }

    /// 需要被唤起的 Agent：被 @ 的 + 频道内 `proactive` 且订阅了该频道的。
    ///
    /// 返回 `(member_id, trigger_kind)`。人类成员不会出现在结果里。
    pub fn agents_to_wake(&self, channel: &Channel, message: &Message) -> Vec<(Id, bool)> {
        let mut out: Vec<(Id, bool)> = Vec::new();
        for mentioned in message.mentioned_ids() {
            if let Some(m) = self.member(mentioned) {
                if m.is_agent() && !out.iter().any(|(id, _)| id == mentioned) {
                    out.push((m.id.clone(), true));
                }
            }
        }
        for mid in &channel.member_ids {
            let Some(m) = self.member(mid) else { continue };
            if !m.is_agent() || out.iter().any(|(id, _)| id == mid) {
                continue;
            }
            if m.id == message.sender_id {
                continue;
            }
            // 单聊里对方是 Agent 就一定要响应——这是 DM 的语义，不该要求
            // Agent 额外声明 proactive。
            if channel.kind == ChannelKind::Dm {
                out.push((m.id.clone(), false));
                continue;
            }
            let Some(profile) = &m.agent else { continue };
            let proactive = profile.capabilities.proactive
                && (profile.subscriptions.is_empty() || profile.subscriptions.contains(&channel.id));
            if proactive {
                out.push((m.id.clone(), false));
            }
        }
        out
    }

    /// 订阅了某频道的主动式 Agent（只用于推送 `Message` 通知帧，不参与唤醒）。
    ///
    /// 与 [`Self::agents_to_wake`] 的区别：这里返回的是"想旁听"的 Agent，它们
    /// 收到消息不等于要回话——唤醒判定仍然只看 @ / DM / proactive 三条件。
    pub fn proactive_watchers(&self, channel: &Channel) -> Vec<Id> {
        self.members
            .iter()
            .filter(|m| m.is_agent())
            .filter(|m| {
                m.agent
                    .as_ref()
                    .map(|p| {
                        p.capabilities.proactive
                            && (p.subscriptions.is_empty()
                                || p.subscriptions.contains(&channel.id))
                    })
                    .unwrap_or(false)
            })
            .map(|m| m.id.clone())
            .collect()
    }

    /// 校验 Agent 令牌，返回成员 id。
    pub fn agent_by_token_hash(&self, token_hash: &str) -> Option<&Member> {
        let cred = self
            .agent_credentials
            .iter()
            .find(|c| c.token_hash == token_hash)?;
        self.member(&cred.member_id)
    }

    /// 读游标推进（只允许前移）。
    pub fn advance_read(&mut self, member_id: &str, channel_id: &str, seq: u64) {
        let slot = self
            .read_cursors
            .entry(member_id.to_string())
            .or_default()
            .entry(channel_id.to_string())
            .or_insert(0);
        if seq > *slot {
            *slot = seq;
        }
    }
}

// ═══════════════════════ Store ═══════════════════════

/// 文档的读写壳：一把 `RwLock` + 一条落盘路径。
pub struct Store {
    inner: RwLock<Document>,
    path: Option<PathBuf>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Store {
    /// 打开（或创建空）文档。解析失败时返回错误而不是静默清空——数据丢了
    /// 还继续跑是最糟的行为。
    pub fn open(path: Option<PathBuf>) -> Result<Self, StoreError> {
        let doc = match path.as_deref() {
            None => Document::default(),
            Some(p) if !p.exists() => Document::default(),
            Some(p) => {
                let raw = std::fs::read_to_string(p).map_err(|e| StoreError::Io(e.to_string()))?;
                if raw.trim().is_empty() {
                    Document::default()
                } else {
                    serde_json::from_str(&raw).map_err(|e| StoreError::Parse(e.to_string()))?
                }
            }
        };
        Ok(Self {
            inner: RwLock::new(doc),
            path,
        })
    }

    pub fn in_memory() -> Self {
        Self {
            inner: RwLock::new(Document::default()),
            path: None,
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// 只读访问。
    pub fn read<R>(&self, f: impl FnOnce(&Document) -> R) -> R {
        let doc = self.inner.read().unwrap_or_else(|e| e.into_inner());
        f(&doc)
    }

    /// 读写访问；闭包返回 `Ok` 时落盘。
    ///
    /// 中途返回 `Err` **不落盘**，但内存里已经被改动的部分不会回滚——因此
    /// 闭包里的校验必须放在改动之前（本文件的领域方法都遵守这条）。
    pub fn mutate<R>(
        &self,
        f: impl FnOnce(&mut Document) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        let mut doc = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let result = f(&mut doc)?;
        self.persist(&doc)?;
        Ok(result)
    }

    /// 只改内存不落盘（读游标这类高频小写入用它，由调用方择机 `flush`）。
    pub fn mutate_volatile<R>(&self, f: impl FnOnce(&mut Document) -> R) -> R {
        let mut doc = self.inner.write().unwrap_or_else(|e| e.into_inner());
        f(&mut doc)
    }

    /// 显式落盘当前内存状态。
    pub fn flush(&self) -> Result<(), StoreError> {
        let doc = self.inner.read().unwrap_or_else(|e| e.into_inner());
        self.persist(&doc)
    }

    fn persist(&self, doc: &Document) -> Result<(), StoreError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| StoreError::Io(e.to_string()))?;
        }
        let json = serde_json::to_vec_pretty(doc).map_err(|e| StoreError::Parse(e.to_string()))?;
        let tmp = path.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp).map_err(|e| StoreError::Io(e.to_string()))?;
            f.write_all(&json).map_err(|e| StoreError::Io(e.to_string()))?;
            f.flush().map_err(|e| StoreError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| StoreError::Io(e.to_string()))?;
        }
        std::fs::rename(&tmp, path).map_err(|e| StoreError::Io(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded() -> (Store, String, String) {
        let store = Store::in_memory();
        let (admin_id, general_id) = store
            .mutate(|doc| {
                let admin = doc.add_member(Member::new_human("admin", "管理员"))?.clone();
                doc.init_workspace("Test", admin.clone());
                let ch = doc.create_channel("general", ChannelKind::Public, vec![])?;
                Ok((admin.id, ch.id))
            })
            .unwrap();
        (store, admin_id, general_id)
    }

    #[test]
    fn message_seq_and_mentions() {
        let (store, admin_id, ch_id) = seeded();
        let agent_id = store
            .mutate(|doc| {
                let agent = doc
                    .add_member(Member::new_agent(
                        "echo",
                        "Echo",
                        crate::model::AgentProfile::new("测试 agent"),
                    ))?
                    .clone();
                doc.channel_mut(&ch_id).unwrap().member_ids.push(agent.id.clone());
                Ok(agent.id)
            })
            .unwrap();

        let msg = store
            .mutate(|doc| {
                doc.push_message(
                    &ch_id,
                    &admin_id,
                    vec![Block::text("@echo 你好")],
                    MessageState::Final,
                    None,
                    MessageMeta::default(),
                )
            })
            .unwrap();
        assert_eq!(msg.seq, 1);
        assert_eq!(msg.mentioned_ids(), vec![agent_id.clone()]);

        let wakes = store.read(|doc| {
            let ch = doc.channel(&ch_id).unwrap().clone();
            doc.agents_to_wake(&ch, &msg)
        });
        assert_eq!(wakes.len(), 1);
        assert_eq!(wakes[0].0, agent_id);
        assert!(wakes[0].1, "应标记为 mention 触发");
    }

    #[test]
    fn streaming_blocks_are_mutable_then_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("doc.json");
        let (store, admin_id, ch_id) = {
            let store = Store::open(Some(path.clone())).unwrap();
            let (a, c) = store
                .mutate(|doc| {
                    let admin = doc.add_member(Member::new_human("admin", "Admin"))?.clone();
                    doc.init_workspace("W", admin.clone());
                    let ch = doc.create_channel("g", ChannelKind::Public, vec![])?;
                    Ok((admin.id, ch.id))
                })
                .unwrap();
            (store, a, c)
        };
        let msg_id = store
            .mutate(|doc| {
                let m = doc.push_message(
                    &ch_id,
                    &admin_id,
                    vec![Block::Text { text: String::new() }],
                    MessageState::Streaming,
                    None,
                    MessageMeta::default(),
                )?;
                Ok(m.id)
            })
            .unwrap();
        store
            .mutate(|doc| {
                doc.apply_delta(&msg_id, 0, "你好")?;
                doc.apply_delta(&msg_id, 0, "，世界")?;
                doc.set_block(
                    &msg_id,
                    0,
                    Block::Tool {
                        call_id: "c1".into(),
                        name: "search".into(),
                        input: "q=x".into(),
                        output: None,
                        status: crate::model::ToolStatus::Running,
                        error: None,
                    },
                )?;
                Ok(())
            })
            .unwrap();

        // 重新打开验证落盘
        let reopened = Store::open(Some(path)).unwrap();
        reopened.read(|doc| {
            let m = doc.message(&msg_id).unwrap();
            assert_eq!(m.blocks[0], Block::Tool {
                call_id: "c1".into(),
                name: "search".into(),
                input: "q=x".into(),
                output: None,
                status: crate::model::ToolStatus::Running,
                error: None,
            });
            assert_eq!(doc.channel(&ch_id).unwrap().last_seq, 1);
        });
    }

    #[test]
    fn public_channel_contains_all_members() {
        let (store, admin_id, ch_id) = seeded();
        store.mutate(|doc| {
            doc.add_member(Member::new_human("bob", "Bob"))?;
            Ok(())
        }).unwrap();
        store.read(|doc| {
            let ch = doc.channel(&ch_id).unwrap();
            assert_eq!(ch.member_ids.len(), 2, "公开频道应自动含全部成员");
            assert!(ch.has_member(&admin_id));
            assert!(doc.visible_channels(&admin_id).iter().any(|c| c.id == ch_id));
        });
    }

    #[test]
    fn dm_wakes_agent_without_proactive_capability() {
        let (store, admin_id, _general) = seeded();
        let agent_id = store
            .mutate(|doc| {
                let mut profile = crate::model::AgentProfile::new("单聊");
                profile.capabilities.proactive = false;
                let agent = doc.add_member(Member::new_agent("bot", "Bot", profile))?.clone();
                Ok(agent.id)
            })
            .unwrap();
        let dm = store
            .mutate(|doc| {
                doc.create_channel(
                    "Bot",
                    ChannelKind::Dm,
                    vec![admin_id.clone(), agent_id.clone()],
                )
            })
            .unwrap();
        let msg = store
            .mutate(|doc| {
                doc.push_message(
                    &dm.id,
                    &admin_id,
                    vec![Block::text("在吗")],
                    MessageState::Final,
                    None,
                    MessageMeta::default(),
                )
            })
            .unwrap();
        let wakes = store.read(|doc| doc.agents_to_wake(&dm, &msg));
        assert_eq!(wakes.len(), 1, "单聊必须唤醒 Agent: {wakes:?}");
        assert_eq!(wakes[0].0, agent_id);
        assert!(!wakes[0].1, "DM 不是 mention 触发");
    }

    #[test]
    fn proactive_agent_only_wakes_in_subscribed_channels() {
        let (store, admin_id, general) = seeded();
        let (watcher, other) = store
            .mutate(|doc| {
                let mut p = crate::model::AgentProfile::new("观察者");
                p.capabilities.proactive = true;
                p.subscriptions = vec![general.clone()];
                let a = doc.add_member(Member::new_agent("watch", "Watcher", p))?.clone();
                let b = doc.add_member(Member::new_agent("quiet", "Quiet", crate::model::AgentProfile::new("安静")))?.clone();
                Ok((a.id, b.id))
            })
            .unwrap();
        let private = store
            .mutate(|doc| doc.create_channel("secret", ChannelKind::Private, vec![admin_id.clone()]))
            .unwrap();
        let msg_in_private = store
            .mutate(|doc| {
                doc.push_message(
                    &private.id,
                    &admin_id,
                    vec![Block::text("只在私有频道里说")],
                    MessageState::Final,
                    None,
                    MessageMeta::default(),
                )
            })
            .unwrap();
        let wakes = store.read(|doc| doc.agents_to_wake(&private, &msg_in_private));
        assert!(wakes.is_empty(), "订阅了 general 的观察者不该被私有频道唤起: {wakes:?}");
        assert!(!wakes.iter().any(|(id, _)| id == &other));

        let general_ch = store.read(|doc| doc.channel(&general).unwrap().clone());
        let msg_in_general = store
            .mutate(|doc| {
                doc.push_message(
                    &general,
                    &admin_id,
                    vec![Block::text("随便聊聊")],
                    MessageState::Final,
                    None,
                    MessageMeta::default(),
                )
            })
            .unwrap();
        let wakes = store.read(|doc| doc.agents_to_wake(&general_ch, &msg_in_general));
        assert_eq!(wakes.len(), 1, "订阅频道里应唤起且只唤起一个: {wakes:?}");
        assert_eq!(wakes[0].0, watcher);
    }

    #[test]
    fn private_channel_hidden_from_non_members() {
        let (store, admin_id, _) = seeded();
        let bob = store
            .mutate(|doc| doc.add_member(Member::new_human("bob", "Bob")).map(|m| m.id.clone()))
            .unwrap();
        let secret = store
            .mutate(|doc| doc.create_channel("secret", ChannelKind::Private, vec![admin_id.clone()]))
            .unwrap();
        assert!(store.read(|doc| doc.visible_channels(&admin_id).iter().any(|c| c.id == secret.id)));
        assert!(!store.read(|doc| doc.visible_channels(&bob).iter().any(|c| c.id == secret.id)));
    }

    #[test]
    fn channel_messages_pagination() {
        let (store, admin_id, ch_id) = seeded();
        for i in 0..5 {
            store
                .mutate(|doc| {
                    doc.push_message(
                        &ch_id,
                        &admin_id,
                        vec![Block::text(format!("m{i}"))],
                        MessageState::Final,
                        None,
                        MessageMeta::default(),
                    )
                })
                .unwrap();
        }
        let (latest, more) = store.read(|doc| doc.channel_messages(&ch_id, None, 2));
        assert_eq!(latest.len(), 2);
        assert!(more);
        assert_eq!(latest[1].plain_text(), "m4");
        let (older, more2) = store.read(|doc| doc.channel_messages(&ch_id, Some(latest[0].seq), 2));
        assert_eq!(older.len(), 2);
        assert!(more2, "前面还有 m0");
        assert_eq!(older[1].plain_text(), "m2");
    }
}
