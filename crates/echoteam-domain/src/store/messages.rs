//! 消息、流式增量、未读与搜索。
//!
//! ## 为什么 seq 必须由数据库分配
//!
//! `seq` 是频道内单调水位，客户端靠它排序、补拉、算未读。如果由应用层
//! `max(seq)+1` 算出来再插入，两个并发发送会拿到同一个值（`UNIQUE(channel_id,
//! seq)` 会拒绝其中一个——那还算好的）；更糟的是重试路径可能插进重复。
//! 所以这里在**同一个事务**里读 `channels.last_seq`、`+1`、写回、再插消息。
//!
//! ## 搜索为什么用 LIKE 而不是 FTS5
//!
//! SQLite 的 FTS5 对中文没有分词支持（`unicode61` 只按空格/标点切词，整句中文
//! 会变成一个 token），配 `trigram` 分词器又要求 3 字以上且索引膨胀数倍。
//! 本产品的消息量级（单工作区十万级）下，`LIKE '%词%'` 配合频道/时间范围过滤
//! 已经够快，且**中文子串匹配天然正确**。等真需要相关性排序时再上 FTS5 + 外部
//! 分词器，那是另一件事。

use rusqlite::{Row, TransactionBehavior};

use crate::id::{mint, now_millis};
use crate::model::{Block, Message, MessageMeta, MessageState};

use super::{json_col, to_json, Store, StoreError};

const MESSAGE_COLS: &str = "id, channel_id, seq, sender_id, blocks, state, created_at, \
                            updated_at, reply_to, agent_run, mentions, depth, edited_at, deleted_at, \
                            client_msg_id";

fn map_message(row: &Row<'_>) -> Result<Message, StoreError> {
    let blocks_json: String = row.get(4)?;
    let blocks: Vec<Block> = serde_json::from_str(&blocks_json).unwrap_or_default();
    let state: String = row.get(5)?;
    let mentions: Vec<String> = json_col(row, 10)?.unwrap_or_default();
    Ok(Message {
        id: row.get(0)?,
        channel_id: row.get(1)?,
        seq: row.get::<_, i64>(2)? as u64,
        sender_id: row.get(3)?,
        blocks,
        state: match state.as_str() {
            "streaming" => MessageState::Streaming,
            "cancelled" => MessageState::Cancelled,
            "failed" => MessageState::Failed,
            "deleted" => MessageState::Deleted,
            _ => MessageState::Final,
        },
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
        reply_to: row.get(8)?,
        meta: MessageMeta {
            agent_run: json_col(row, 9)?,
            mentions,
            client_msg_id: row.get(14)?,
        },
        depth: row.get::<_, i64>(11)? as i32,
        edited_at: row.get(12)?,
        deleted_at: row.get(13)?,
    })
}

/// 插入消息时要带的可选字段。
#[derive(Debug, Default, Clone)]
pub struct NewMessage {
    pub reply_to: Option<String>,
    pub meta: MessageMeta,
    /// 触发链深度（0 = 人类发言；Agent 回应时 = 触发消息 depth + 1）。
    pub depth: i32,
}

/// 仅首次插入者负责广播、唤醒等提交后操作。
pub struct MessageWrite {
    pub message: Message,
    pub inserted: bool,
}

impl Store {
    // ───────────────── 读 ─────────────────

    pub fn message(&self, id: &str) -> Option<Message> {
        self.query_one(
            &format!("SELECT {MESSAGE_COLS} FROM messages WHERE id = ?1"),
            [id],
            map_message,
        )
        .ok()
        .flatten()
    }

    /// 频道内消息，升序。
    ///
    /// `before_seq` 为 `Some` 时取更早的一页（分页向下翻历史）；
    /// 为 `None` 时取最新 `limit` 条。返回值第二项表示"还有更早的"。
    pub fn channel_messages(
        &self,
        channel_id: &str,
        before_seq: Option<u64>,
        limit: usize,
    ) -> (Vec<Message>, bool) {
        let limit = limit.clamp(1, 500) as i64;
        // 先按倒序取 limit+1 条，再反转——这样才知道有没有更多
        let mut rows = self
            .query_all(
                &format!(
                    "SELECT {MESSAGE_COLS} FROM messages WHERE channel_id = ?1 \
                     AND (?2 IS NULL OR seq < ?2) ORDER BY seq DESC LIMIT ?3"
                ),
                rusqlite::params![
                    channel_id,
                    before_seq.map(|s| s as i64),
                    limit + 1
                ],
                map_message,
            )
            .unwrap_or_default();
        let has_more = rows.len() as i64 > limit;
        if has_more {
            rows.truncate(limit as usize);
        }
        rows.reverse();
        (rows, has_more)
    }

    /// 某条消息的全部回复（线程视图）。
    pub fn replies_to(&self, message_id: &str) -> Vec<Message> {
        self.query_all(
            &format!(
                "SELECT {MESSAGE_COLS} FROM messages WHERE reply_to = ?1 ORDER BY seq ASC"
            ),
            [message_id],
            map_message,
        )
        .unwrap_or_default()
    }

    // ───────────────── 写 ─────────────────

    /// 追加消息：分配 seq、推进频道水位、更新最后活跃时间（同一事务）。
    pub fn insert_message(
        &self,
        workspace_id: &str,
        channel_id: &str,
        sender_id: &str,
        blocks: Vec<Block>,
        state: MessageState,
        extra: NewMessage,
    ) -> Result<Message, StoreError> {
        self.insert_message_once(workspace_id, channel_id, sender_id, blocks, state, extra)
            .map(|write| write.message)
    }

    /// 有客户端 ID 时按频道和发送者去重；无 ID 时始终追加。
    pub fn insert_message_once(
        &self,
        workspace_id: &str,
        channel_id: &str,
        sender_id: &str,
        blocks: Vec<Block>,
        state: MessageState,
        extra: NewMessage,
    ) -> Result<MessageWrite, StoreError> {
        self.insert_with_dispatch(workspace_id, channel_id, sender_id, blocks, state, extra, &[], &[])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_with_dispatch(
        &self,
        workspace_id: &str,
        channel_id: &str,
        sender_id: &str,
        blocks: Vec<Block>,
        state: MessageState,
        extra: NewMessage,
        attachments: &[String],
        targets: &[String],
    ) -> Result<MessageWrite, StoreError> {
        // EchoTeam 是 QQ 式的输入 / 输出口：思考过程与工具调用是 Agent 的内部过程，
        // 不是聊天内容——任何入库路径都不落盘（不广播、不下发、不进历史）。
        let blocks: Vec<Block> = blocks.into_iter().filter(|b| !b.is_internal()).collect();
        let blocks_json = to_json(&blocks)?;
        let agent_run_json = match &extra.meta.agent_run {
            Some(r) => Some(to_json(r)?),
            None => None,
        };
        let mentions_json = to_json(&extra.meta.mentions)?;
        // 先取得 SQLite 写锁再查重，避免不同连接同时读到未命中后竞争升级锁。
        self.tx_with_behavior(TransactionBehavior::Immediate, |tx| {
            if let Some(cid) = &extra.meta.client_msg_id {
                // 旧库可能已有重复：保留所有历史和 seq，重试稳定返回最早的一条。
                let mut stmt = tx.prepare(&format!(
                    "SELECT {MESSAGE_COLS} FROM messages WHERE channel_id = ?1 \
                     AND sender_id = ?2 AND client_msg_id = ?3 ORDER BY seq LIMIT 1"
                ))?;
                let mut rows = stmt.query(rusqlite::params![channel_id, sender_id, cid])?;
                if let Some(row) = rows.next()? {
                    let message = map_message(row)?;
                    return Ok(MessageWrite { message, inserted: false });
                }
            }
            let id = mint("msg");
            let now = now_millis();
            let current: i64 = tx.query_row(
                "SELECT last_seq FROM channels WHERE id = ?1",
                [channel_id],
                |row| row.get(0),
            )?;
            let seq = current + 1;
            let changed = tx.execute(
                "UPDATE channels SET last_seq = ?2, last_message_at = ?3 WHERE id = ?1",
                rusqlite::params![channel_id, seq, now],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("频道 {channel_id}")));
            }
            tx.execute(
                "INSERT INTO messages (id, workspace_id, channel_id, seq, sender_id, blocks, state, \
                 created_at, updated_at, reply_to, agent_run, mentions, client_msg_id, depth) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                rusqlite::params![
                    id,
                    workspace_id,
                    channel_id,
                    seq,
                    sender_id,
                    blocks_json,
                    state_str(state),
                    now,
                    now,
                    extra.reply_to,
                    agent_run_json,
                    mentions_json,
                    extra.meta.client_msg_id,
                    extra.depth as i64,
                ],
            )?;
            for attachment in attachments {
                tx.execute(
                    "UPDATE attachments SET message_id=?1 WHERE id=?2 AND message_id IS NULL \
                     AND workspace_id=?3 AND uploader_id=?4 AND (channel_id IS NULL OR channel_id=?5)",
                    rusqlite::params![id, attachment, workspace_id, sender_id, channel_id],
                )?;
            }
            for agent in targets {
                super::tasks::enqueue(tx, &id, agent)?;
            }
            let message = Message {
                id,
                channel_id: channel_id.to_string(),
                seq: seq as u64,
                sender_id: sender_id.to_string(),
                blocks,
                state,
                created_at: now,
                updated_at: now,
                reply_to: extra.reply_to,
                meta: extra.meta,
                depth: extra.depth,
                edited_at: None,
                deleted_at: None,
            };
            Ok(MessageWrite { message, inserted: true })
        })
    }

    /// 追加增量到某个 text/reasoning 块。
    ///
    /// 读-改-写在**同一事务**里完成：并发两个 delta 落到同一块时，SQLite 的
    /// 写锁保证不会丢更新（否则流式输出会出现"某些字消失"）。
    pub fn apply_delta(
        &self,
        message_id: &str,
        block_index: usize,
        delta: &str,
    ) -> Result<(), StoreError> {
        use std::sync::atomic::Ordering::Relaxed;
        let start = std::time::Instant::now();
        let result = self.tx(|tx| {
            let raw: String = tx.query_row(
                "SELECT blocks FROM messages WHERE id = ?1",
                [message_id],
                |row| row.get(0),
            )?;
            let mut blocks: Vec<Block> = serde_json::from_str(&raw)?;
            match blocks.get_mut(block_index) {
                Some(Block::Text { text }) | Some(Block::Reasoning { text }) => {
                    text.push_str(delta);
                }
                Some(_) => {
                    return Err(StoreError::Rejected(format!(
                        "块 {block_index} 不支持增量追加"
                    )))
                }
                None => return Err(StoreError::NotFound(format!("块 {block_index}"))),
            }
            let json = to_json(&blocks)?;
            tx.execute(
                "UPDATE messages SET blocks = ?2, updated_at = ?3 WHERE id = ?1",
                rusqlite::params![message_id, json, now_millis()],
            )?;
            Ok(json.len() as u64)
        });
        let perf = &self.perf;
        perf.delta_ns.fetch_add(start.elapsed().as_nanos() as u64, Relaxed);
        perf.delta_input_bytes.fetch_add(delta.len() as u64, Relaxed);
        match result {
            Ok(bytes) => {
                perf.delta_json_bytes.fetch_add(bytes, Relaxed);
                perf.delta_ok.fetch_add(1, Relaxed);
                Ok(())
            }
            Err(err) => {
                perf.delta_err.fetch_add(1, Relaxed);
                Err(err)
            }
        }
    }

    /// 追加新块，返回下标。
    pub fn push_block(&self, message_id: &str, block: Block) -> Result<usize, StoreError> {
        self.tx(|tx| {
            let raw: String = tx.query_row(
                "SELECT blocks FROM messages WHERE id = ?1",
                [message_id],
                |row| row.get(0),
            )?;
            let mut blocks: Vec<Block> = serde_json::from_str(&raw)?;
            blocks.push(block);
            let index = blocks.len() - 1;
            tx.execute(
                "UPDATE messages SET blocks = ?2, updated_at = ?3 WHERE id = ?1",
                rusqlite::params![message_id, to_json(&blocks)?, now_millis()],
            )?;
            Ok(index)
        })
    }

    pub fn set_block(
        &self,
        message_id: &str,
        block_index: usize,
        block: Block,
    ) -> Result<(), StoreError> {
        self.tx(|tx| {
            let raw: String = tx.query_row(
                "SELECT blocks FROM messages WHERE id = ?1",
                [message_id],
                |row| row.get(0),
            )?;
            let mut blocks: Vec<Block> = serde_json::from_str(&raw)?;
            match blocks.get_mut(block_index) {
                Some(slot) => *slot = block,
                None => return Err(StoreError::NotFound(format!("块 {block_index}"))),
            }
            tx.execute(
                "UPDATE messages SET blocks = ?2, updated_at = ?3 WHERE id = ?1",
                rusqlite::params![message_id, to_json(&blocks)?, now_millis()],
            )?;
            Ok(())
        })
    }

    /// 整体替换块（用户编辑 / Agent 重写整条）。
    pub fn replace_blocks(
        &self,
        message_id: &str,
        blocks: Vec<Block>,
        mentions: Vec<String>,
    ) -> Result<Message, StoreError> {
        // 同 insert_message：内部过程块不落盘（编辑时客户端即使带回来也丢掉）。
        let blocks: Vec<Block> = blocks.into_iter().filter(|b| !b.is_internal()).collect();
        let now = now_millis();
        self.tx(|tx| {
            let changed = tx.execute(
                "UPDATE messages SET blocks = ?2, mentions = ?3, updated_at = ?4, edited_at = ?4 \
                 WHERE id = ?1",
                rusqlite::params![message_id, to_json(&blocks)?, to_json(&mentions)?, now],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("消息 {message_id}")));
            }
            Ok(())
        })?;
        self.message(message_id)
            .ok_or_else(|| StoreError::NotFound(format!("消息 {message_id}")))
    }

    pub fn set_message_state(
        &self,
        message_id: &str,
        state: MessageState,
    ) -> Result<Message, StoreError> {
        {
            let conn = self.conn();
            let changed = conn.execute(
                "UPDATE messages SET state = ?2, updated_at = ?3 WHERE id = ?1",
                rusqlite::params![message_id, state_str(state), now_millis()],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("消息 {message_id}")));
            }
        }
        self.message(message_id)
            .ok_or_else(|| StoreError::NotFound(format!("消息 {message_id}")))
    }

    /// 撤回消息（软删）：清空正文、状态转 `Deleted`、留 `deleted_at`。
    ///
    /// 为什么不物理删：客户端可能缓存了旧消息，广播"已撤回"要能对上 id；
    /// 而且 `seq` 序列不能出现空洞（否则前端补拉会以为丢帧）。
    pub fn recall_message(&self, message_id: &str) -> Result<Message, StoreError> {
        let now = now_millis();
        let notice = to_json(&vec![Block::notice("此消息已被撤回")])?;
        // 锁必须在读回之前释放：`message()` 会再取同一把锁，Mutex 不可重入。
        {
            let conn = self.conn();
            let changed = conn.execute(
                "UPDATE messages SET blocks = ?2, state = 'deleted', deleted_at = ?3, \
                 updated_at = ?3, mentions = '[]' WHERE id = ?1",
                rusqlite::params![message_id, notice, now],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("消息 {message_id}")));
            }
        }
        self.message(message_id)
            .ok_or_else(|| StoreError::NotFound(format!("消息 {message_id}")))
    }

    // ───────────────── 未读与搜索 ─────────────────

    /// 某成员在某频道的已读水位（没有记录 = 0）。
    pub fn read_seq(&self, member_id: &str, channel_id: &str) -> u64 {
        self.query_one(
            "SELECT seq FROM read_cursors WHERE member_id = ?1 AND channel_id = ?2",
            rusqlite::params![member_id, channel_id],
            |row| Ok(row.get::<_, i64>(0)? as u64),
        )
        .ok()
        .flatten()
        .unwrap_or(0)
    }

    /// 推进读游标（只前移，不回退）。
    pub fn advance_read(&self, member_id: &str, channel_id: &str, seq: u64) -> bool {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO read_cursors (member_id, channel_id, seq, updated_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(member_id, channel_id) DO UPDATE SET seq = MAX(read_cursors.seq, ?3), \
             updated_at = ?4",
            rusqlite::params![member_id, channel_id, seq as i64, now_millis()],
        )
        .is_ok()
    }

    /// 未读条数与"第一条未读的 seq"（前端显示红点 + 跳转定位）。
    pub fn unread(&self, member_id: &str, channel_id: &str) -> (u64, u64) {
        let read = self.read_seq(member_id, channel_id);
        let row = self.query_one(
            "SELECT COUNT(*), MIN(seq) FROM messages WHERE channel_id = ?1 AND seq > ?2 \
             AND sender_id != ?3 AND state != 'deleted'",
            rusqlite::params![channel_id, read as i64, member_id],
            |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, Option<i64>>(1)?)),
        );
        match row.ok().flatten() {
            Some((count, first)) => (count, first.map(|s| s as u64).unwrap_or(0)),
            None => (0, 0),
        }
    }

    /// 工作区里所有可见频道的未读汇总：`(channel_id, count, first_unread_seq)`。
    ///（侧栏一次拉完，避免 N+1 次请求。）
    ///
    /// **可见性只认 [`Store::visible_channels`]**——与频道列表 / 搜索 / WS
    /// 快照同一口径：成员、直接授权、团队授权、用户组授权都算数；授权撤销、
    /// 被移出私有频道、频道归档、账号停用都会立刻从这里消失。之前这里自己
    /// 写了一份 `kind = 'public' OR EXISTS channel_members` 的 SQL，和列表
    /// 口径对不上——"有授权能读到消息，未读却永远 0"、"归档了红点还在"。
    /// 现在不再有第二份规则：候选频道直接取 `visible_channels` 的结果。
    ///
    /// 仍然是**一次聚合查询**：`visible_channels` 内部的授权表/成员列表都已
    /// 批量取（查询数不随频道数增长），这里再用一条 SQL 拿全部可见频道的
    /// `COUNT` + `MIN(seq)`——不是逐频道调 `unread()` 的 N+1。
    ///
    /// 没有未读的可见频道也返回一条 `count = 0, first_seq = 0`：汇总帧是
    /// 全量替换，客户端靠它把已经消掉的红点清掉。
    pub fn unread_summary(&self, workspace_id: &str, member_id: &str) -> Vec<(String, u64, u64)> {
        let visible = self.visible_channels(workspace_id, member_id);
        if visible.is_empty() {
            return Vec::new();
        }
        let ids: Vec<&str> = visible.iter().map(|c| c.id.as_str()).collect();
        let ids_json = serde_json::to_string(&ids).unwrap_or_else(|_| "[]".into());
        let rows: Vec<(String, u64, u64)> = self
            .query_all(
                "SELECT m.channel_id, COUNT(*), MIN(m.seq) FROM messages m \
                 LEFT JOIN read_cursors r ON r.channel_id = m.channel_id \
                      AND r.member_id = ?2 \
                 WHERE m.channel_id IN (SELECT value FROM json_each(?1)) \
                   AND m.seq > COALESCE(r.seq, 0) \
                   AND m.sender_id != ?2 AND m.state != 'deleted' \
                 GROUP BY m.channel_id",
                rusqlite::params![ids_json, member_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)? as u64,
                        row.get::<_, Option<i64>>(2)?.unwrap_or(0) as u64,
                    ))
                },
            )
            .unwrap_or_default();
        let mut by_channel: std::collections::HashMap<String, (u64, u64)> =
            rows.into_iter().map(|(id, c, f)| (id, (c, f))).collect();
        // 以可见频道为准（顺序也沿用频道列表：DM 在前、按活跃时间倒序），
        // 没有任何未读的补 (0, 0)。
        visible
            .into_iter()
            .map(|c| {
                let (count, first) = by_channel.remove(&c.id).unwrap_or((0, 0));
                (c.id, count, first)
            })
            .collect()
    }

    /// 搜索消息。
    ///
    /// 只搜调用方可见的频道（`channel_ids` 由调用方用 [`Store::visible_channels`]
    /// 算出后传入）——把可见性判定留在上层，这里不做第二份真相。
    pub fn search_messages(
        &self,
        channel_ids: &[String],
        query: &str,
        limit: usize,
    ) -> Vec<Message> {
        if channel_ids.is_empty() {
            return Vec::new();
        }
        let pattern = format!("%{}%", escape_like(query));
        // 频道 id 用 JSON 数组传入，配合 json_each 展开——避免动态拼 SQL
        let ids_json = serde_json::to_string(channel_ids).unwrap_or_else(|_| "[]".into());
        self.query_all(
            &format!(
                "SELECT {MESSAGE_COLS} FROM messages \
                 WHERE channel_id IN (SELECT value FROM json_each(?1)) \
                   AND state != 'deleted' \
                   AND blocks LIKE ?2 ESCAPE '\\' \
                 ORDER BY created_at DESC LIMIT ?3"
            ),
            rusqlite::params![ids_json, pattern, limit.clamp(1, 200) as i64],
            map_message,
        )
        .unwrap_or_default()
    }

    /// 某个成员发出的消息在哪些频道里出现（个人视图）。
    pub fn messages_by_sender(&self, workspace_id: &str, sender_id: &str, limit: usize) -> Vec<Message> {
        self.query_all(
            &format!(
                "SELECT {MESSAGE_COLS} FROM messages WHERE workspace_id = ?1 AND sender_id = ?2 \
                 AND state != 'deleted' ORDER BY created_at DESC LIMIT ?3"
            ),
            rusqlite::params![workspace_id, sender_id, limit.clamp(1, 200) as i64],
            map_message,
        )
        .unwrap_or_default()
    }
}

fn state_str(state: MessageState) -> &'static str {
    match state {
        MessageState::Streaming => "streaming",
        MessageState::Final => "final",
        MessageState::Cancelled => "cancelled",
        MessageState::Failed => "failed",
        MessageState::Deleted => "deleted",
    }
}

/// 转义 LIKE 的通配符，避免用户输入的 `%` 变成"匹配一切"。
fn escape_like(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ChannelKind;

    fn setup() -> (Store, String, String, String) {
        let store = Store::in_memory();
        let (ws, owner, general) = store
            .bootstrap_workspace("T", "admin", "pw")
            .expect("bootstrap");
        (store, ws.id, owner.id, general.id)
    }

    #[test]
    fn seq_is_monotonic_and_messages_ordered() {
        let (store, ws, owner, channel) = setup();
        for i in 0..5 {
            store
                .insert_message(
                    &ws,
                    &channel,
                    &owner,
                    vec![Block::text(format!("m{i}"))],
                    MessageState::Final,
                    NewMessage::default(),
                )
                .unwrap();
        }
        let (messages, more) = store.channel_messages(&channel, None, 3);
        assert_eq!(messages.len(), 3);
        assert!(more);
        assert_eq!(messages[2].plain_text(), "m4");
        assert_eq!(messages[2].seq, 5);
        let (older, more2) = store.channel_messages(&channel, Some(messages[0].seq), 3);
        assert_eq!(older.len(), 2);
        assert!(!more2);
        assert_eq!(older[0].plain_text(), "m0");
    }

    #[test]
    fn performance_counts_attempts_and_committed_bytes() {
        let (store, ws, owner, channel) = setup();
        let msg = store.insert_message(
            &ws, &channel, &owner, vec![Block::text("")],
            MessageState::Streaming, NewMessage::default(),
        ).unwrap();
        let before = store.performance();
        store.apply_delta(&msg.id, 0, "中").unwrap();
        store.apply_delta(&msg.id, 0, "\n").unwrap();
        assert!(store.apply_delta(&msg.id, 1, "x").is_err());
        let after = store.performance();
        for key in ["lock_count", "tx_count"] {
            assert_eq!(after[key], before[key].as_u64().unwrap() + 3);
        }
        assert_eq!(after["delta_ok"], 2);
        assert_eq!(after["delta_err"], 1);
        assert_eq!(after["delta_input_bytes"], 5);
        let bytes = to_json(&[Block::text("中")]).unwrap().len()
            + to_json(&[Block::text("中\n")]).unwrap().len();
        assert_eq!(after["delta_json_bytes"], bytes);
        for key in ["lock_wait_ns", "tx_ns", "delta_ns"] {
            assert!(after[key].as_u64().unwrap() >= before[key].as_u64().unwrap());
        }
        let other = Store::in_memory().performance();
        assert!(other.as_object().unwrap().values().all(|v| v == 0));
    }

    #[test]
    fn delta_and_blocks_roundtrip() {
        let (store, ws, owner, channel) = setup();
        let msg = store
            .insert_message(
                &ws,
                &channel,
                &owner,
                vec![Block::Text { text: String::new() }],
                MessageState::Streaming,
                NewMessage::default(),
            )
            .unwrap();
        store.apply_delta(&msg.id, 0, "你好").unwrap();
        store.apply_delta(&msg.id, 0, "世界").unwrap();
        let idx = store
            .push_block(&msg.id, Block::reasoning("思考"))
            .unwrap();
        assert_eq!(idx, 1);
        let reloaded = store.message(&msg.id).unwrap();
        assert_eq!(reloaded.blocks[0], Block::Text { text: "你好世界".into() });
        assert_eq!(reloaded.blocks[1], Block::reasoning("思考"));
        // reasoning 块同样支持流式追加（Agent 的思考过程就是流式的）
        store.apply_delta(&msg.id, 1, "中").unwrap();
        assert_eq!(
            store.message(&msg.id).unwrap().blocks[1],
            Block::reasoning("思考中")
        );
        // 工具块不支持文本追加：报错而不是静默吞掉
        store
            .push_block(
                &msg.id,
                Block::Tool {
                    call_id: "c1".into(),
                    name: "clock".into(),
                    input: "x".into(),
                    output: None,
                    status: crate::model::ToolStatus::Running,
                    error: None,
                },
            )
            .unwrap();
        assert!(store.apply_delta(&msg.id, 2, "x").is_err());
    }

    #[test]
    fn unread_counts_exclude_own_messages() {
        let (store, ws, owner, channel) = setup();
        let bob = crate::model::Member::new_human("bob", "Bob").in_workspace(&ws);
        store.add_member(&bob).unwrap();
        store
            .insert_message(&ws, &channel, &owner, vec![Block::text("a")], MessageState::Final, NewMessage::default())
            .unwrap();
        store
            .insert_message(&ws, &channel, &owner, vec![Block::text("b")], MessageState::Final, NewMessage::default())
            .unwrap();
        store
            .insert_message(&ws, &channel, &bob.id, vec![Block::text("我自己的")], MessageState::Final, NewMessage::default())
            .unwrap();
        let (count, first) = store.unread(&bob.id, &channel);
        assert_eq!(count, 2, "只算别人的消息");
        assert_eq!(first, 1);
        // 推进到第二条后剩 0
        store.advance_read(&bob.id, &channel, 2);
        assert_eq!(store.unread(&bob.id, &channel).0, 0);
        // 游标不回退
        store.advance_read(&bob.id, &channel, 1);
        assert_eq!(store.read_seq(&bob.id, &channel), 2);
    }

    #[test]
    fn search_respects_channel_scope_and_escapes_wildcards() {
        let (store, ws, owner, general) = setup();
        let private = store
            .create_channel(&ws, "secret", ChannelKind::Private, vec![owner.clone()])
            .unwrap();
        store
            .insert_message(&ws, &general, &owner, vec![Block::text("部署文档在这里")], MessageState::Final, NewMessage::default())
            .unwrap();
        store
            .insert_message(&ws, &private.id, &owner, vec![Block::text("部署密钥在这里")], MessageState::Final, NewMessage::default())
            .unwrap();

        let only_general = store.search_messages(std::slice::from_ref(&general), "部署", 10);
        assert_eq!(only_general.len(), 1);
        assert!(only_general[0].plain_text().contains("文档"));

        let both = store.search_messages(&[general.clone(), private.id.clone()], "部署", 10);
        assert_eq!(both.len(), 2);

        // % 不应变成通配符
        assert!(store.search_messages(&[general], "%", 10).is_empty());
    }

    #[test]
    fn recall_keeps_seq_and_hides_content() {
        let (store, ws, owner, channel) = setup();
        let msg = store
            .insert_message(&ws, &channel, &owner, vec![Block::text("机密")], MessageState::Final, NewMessage::default())
            .unwrap();
        let recalled = store.recall_message(&msg.id).unwrap();
        assert_eq!(recalled.state, MessageState::Deleted);
        assert!(recalled.deleted_at.is_some());
        assert!(!recalled.plain_text().contains("机密"), "正文必须清空");
        assert_eq!(recalled.seq, msg.seq, "seq 不能变，否则补拉会以为丢帧");
    }

    fn send(store: &Store, ws: &str, channel: &str, sender: &str) -> MessageWrite {
        let mut extra = NewMessage::default();
        extra.meta.client_msg_id = Some("local-1".into());
        store
            .insert_message_once(ws, channel, sender, vec![Block::text("retry")], MessageState::Final, extra)
            .unwrap()
    }

    #[test]
    fn client_msg_id_is_sender_scoped() {
        let (store, ws, owner, channel) = setup();
        let bob = crate::model::Member::new_human("bob", "Bob").in_workspace(&ws);
        store.add_member(&bob).unwrap();
        let a = send(&store, &ws, &channel, &owner);
        let b = send(&store, &ws, &channel, &bob.id);
        assert!(a.inserted && b.inserted);
        assert_ne!(a.message.id, b.message.id);
        assert_eq!(send(&store, &ws, &channel, &bob.id).message.id, b.message.id);
        assert_eq!(store.channel(&channel).unwrap().last_seq, 2);
    }

    #[test]
    fn client_msg_id_concurrent_connections_and_legacy_duplicates() {
        let path = std::env::temp_dir().join(format!("{}.sqlite", mint("retry")));
        let store = Store::open(Some(path.clone())).unwrap();
        let (ws, owner, ch) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let peer = Store::open(Some(path.clone())).unwrap();
        let gate = std::sync::Barrier::new(2);
        let race = |db: &Store| {
            gate.wait();
            send(db, &ws.id, &ch.id, &owner.id)
        };
        let (a, b) = std::thread::scope(|scope| {
            let other = scope.spawn(|| race(&peer));
            (race(&store), other.join().unwrap())
        });
        assert_ne!(a.inserted, b.inserted);
        assert_eq!(a.message.id, b.message.id);
        assert_eq!(store.channel(&ch.id).unwrap().last_seq, 1);
        drop(peer);

        // 模拟旧版本已落库的重复消息，重开后仍可独立读取。
        let second = store.insert_message(&ws.id, &ch.id, &owner.id, vec![Block::text("old")],
            MessageState::Final, NewMessage::default()).unwrap();
        store.tx(|tx| {
            tx.execute("UPDATE messages SET client_msg_id = 'local-1' WHERE id = ?1", [&second.id])?;
            Ok(())
        }).unwrap();
        drop(store);
        let reopened = Store::open(Some(path.clone())).unwrap();
        let retry = send(&reopened, &ws.id, &ch.id, &owner.id);
        assert!(!retry.inserted);
        assert_eq!(retry.message.id, a.message.id);
        assert_eq!(reopened.message(&second.id).unwrap().seq, 2);
        assert_eq!(reopened.channel(&ch.id).unwrap().last_seq, 2);
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn client_msg_id_is_idempotent_lookup() {
        let (store, ws, owner, channel) = setup();
        let mut extra = NewMessage::default();
        extra.meta.client_msg_id = Some("local-1".into());
        let msg = store
            .insert_message(&ws, &channel, &owner, vec![Block::text("hi")], MessageState::Final, extra)
            .unwrap();
        let retry = send(&store, &ws, &channel, &owner);
        assert!(!retry.inserted);
        let found = retry.message;
        assert_eq!(found.id, msg.id);
        assert_eq!(found.meta.client_msg_id.as_deref(), Some("local-1"));
        // `message()` 现在一次查询就把 client_msg_id 带回来（之前是二次查询）
        assert_eq!(
            store.message(&msg.id).unwrap().meta.client_msg_id.as_deref(),
            Some("local-1")
        );
    }

    /// 未读汇总必须与 `visible_channels` 同一口径：授权（直接 / 团队）、
    /// 授权撤销、成员进出私有频道，都要同步反映到未读汇总里。
    #[test]
    fn unread_summary_matches_visible_channels() {
        use crate::model::{ChannelPermission, GrantSubject};

        let (store, ws, owner, general) = setup();
        let bob = crate::model::Member::new_human("bob", "Bob").in_workspace(&ws);
        store.add_member(&bob).unwrap();
        let secret = store
            .create_channel(&ws, "secret", ChannelKind::Private, vec![owner.clone()])
            .unwrap();
        for text in ["s1", "s2"] {
            store
                .insert_message(&ws, &secret.id, &owner, vec![Block::text(text)], MessageState::Final, NewMessage::default())
                .unwrap();
        }

        let has = |member_id: &str, channel_id: &str| -> Option<(u64, u64)> {
            store
                .unread_summary(&ws, member_id)
                .into_iter()
                .find(|(id, _, _)| id == channel_id)
                .map(|(_, count, first)| (count, first))
        };

        // 可见但没有未读的频道也要在汇总里（count=0），客户端靠它清红点
        assert_eq!(has(&bob.id, &general), Some((0, 0)), "公开频道可见，未读为 0");
        // 不是成员、也没有授权：列表看不到 -> 未读汇总里也不能有（否则泄露私有频道）
        assert_eq!(has(&bob.id, &secret.id), None);
        assert!(store.visible_channels(&ws, &bob.id).iter().all(|c| c.id != secret.id));

        // 直接授 read 后：列表可见，未读汇总同时出现，且 count/first_seq 准确
        store
            .add_channel_grant(&secret.id, GrantSubject::Member, &bob.id, ChannelPermission::Read)
            .unwrap();
        assert!(store.visible_channels(&ws, &bob.id).iter().any(|c| c.id == secret.id));
        assert_eq!(has(&bob.id, &secret.id), Some((2, 1)), "授权后能读 -> 未读必须算出来");

        // 撤回授权：立即从列表和未读汇总一起消失
        store
            .remove_channel_grant(&secret.id, GrantSubject::Member, &bob.id, ChannelPermission::Read)
            .unwrap();
        assert_eq!(has(&bob.id, &secret.id), None);
        assert!(store.visible_channels(&ws, &bob.id).iter().all(|c| c.id != secret.id));

        // 团队授权同样生效；退出团队就不再算数
        let team = store.create_team(&ws, "研发", None).unwrap();
        store.add_team_member(&team.id, &bob.id).unwrap();
        store
            .add_channel_grant(&secret.id, GrantSubject::Team, &team.id, ChannelPermission::Read)
            .unwrap();
        assert_eq!(has(&bob.id, &secret.id), Some((2, 1)), "团队授权 -> 未读跟着出来");
        store.remove_team_member(&team.id, &bob.id).unwrap();
        assert_eq!(has(&bob.id, &secret.id), None, "退出团队 -> 未读立即消失");

        // 被加进私有频道 = 成员可见；被移出后可见性和未读一起消失
        store.add_channel_members(&secret.id, std::slice::from_ref(&bob.id)).unwrap();
        assert_eq!(has(&bob.id, &secret.id), Some((2, 1)));
        store.remove_channel_member(&secret.id, &bob.id).unwrap();
        assert_eq!(has(&bob.id, &secret.id), None);

        // 自己的消息不算未读（在可读的前提下）
        store.add_channel_members(&secret.id, std::slice::from_ref(&bob.id)).unwrap();
        store
            .insert_message(&ws, &secret.id, &bob.id, vec![Block::text("mine")], MessageState::Final, NewMessage::default())
            .unwrap();
        assert_eq!(has(&bob.id, &secret.id), Some((2, 1)), "自己发的不计入未读");
    }

    /// 归档、停用这类"不查授权表也会变"的状态，未读汇总同样以
    /// `visible_channels` 为准，不能残留红点。
    #[test]
    fn unread_summary_hides_archived_channels_and_disabled_members() {
        let (store, ws, owner, general) = setup();
        let bob = crate::model::Member::new_human("bob", "Bob").in_workspace(&ws);
        store.add_member(&bob).unwrap();
        store
            .insert_message(&ws, &general, &owner, vec![Block::text("hi")], MessageState::Final, NewMessage::default())
            .unwrap();

        let has = |member_id: &str| -> bool {
            store.unread_summary(&ws, member_id).iter().any(|(id, _, _)| id == &general)
        };
        assert!(has(&bob.id), "未归档时在汇总里");

        // 归档：从 `visible_channels` 消失 -> 未读汇总也消失（管理员同样不在汇总里）
        let mut channel = store.channel(&general).unwrap();
        channel.archived = true;
        store.update_channel(&channel).unwrap();
        assert!(store.visible_channels(&ws, &bob.id).iter().all(|c| c.id != general));
        assert!(!has(&bob.id), "归档频道不能继续冒红点");
        assert!(!has(&owner), "归档频道不在任何人的可见列表/未读汇总里");

        // 取消归档：恢复
        channel.archived = false;
        store.update_channel(&channel).unwrap();
        assert!(has(&bob.id));

        // 停用账号：`visible_channels` 为空 -> 未读汇总也必须为空
        let mut disabled = store.member(&bob.id).unwrap();
        disabled.disabled = true;
        store.update_member(&disabled).unwrap();
        assert!(store.visible_channels(&ws, &bob.id).is_empty());
        assert!(store.unread_summary(&ws, &bob.id).is_empty(), "停用账号不该拿到任何未读汇总");
    }

    #[test]
    fn internal_process_blocks_are_never_stored() {
        let (store, ws, owner, channel) = setup();
        let tool = Block::Tool {
            call_id: "c1".into(),
            name: "clock".into(),
            input: "x".into(),
            output: None,
            status: crate::model::ToolStatus::Running,
            error: None,
        };
        // 入库：思考 / 工具块被丢弃，只留正文
        let msg = store
            .insert_message(
                &ws,
                &channel,
                &owner,
                vec![Block::text("你好"), Block::reasoning("想"), tool.clone()],
                MessageState::Final,
                NewMessage::default(),
            )
            .unwrap();
        assert_eq!(store.message(&msg.id).unwrap().blocks, vec![Block::text("你好")]);

        // 编辑整份替换：同样丢弃（客户端即使带回来也不落盘）
        let edited = store
            .replace_blocks(
                &msg.id,
                vec![Block::reasoning("再想"), Block::text("改过"), tool.clone()],
                Vec::new(),
            )
            .unwrap();
        assert_eq!(edited.blocks, vec![Block::text("改过")]);

        // 老库里的历史数据：启动清理把内部过程块剔掉
        let legacy = serde_json::json!([
            {"type": "reasoning", "text": "旧思考"},
            {"type": "text", "text": "旧正文"},
            {"type": "tool", "call_id": "c9", "name": "x", "status": "succeeded"}
        ])
        .to_string();
        store
            .conn()
            .execute(
                "UPDATE messages SET blocks = ?2 WHERE id = ?1",
                rusqlite::params![msg.id, legacy],
            )
            .unwrap();
        crate::store::strip_internal_blocks(&store.conn()).unwrap();
        assert_eq!(store.message(&msg.id).unwrap().blocks, vec![Block::text("旧正文")]);
    }
}
