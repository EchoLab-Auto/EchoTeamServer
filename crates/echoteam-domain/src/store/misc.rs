//! 审批、审计、Webhook、推送、通话的读写。
//!
//! 这几张表都是"二级实体"：它们不参与消息主链路，但一旦丢失就会让某个
//! 功能静默失效（审批永远 pending、Webhook 不发、推送不到）。所以每次写入
//! 都显式返回受影响行数，调用方能判断"到底写进去了没有"。

use crate::id::{mint, now_millis};

use super::{Store, StoreError};

// ─────────────────────────── 工具审批（M2）───────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
}

impl ApprovalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalStatus::Pending => "pending",
            ApprovalStatus::Approved => "approved",
            ApprovalStatus::Rejected => "rejected",
            ApprovalStatus::Expired => "expired",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "approved" => ApprovalStatus::Approved,
            "rejected" => ApprovalStatus::Rejected,
            "expired" => ApprovalStatus::Expired,
            _ => ApprovalStatus::Pending,
        }
    }

    pub fn is_decided(self) -> bool {
        !matches!(self, ApprovalStatus::Pending)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRecord {
    pub id: String,
    pub workspace_id: String,
    pub channel_id: String,
    /// 产出这次审批请求的消息（Agent 已经开始流式输出）。
    pub message_id: Option<String>,
    pub task_id: String,
    pub agent_id: String,
    pub tool_name: String,
    pub tool_input: String,
    /// Agent 侧的工具调用 id：审批结果靠它找回等待中的 `request_approval`。
    pub call_id: String,
    pub status: ApprovalStatus,
    pub requested_at: i64,
    pub decided_at: Option<i64>,
    pub decided_by: Option<String>,
    pub note: Option<String>,
}

impl ApprovalRecord {
    pub fn new(
        workspace_id: &str,
        channel_id: &str,
        task_id: &str,
        agent_id: &str,
        tool_name: &str,
        tool_input: &str,
        call_id: &str,
    ) -> Self {
        Self {
            id: mint("apr"),
            workspace_id: workspace_id.to_string(),
            channel_id: channel_id.to_string(),
            message_id: None,
            task_id: task_id.to_string(),
            agent_id: agent_id.to_string(),
            tool_name: tool_name.to_string(),
            tool_input: tool_input.to_string(),
            call_id: call_id.to_string(),
            status: ApprovalStatus::Pending,
            requested_at: now_millis(),
            decided_at: None,
            decided_by: None,
            note: None,
        }
    }
}

impl Store {
    pub fn insert_approval(&self, record: &ApprovalRecord) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO approvals (id, workspace_id, channel_id, message_id, task_id, agent_id, \
             tool_name, tool_input, call_id, status, requested_at, decided_at, decided_by, note) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            rusqlite::params![
                record.id,
                record.workspace_id,
                record.channel_id,
                record.message_id,
                record.task_id,
                record.agent_id,
                record.tool_name,
                record.tool_input,
                record.call_id,
                record.status.as_str(),
                record.requested_at,
                record.decided_at,
                record.decided_by,
                record.note,
            ],
        )?;
        Ok(())
    }

    pub fn approval(&self, id: &str) -> Option<ApprovalRecord> {
        self.query_one(
            "SELECT id, workspace_id, channel_id, message_id, task_id, agent_id, tool_name, \
             tool_input, call_id, status, requested_at, decided_at, decided_by, note \
             FROM approvals WHERE id = ?1",
            [id],
            map_approval,
        )
        .ok()
        .flatten()
    }

    pub fn approvals_of(&self, workspace_id: &str, status: Option<ApprovalStatus>) -> Vec<ApprovalRecord> {
        match status {
            Some(s) => self.query_all(
                "SELECT id, workspace_id, channel_id, message_id, task_id, agent_id, tool_name, \
                 tool_input, call_id, status, requested_at, decided_at, decided_by, note \
                 FROM approvals WHERE workspace_id = ?1 AND status = ?2 ORDER BY requested_at DESC",
                rusqlite::params![workspace_id, s.as_str()],
                map_approval,
            ),
            None => self.query_all(
                "SELECT id, workspace_id, channel_id, message_id, task_id, agent_id, tool_name, \
                 tool_input, call_id, status, requested_at, decided_at, decided_by, note \
                 FROM approvals WHERE workspace_id = ?1 ORDER BY requested_at DESC",
                [workspace_id],
                map_approval,
            ),
        }
        .unwrap_or_default()
    }

    /// 决定一次审批。只有 `pending` 能改——重复点击不会覆盖第一次的决定。
    pub fn decide_approval(
        &self,
        id: &str,
        status: ApprovalStatus,
        decided_by: &str,
        note: Option<&str>,
    ) -> Result<ApprovalRecord, StoreError> {
        let changed = {
            let conn = self.conn();
            conn.execute(
                "UPDATE approvals SET status = ?2, decided_at = ?3, decided_by = ?4, note = ?5 \
                 WHERE id = ?1 AND status = 'pending'",
                rusqlite::params![id, status.as_str(), now_millis(), decided_by, note],
            )?
        };
        if changed == 0 {
            // 要么不存在，要么已被决定
            return match self.approval(id) {
                Some(record) if record.status.is_decided() => Err(StoreError::Rejected(
                    format!("审批已处理（{}）", record.status.as_str()),
                )),
                _ => Err(StoreError::NotFound(format!("审批 {id}"))),
            };
        }
        self.approval(id)
            .ok_or_else(|| StoreError::NotFound(format!("审批 {id}")))
    }

    /// 把超时未决的审批标成过期（后台任务定期跑）。
    ///
    /// 返回**本次真正从 `pending` 转成 `expired` 的记录**（`UPDATE ... RETURNING`）。
    /// 调用方据此精确通知 Agent，不需要再把全部工作区的审批拉一遍、拿
    /// `decided_at` 的时间窗口去猜"哪些是刚过期的"——那种做法在重启/多实例时
    /// 会重复通知，而且要读全表。
    ///
    /// 安全性：`WHERE status = 'pending'` 是条件更新，与 `decide_approval` 的
    /// `WHERE id = ? AND status = 'pending'` 互为防线，用户已经决定的审批不可能
    /// 被过期覆盖（谁先写到谁算数）；`RETURNING` 只回吐真正被改到的行，不会
    /// 把"没改成"的记录再通知一遍。
    ///
    /// 性能：`WHERE status = 'pending' AND requested_at < ?` 走
    /// `idx_approvals_expiry(status, requested_at)`，不再全表扫 `approvals`
    /// （老库在 `Store::open` 时由 SCHEMA 里的 `CREATE INDEX IF NOT EXISTS` 补齐）。
    pub fn expire_approvals(&self, older_than_ms: i64) -> Vec<ApprovalRecord> {
        let now = now_millis();
        let cutoff = now.saturating_sub(older_than_ms);
        let sql = "UPDATE approvals SET status = 'expired', decided_at = ?1 \
                   WHERE status = 'pending' AND requested_at < ?2 \
                   RETURNING id, workspace_id, channel_id, message_id, task_id, agent_id, \
                   tool_name, tool_input, call_id, status, requested_at, decided_at, decided_by, note";
        let conn = self.conn();
        let mut stmt = match conn.prepare(sql) {
            Ok(stmt) => stmt,
            Err(e) => {
                super::complain(sql, &e);
                return Vec::new();
            }
        };
        let mut rows = match stmt.query(rusqlite::params![now, cutoff]) {
            Ok(rows) => rows,
            Err(e) => {
                super::complain(sql, &e);
                return Vec::new();
            }
        };
        let mut expired = Vec::new();
        loop {
            match rows.next() {
                Ok(Some(row)) => {
                    if let Ok(record) = map_approval(row) {
                        expired.push(record);
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    super::complain(sql, &e);
                    break;
                }
            }
        }
        expired
    }
}

fn map_approval(row: &rusqlite::Row<'_>) -> Result<ApprovalRecord, StoreError> {
    let status: String = row.get(9)?;
    Ok(ApprovalRecord {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        channel_id: row.get(2)?,
        message_id: row.get(3)?,
        task_id: row.get(4)?,
        agent_id: row.get(5)?,
        tool_name: row.get(6)?,
        tool_input: row.get(7)?,
        call_id: row.get(8)?,
        status: ApprovalStatus::parse(&status),
        requested_at: row.get(10)?,
        decided_at: row.get(11)?,
        decided_by: row.get(12)?,
        note: row.get(13)?,
    })
}

// ─────────────────────────── 审计日志（M3）───────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: i64,
    pub workspace_id: Option<String>,
    pub actor_id: Option<String>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub detail: Option<String>,
    pub ip: Option<String>,
    pub created_at: i64,
}

/// 审计动作名（点分命名，便于按前缀过滤 `message.*`）。
pub mod action {
    pub const LOGIN: &str = "auth.login";
    pub const LOGIN_FAILED: &str = "auth.login_failed";
    pub const PASSWORD_CHANGED: &str = "auth.password_changed";
    pub const MESSAGE_CREATE: &str = "message.create";
    pub const MESSAGE_EDIT: &str = "message.edit";
    pub const MESSAGE_RECALL: &str = "message.recall";
    pub const CHANNEL_CREATE: &str = "channel.create";
    pub const CHANNEL_UPDATE: &str = "channel.update";
    pub const CHANNEL_DELETE: &str = "channel.delete";
    pub const MEMBER_INVITE: &str = "member.invite";
    pub const MEMBER_UPDATE: &str = "member.update";
    pub const MEMBER_REMOVE: &str = "member.remove";
    pub const ROLE_GRANT: &str = "member.role_grant";
    pub const OWNERSHIP_TRANSFER: &str = "workspace.transfer_ownership";
    pub const AGENT_CREATE: &str = "agent.create";
    pub const AGENT_TOKEN_ROTATE: &str = "agent.token_rotate";
    pub const APPROVAL_DECIDE: &str = "approval.decide";
    pub const ATTACHMENT_UPLOAD: &str = "attachment.upload";
    pub const WEBHOOK_CREATE: &str = "webhook.create";
    pub const WEBHOOK_DELETE: &str = "webhook.delete";
    pub const WORKSPACE_CREATE: &str = "workspace.create";
    pub const DOC_CREATE: &str = "doc.create";
    pub const DOC_UPDATE: &str = "doc.update";
    pub const DOC_DELETE: &str = "doc.delete";
}

impl Store {
    /// 写一条审计。**失败不传播**——审计写不进去不应该让业务操作失败。
    pub fn audit(
        &self,
        workspace_id: Option<&str>,
        actor_id: Option<&str>,
        action_name: &str,
        target: Option<(&str, &str)>,
        detail: Option<serde_json::Value>,
    ) {
        // 失败**故意丢弃**：审计写不进去不该让业务操作失败（见函数文档）。
        // 早先这里套了个空闭包来"吞掉"未用变量，纯属噪音。
        let _ = self.try_audit(workspace_id, actor_id, action_name, target, detail);
    }

    fn try_audit(
        &self,
        workspace_id: Option<&str>,
        actor_id: Option<&str>,
        action_name: &str,
        target: Option<(&str, &str)>,
        detail: Option<serde_json::Value>,
    ) -> Result<(), StoreError> {
        let (target_type, target_id) = match target {
            Some((t, id)) => (Some(t), Some(id)),
            None => (None, None),
        };
        let detail_json = match detail {
            Some(v) => Some(super::to_json(&v)?),
            None => None,
        };
        let conn = self.conn();
        conn.execute(
            "INSERT INTO audit_log (workspace_id, actor_id, action, target_type, target_id, \
             detail, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            rusqlite::params![
                workspace_id,
                actor_id,
                action_name,
                target_type,
                target_id,
                detail_json,
                now_millis()
            ],
        )?;
        Ok(())
    }

    pub fn audit_entries(
        &self,
        workspace_id: &str,
        action_prefix: Option<&str>,
        actor_id: Option<&str>,
        limit: usize,
        before_id: Option<i64>,
    ) -> Vec<AuditEntry> {
        let pattern = action_prefix.map(|p| format!("{p}%"));
        self.query_all(
            "SELECT id, workspace_id, actor_id, action, target_type, target_id, detail, ip, created_at \
             FROM audit_log WHERE workspace_id = ?1 \
               AND (?2 IS NULL OR action LIKE ?2) \
               AND (?3 IS NULL OR actor_id = ?3) \
               AND (?4 IS NULL OR id < ?4) \
             ORDER BY id DESC LIMIT ?5",
            rusqlite::params![
                workspace_id,
                pattern,
                actor_id,
                before_id,
                limit.clamp(1, 500) as i64
            ],
            |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    workspace_id: row.get(1)?,
                    actor_id: row.get(2)?,
                    action: row.get(3)?,
                    target_type: row.get(4)?,
                    target_id: row.get(5)?,
                    detail: row.get(6)?,
                    ip: row.get(7)?,
                    created_at: row.get(8)?,
                })
            },
        )
        .unwrap_or_default()
    }

    pub fn audit_count(&self, workspace_id: &str) -> i64 {
        self.query_one(
            "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1",
            [workspace_id],
            |row| Ok(row.get(0)?),
        )
        .ok()
        .flatten()
        .unwrap_or(0)
    }
}

// ─────────────────────────── Webhook（M3）───────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookRecord {
    pub id: String,
    pub workspace_id: String,
    pub url: String,
    pub secret: String,
    /// 订阅的事件名列表；`["*"]` 表示全部。
    pub events: Vec<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub created_by: String,
}

impl WebhookRecord {
    pub fn matches(&self, event: &str) -> bool {
        self.enabled
            && (self.events.iter().any(|e| e == "*" || e == event)
                || self.events.iter().any(|e| event.starts_with(&format!("{e}."))))
    }
}

impl Store {
    pub fn insert_webhook(&self, record: &WebhookRecord) -> Result<(), StoreError> {
        let events = super::to_json(&record.events)?;
        let conn = self.conn();
        conn.execute(
            "INSERT INTO webhooks (id, workspace_id, url, secret, events, enabled, created_at, created_by) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            rusqlite::params![
                record.id,
                record.workspace_id,
                record.url,
                record.secret,
                events,
                record.enabled as i64,
                record.created_at,
                record.created_by
            ],
        )?;
        Ok(())
    }

    pub fn webhooks_of(&self, workspace_id: &str) -> Vec<WebhookRecord> {
        self.query_all(
            "SELECT id, workspace_id, url, secret, events, enabled, created_at, created_by \
             FROM webhooks WHERE workspace_id = ?1 ORDER BY created_at",
            [workspace_id],
            map_webhook,
        )
        .unwrap_or_default()
    }

    pub fn delete_webhook(&self, id: &str) -> bool {
        let conn = self.conn();
        conn.execute("DELETE FROM webhooks WHERE id = ?1", [id])
            .unwrap_or(0)
            > 0
    }

    pub fn set_webhook_enabled(&self, id: &str, enabled: bool) -> bool {
        let conn = self.conn();
        conn.execute(
            "UPDATE webhooks SET enabled = ?2 WHERE id = ?1",
            rusqlite::params![id, enabled as i64],
        )
        .unwrap_or(0)
            > 0
    }

    /// 排队一次投递（返回排队 id）。
    pub fn enqueue_delivery(
        &self,
        webhook_id: &str,
        event: &str,
        payload: &serde_json::Value,
    ) -> Result<i64, StoreError> {
        let json = super::to_json(payload)?;
        let now = now_millis();
        self.tx(|tx| {
            tx.execute(
                "INSERT INTO webhook_deliveries (webhook_id, event, payload, attempts, next_retry_at, \
                 created_at) VALUES (?1,?2,?3,0,?4,?4)",
                rusqlite::params![webhook_id, event, json, now],
            )?;
            Ok(tx.last_insert_rowid())
        })
    }

    /// 取到期待投递的批次（后台 worker 用）。
    pub fn due_deliveries(&self, limit: usize) -> Vec<(i64, String, String, String, i64)> {
        self.query_all(
            "SELECT d.id, w.url, w.secret, d.payload, d.attempts \
             FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id \
             WHERE w.enabled = 1 AND d.status IS NULL AND d.next_retry_at <= ?1 \
             ORDER BY d.id LIMIT ?2",
            rusqlite::params![now_millis(), limit.clamp(1, 100) as i64],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .unwrap_or_default()
    }

    /// 记录投递结果。成功则 `status = 2xx`；失败则按次数指数退避重排。
    pub fn finish_delivery(&self, id: i64, status: Option<i64>, error: Option<&str>, attempts: i64) {
        let conn = self.conn();
        match status {
            Some(code) if (200..300).contains(&code) => {
                let _ = conn.execute(
                    "UPDATE webhook_deliveries SET status = ?2, attempts = ?3, error = NULL \
                     WHERE id = ?1",
                    rusqlite::params![id, code, attempts + 1],
                );
            }
            other => {
                // 5 次以内重试，退避 10s * 2^n，封顶 10 分钟
                let next_attempt = attempts + 1;
                if next_attempt >= 5 {
                    let _ = conn.execute(
                        "UPDATE webhook_deliveries SET status = COALESCE(?2, -1), attempts = ?3, \
                         error = ?4, next_retry_at = NULL WHERE id = ?1",
                        rusqlite::params![id, other, next_attempt, error],
                    );
                } else {
                    let delay = 10_000i64 * 2i64.pow(next_attempt as u32);
                    let next = now_millis() + delay.min(600_000);
                    let _ = conn.execute(
                        "UPDATE webhook_deliveries SET attempts = ?2, error = ?3, next_retry_at = ?4 \
                         WHERE id = ?1",
                        rusqlite::params![id, next_attempt, error, next],
                    );
                }
            }
        }
    }
}

fn map_webhook(row: &rusqlite::Row<'_>) -> Result<WebhookRecord, StoreError> {
    Ok(WebhookRecord {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        url: row.get(2)?,
        secret: row.get(3)?,
        events: super::json_col(row, 4)?.unwrap_or_default(),
        enabled: row.get::<_, i64>(5)? != 0,
        created_at: row.get(6)?,
        created_by: row.get(7)?,
    })
}

// ─────────────────────────── 推送订阅（M4）───────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushSubscriptionRecord {
    pub id: String,
    pub workspace_id: String,
    pub member_id: String,
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
    pub created_at: i64,
}

impl Store {
    /// 存订阅（同一成员同一 endpoint 只留一条）。
    pub fn upsert_push_subscription(&self, record: &PushSubscriptionRecord) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO push_subscriptions (id, workspace_id, member_id, endpoint, p256dh, auth, created_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?7) \
             ON CONFLICT(member_id, endpoint) DO UPDATE SET p256dh=excluded.p256dh, auth=excluded.auth",
            rusqlite::params![
                record.id,
                record.workspace_id,
                record.member_id,
                record.endpoint,
                record.p256dh,
                record.auth,
                record.created_at
            ],
        )?;
        Ok(())
    }

    pub fn push_subscriptions_of(&self, member_id: &str) -> Vec<PushSubscriptionRecord> {
        self.query_all(
            "SELECT id, workspace_id, member_id, endpoint, p256dh, auth, created_at \
             FROM push_subscriptions WHERE member_id = ?1",
            [member_id],
            |row| {
                Ok(PushSubscriptionRecord {
                    id: row.get(0)?,
                    workspace_id: row.get(1)?,
                    member_id: row.get(2)?,
                    endpoint: row.get(3)?,
                    p256dh: row.get(4)?,
                    auth: row.get(5)?,
                    created_at: row.get(6)?,
                })
            },
        )
        .unwrap_or_default()
    }

    pub fn delete_push_subscription(&self, member_id: &str, endpoint: &str) -> bool {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM push_subscriptions WHERE member_id = ?1 AND endpoint = ?2",
            rusqlite::params![member_id, endpoint],
        )
        .unwrap_or(0)
            > 0
    }

    /// 某频道所有成员的推送订阅（发通知用）。
    pub fn push_subscriptions_for_channel(&self, channel_id: &str) -> Vec<PushSubscriptionRecord> {
        self.query_all(
            "SELECT p.id, p.workspace_id, p.member_id, p.endpoint, p.p256dh, p.auth, p.created_at \
             FROM push_subscriptions p \
             JOIN channel_members m ON m.member_id = p.member_id \
             WHERE m.channel_id = ?1",
            [channel_id],
            |row| {
                Ok(PushSubscriptionRecord {
                    id: row.get(0)?,
                    workspace_id: row.get(1)?,
                    member_id: row.get(2)?,
                    endpoint: row.get(3)?,
                    p256dh: row.get(4)?,
                    auth: row.get(5)?,
                    created_at: row.get(6)?,
                })
            },
        )
        .unwrap_or_default()
    }
}

// ─────────────────────────── 通话（M4）───────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRecord {
    pub id: String,
    pub workspace_id: String,
    pub channel_id: String,
    pub initiator_id: String,
    /// `audio` | `video`
    pub kind: String,
    /// `ringing` | `active` | `ended`
    pub state: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
}

impl Store {
    pub fn insert_call(&self, call: &CallRecord) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO calls (id, workspace_id, channel_id, initiator_id, kind, state, started_at, ended_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            rusqlite::params![
                call.id,
                call.workspace_id,
                call.channel_id,
                call.initiator_id,
                call.kind,
                call.state,
                call.started_at,
                call.ended_at
            ],
        )?;
        Ok(())
    }

    pub fn call(&self, id: &str) -> Option<CallRecord> {
        self.query_one(
            "SELECT id, workspace_id, channel_id, initiator_id, kind, state, started_at, ended_at \
             FROM calls WHERE id = ?1",
            [id],
            map_call,
        )
        .ok()
        .flatten()
    }

    pub fn set_call_state(&self, id: &str, state: &str, ended_at: Option<i64>) -> bool {
        let conn = self.conn();
        conn.execute(
            "UPDATE calls SET state = ?2, ended_at = ?3 WHERE id = ?1",
            rusqlite::params![id, state, ended_at],
        )
        .unwrap_or(0)
            > 0
    }

    /// 频道内正在进行的通话（同一频道同时只允许一个）。
    pub fn active_call_of_channel(&self, channel_id: &str) -> Option<CallRecord> {
        self.query_one(
            "SELECT id, workspace_id, channel_id, initiator_id, kind, state, started_at, ended_at \
             FROM calls WHERE channel_id = ?1 AND state != 'ended' ORDER BY started_at DESC LIMIT 1",
            [channel_id],
            map_call,
        )
        .ok()
        .flatten()
    }
}

fn map_call(row: &rusqlite::Row<'_>) -> Result<CallRecord, StoreError> {
    Ok(CallRecord {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        channel_id: row.get(2)?,
        initiator_id: row.get(3)?,
        kind: row.get(4)?,
        state: row.get(5)?,
        started_at: row.get(6)?,
        ended_at: row.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded() -> (Store, String, String, String) {
        let store = Store::in_memory();
        let (ws, owner, general) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        (store, ws.id, owner.id, general.id)
    }

    #[test]
    fn approval_can_only_be_decided_once() {
        let (store, ws, owner, channel) = seeded();
        let record = ApprovalRecord::new(&ws, &channel, "tsk_1", "agt_1", "shell", "rm -rf /tmp/x", "c1");
        store.insert_approval(&record).unwrap();
        let decided = store
            .decide_approval(&record.id, ApprovalStatus::Approved, &owner, Some("看过"))
            .unwrap();
        assert_eq!(decided.status, ApprovalStatus::Approved);
        assert_eq!(decided.decided_by.as_deref(), Some(owner.as_str()));
        // 第二次必须被拒，不能覆盖
        let again = store.decide_approval(&record.id, ApprovalStatus::Rejected, &owner, None);
        assert!(matches!(again, Err(StoreError::Rejected(_))), "重复决定必须被拒");
    }

    #[test]
    fn approvals_expire() {
        let (store, ws, _owner, channel) = seeded();
        let mut record = ApprovalRecord::new(&ws, &channel, "tsk_1", "agt_1", "shell", "x", "c1");
        record.requested_at = now_millis() - 10_000;
        store.insert_approval(&record).unwrap();
        let expired = store.expire_approvals(5_000);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].id, record.id);
        assert_eq!(expired[0].status, ApprovalStatus::Expired);
        assert!(expired[0].decided_at.is_some());
        assert_eq!(
            store.approval(&record.id).unwrap().status,
            ApprovalStatus::Expired
        );
        // 再跑一次：它已经不是 pending，不能再被返回（否则 Agent 会重复收到拒绝）
        assert!(store.expire_approvals(5_000).is_empty());
    }

    #[test]
    fn expire_approvals_is_conditional() {
        let (store, ws, owner, channel) = seeded();

        // 未超时的 pending：不能被过期
        let fresh = ApprovalRecord::new(&ws, &channel, "tsk_fresh", "agt", "shell", "x", "c1");
        store.insert_approval(&fresh).unwrap();

        // 已超时但用户已经批准：不能被过期覆盖，也不能出现在返回里
        let mut approved =
            ApprovalRecord::new(&ws, &channel, "tsk_approved", "agt", "shell", "x", "c2");
        approved.requested_at = now_millis() - 60_000;
        store.insert_approval(&approved).unwrap();
        store
            .decide_approval(&approved.id, ApprovalStatus::Approved, &owner, Some("允许"))
            .unwrap();

        // 已超时且仍 pending：应该过期并被返回
        let mut stale = ApprovalRecord::new(&ws, &channel, "tsk_stale", "agt", "shell", "x", "c3");
        stale.requested_at = now_millis() - 60_000;
        store.insert_approval(&stale).unwrap();

        let expired = store.expire_approvals(5_000);
        assert_eq!(expired.len(), 1, "只有超时的 pending 会被过期");
        assert_eq!(expired[0].id, stale.id);

        assert_eq!(
            store.approval(&fresh.id).unwrap().status,
            ApprovalStatus::Pending,
            "没超时的审批不能被误伤"
        );
        let decided = store.approval(&approved.id).unwrap();
        assert_eq!(
            decided.status,
            ApprovalStatus::Approved,
            "已决定的审批不能被过期覆盖"
        );
        assert_eq!(decided.decided_by.as_deref(), Some(owner.as_str()));
        assert_eq!(decided.note.as_deref(), Some("允许"));
    }

    #[test]
    fn audit_entries_filter_by_prefix_and_actor() {
        let (store, ws, owner, _channel) = seeded();
        store.audit(Some(&ws), Some(&owner), "message.create", Some(("message", "m1")), None);
        store.audit(Some(&ws), Some(&owner), "message.edit", Some(("message", "m1")), None);
        store.audit(Some(&ws), Some(&owner), "channel.create", Some(("channel", "c1")), None);
        assert_eq!(store.audit_entries(&ws, None, None, 10, None).len(), 3);
        assert_eq!(store.audit_entries(&ws, Some("message"), None, 10, None).len(), 2);
        assert_eq!(store.audit_entries(&ws, None, Some("nobody"), 10, None).len(), 0);
        assert_eq!(store.audit_count(&ws), 3);
    }

    #[test]
    fn webhook_event_matching() {
        let mut hook = WebhookRecord {
            id: "w1".into(),
            workspace_id: "ws".into(),
            url: "https://example.com".into(),
            secret: "s".into(),
            events: vec!["message".into()],
            enabled: true,
            created_at: 0,
            created_by: "u1".into(),
        };
        assert!(hook.matches("message.create"));
        assert!(hook.matches("message"));
        assert!(!hook.matches("channel.create"));
        hook.enabled = false;
        assert!(!hook.matches("message.create"), "停用的 hook 不应匹配");
        hook.enabled = true;
        hook.events = vec!["*".into()];
        assert!(hook.matches("channel.create"));
    }

    #[test]
    fn delivery_retries_with_backoff_then_gives_up() {
        let (store, ws, owner, _channel) = seeded();
        let hook = WebhookRecord {
            id: "w1".into(),
            workspace_id: ws.clone(),
            url: "https://example.com/hook".into(),
            secret: "s".into(),
            events: vec!["*".into()],
            enabled: true,
            created_at: now_millis(),
            created_by: owner,
        };
        store.insert_webhook(&hook).unwrap();
        let id = store
            .enqueue_delivery("w1", "message.create", &serde_json::json!({"a": 1}))
            .unwrap();
        assert_eq!(store.due_deliveries(10).len(), 1, "刚排队应当立刻可投");
        store.finish_delivery(id, Some(500), Some("boom"), 0);
        // 退避后不再立刻可投
        assert!(store.due_deliveries(10).is_empty(), "失败后要退避");
        // 连投 5 次放弃
        for attempt in 1..5 {
            store.finish_delivery(id, Some(500), Some("boom"), attempt);
        }
        let pending: i64 = store
            .query_one(
                "SELECT COUNT(*) FROM webhook_deliveries WHERE status IS NULL",
                [],
                |r| Ok(r.get::<_, i64>(0)?),
            )
            .unwrap()
            .unwrap();
        assert_eq!(pending, 0, "5 次后应放弃");
    }

    #[test]
    fn push_subscription_upsert_by_endpoint() {
        let (store, ws, owner, channel) = seeded();
        let mut record = PushSubscriptionRecord {
            id: "p1".into(),
            workspace_id: ws.clone(),
            member_id: owner.clone(),
            endpoint: "https://push.example/1".into(),
            p256dh: "old".into(),
            auth: "old".into(),
            created_at: now_millis(),
        };
        store.upsert_push_subscription(&record).unwrap();
        record.p256dh = "new".into();
        store.upsert_push_subscription(&record).unwrap();
        let subs = store.push_subscriptions_of(&owner);
        assert_eq!(subs.len(), 1, "同 endpoint 不应重复");
        assert_eq!(subs[0].p256dh, "new");
        assert_eq!(store.push_subscriptions_for_channel(&channel).len(), 1);
        assert!(store.delete_push_subscription(&owner, "https://push.example/1"));
        assert!(store.push_subscriptions_of(&owner).is_empty());
    }

    #[test]
    fn one_active_call_per_channel() {
        let (store, ws, owner, channel) = seeded();
        let call = CallRecord {
            id: "call_1".into(),
            workspace_id: ws,
            channel_id: channel.clone(),
            initiator_id: owner,
            kind: "audio".into(),
            state: "ringing".into(),
            started_at: now_millis(),
            ended_at: None,
        };
        store.insert_call(&call).unwrap();
        assert_eq!(store.active_call_of_channel(&channel).unwrap().id, "call_1");
        store.set_call_state("call_1", "ended", Some(now_millis()));
        assert!(store.active_call_of_channel(&channel).is_none());
    }
}
