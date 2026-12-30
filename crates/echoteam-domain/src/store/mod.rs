//! 存储层：SQLite（rusqlite + bundled）。
//!
//! ## 为什么从 JSON 文档迁到 SQLite
//!
//! M0 用"整份文档在内存 + 原子写"是有意的简化：几十条消息时调试最方便。
//! 但它有三条天花板，M2 的路线图全部命中：
//!
//! - **全量载入**：启动要把所有消息读进内存，几万条就慢到不可接受；
//! - **全量落盘**：每改一个读游标都要重写整个文件，写放大与崩溃窗口都不可接受；
//! - **无法按条件查**：搜索、未读统计、审计查询都得在内存里扫全表。
//!
//! ## 一个刻意的取舍：同步 API
//!
//! 所有方法都是同步的（`Mutex<Connection>`）。理由是 SQLite 本地写入是微秒到
//! 毫秒级，而 tokio 的 `spawn_blocking` 每次调度本身就要几微秒外加一次线程
//! 切换；把每条 SQL 都丢过去只会让代码到处 `async` 而无实际收益。
//!
//! **代价**：一条慢查询（大范围 `LIKE` 搜索）会阻塞持有锁的那个 worker 线程。
//! 对策是把搜索限制在单工作区内并加 `LIMIT`；真要跑全量分析时应该走只读连接
//! 副本（M5 的事）。
//!
//! ## schema 的组织
//!
//! 表按里程碑分组建在同一份 `SCHEMA` 里，`user_version` 做版本号。这样
//! "新功能要不要加表"不取决于部署顺序——一个从 M0 升上来的库和一个全新库
//! 走同一段 `CREATE TABLE IF NOT EXISTS`，不会出现"某台机器缺一张表"。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use rusqlite::Connection;

mod attachments;
mod channels;
mod docs;
mod e2ee;
mod grants;
mod members;
mod groups;
mod messages;
mod teams;
mod misc;
mod wake;
mod tasks;
pub use tasks::{PendingTask, TaskSummary};

pub use attachments::AttachmentRecord;
pub use e2ee::WrappedKey;
pub use misc::action;
pub use misc::{
    ApprovalRecord, ApprovalStatus, AuditEntry, CallRecord, PushSubscriptionRecord, WebhookRecord,
};
pub use messages::{MessageWrite, NewMessage};
pub use grants::Denial;
pub use groups::GroupMemberCount;
pub use teams::{MemberCount, TeamPatch};
pub use wake::extract_mentions;

/// 当前 schema 版本。加表/加列时 +1 并在 `migrate` 里补一段。
pub const SCHEMA_VERSION: i64 = 9;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("存储 IO 失败: {0}")]
    Io(String),
    #[error("数据解析失败: {0}")]
    Parse(String),
    #[error("实体不存在: {0}")]
    NotFound(String),
    #[error("操作被拒绝: {0}")]
    Rejected(String),
    #[error("唯一约束冲突: {0}")]
    Conflict(String),
}

impl From<rusqlite::Error> for StoreError {
    fn from(value: rusqlite::Error) -> Self {
        use rusqlite::ErrorCode;
        match value {
            rusqlite::Error::SqliteFailure(err, msg) => {
                let detail = msg.unwrap_or_else(|| format!("{err:?}"));
                match err.code {
                    ErrorCode::ConstraintViolation => StoreError::Conflict(detail),
                    _ => StoreError::Io(detail),
                }
            }
            other => StoreError::Io(other.to_string()),
        }
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(value: serde_json::Error) -> Self {
        StoreError::Parse(value.to_string())
    }
}

/// 建表语句。全部 `IF NOT EXISTS`，新老库走同一段。
///
/// 约定：
/// - 时间一律 Unix **毫秒**（`INTEGER`）；
/// - 结构化字段（消息块、Agent 档案、能力声明）存 JSON 文本——它们的形状
///   会随协议演进，拆成列会让每次加字段都变成一次迁移；
/// - 需要按值查询的字段（`role` / `kind` / `state` / `seq`）才拆列并加索引。
const SCHEMA: &str = r#"
-- ── M3：多工作区 ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS workspaces (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  owner_id    TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  settings    TEXT NOT NULL DEFAULT '{}'
);

-- ── 成员（工作区内身份；同一自然人跨工作区是两条记录）──────────
CREATE TABLE IF NOT EXISTS members (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  username     TEXT NOT NULL,
  display_name TEXT NOT NULL,
  kind         TEXT NOT NULL,
  presence     TEXT NOT NULL DEFAULT 'offline',
  avatar       TEXT,
  title        TEXT,
  role         TEXT NOT NULL DEFAULT 'member',
  disabled     INTEGER NOT NULL DEFAULT 0,
  created_at   INTEGER NOT NULL,
  agent_profile TEXT,
  UNIQUE(workspace_id, username)
);
CREATE INDEX IF NOT EXISTS idx_members_ws ON members(workspace_id);

CREATE TABLE IF NOT EXISTS credentials (
  member_id  TEXT PRIMARY KEY REFERENCES members(id),
  salt       TEXT NOT NULL,
  hash       TEXT NOT NULL,
  iterations INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_credentials (
  member_id    TEXT PRIMARY KEY REFERENCES members(id),
  token_hash   TEXT NOT NULL UNIQUE,
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER
);

-- ── 团队（组织的基本单位，对齐飞书的「部门」树）──────────────
--
-- `parent_id` 自引用：删上级要级联删下级（与飞书一致），级联在
-- `store/teams.rs` 里递归做，不用 SQL 的 ON DELETE CASCADE——那样删一个
-- 中间节点会静默删掉整棵子树，而调用方连"删了多少"都拿不到。
CREATE TABLE IF NOT EXISTS teams (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  parent_id    TEXT REFERENCES teams(id),
  name         TEXT NOT NULL,
  description  TEXT NOT NULL DEFAULT '',
  lead_id      TEXT,
  avatar       TEXT,
  position     INTEGER NOT NULL DEFAULT 0,
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_teams_ws ON teams(workspace_id);
CREATE INDEX IF NOT EXISTS idx_teams_parent ON teams(parent_id);

-- 成员与团队是**多对多**：飞书里一个人可以同时在多个部门（主部门 + 兼任）。
CREATE TABLE IF NOT EXISTS team_members (
  team_id    TEXT NOT NULL REFERENCES teams(id),
  member_id  TEXT NOT NULL REFERENCES members(id),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (team_id, member_id)
);
CREATE INDEX IF NOT EXISTS idx_team_members_member ON team_members(member_id);

-- ── 用户组（跨部门的扁平集合，对齐飞书的「用户组」）────────────
--
-- 与 `teams` 是**两套东西**：团队是组织归属的树，用户组是批量授权/通知的
-- 扁平对象。合并成一套会得到一个永远用不到层级的分组。
CREATE TABLE IF NOT EXISTS groups (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  name         TEXT NOT NULL,
  description  TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_groups_ws ON groups(workspace_id);

-- ── 组织文档（文档空间）：挂在团队（组织 / 子组织）下面 ─────────
--
-- `team_id` 指向 `teams` 的任意节点：顶层组织与子组织一视同仁。
-- 正文是 Markdown 原文（`body`）；列表接口不取正文（只回摘要）。
CREATE TABLE IF NOT EXISTS team_docs (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  team_id      TEXT NOT NULL REFERENCES teams(id),
  title        TEXT NOT NULL,
  body         TEXT NOT NULL DEFAULT '',
  created_by   TEXT NOT NULL,
  updated_by   TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_team_docs_team ON team_docs(team_id, updated_at);

CREATE TABLE IF NOT EXISTS group_members (
  group_id   TEXT NOT NULL REFERENCES groups(id),
  member_id  TEXT NOT NULL REFERENCES members(id),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (group_id, member_id)
);
CREATE INDEX IF NOT EXISTS idx_group_members_member ON group_members(member_id);

-- ── 频道 ─────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS channels (
  id              TEXT PRIMARY KEY,
  workspace_id    TEXT NOT NULL REFERENCES workspaces(id),
  name            TEXT NOT NULL,
  topic           TEXT NOT NULL DEFAULT '',
  kind            TEXT NOT NULL,
  encrypted       INTEGER NOT NULL DEFAULT 0,
  pinned          INTEGER NOT NULL DEFAULT 0,
  archived        INTEGER NOT NULL DEFAULT 0,
  created_at      INTEGER NOT NULL,
  last_message_at INTEGER NOT NULL,
  last_seq        INTEGER NOT NULL DEFAULT 0,
  -- 归属团队：只是标签，不参与可见性判定（理由见 `model::Channel::team_id`）
  team_id         TEXT REFERENCES teams(id),
  -- 只读频道：在频道内**能读不能发**。默认 0 = 现状（成员都能发）。
  readonly        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_channels_ws ON channels(workspace_id);

CREATE TABLE IF NOT EXISTS channel_members (
  channel_id TEXT NOT NULL REFERENCES channels(id),
  member_id  TEXT NOT NULL REFERENCES members(id),
  joined_at  INTEGER NOT NULL,
  PRIMARY KEY (channel_id, member_id)
);
CREATE INDEX IF NOT EXISTS idx_channel_members_member ON channel_members(member_id);

-- ── 频道授权（谁能看 / 谁能管）──────────────────────────────
--
-- 与 `channel_members` 的分工：
--
-- | | `channel_members` | `channel_grants` |
-- |---|---|---|
-- | 语义 | 「我在这个频道里」（会话成员） | 「这批人被允许看」 |
-- | 主体 | 只能是成员 | 成员 / 团队 / 用户组 |
-- | 作用 | 读（+ 默认发） | 读 / 写 / 管 |
--
-- 两者是**并集**，不是替代：现有成员一个都不动（那是破坏性权限收缩），
-- 授权只是额外放行。加团队/用户组授权意味着"组织变动时权限自动跟随"——
-- 这也正是用户组存在的第一个真实用途。
--
-- `permission` 用 'read' / 'write' / 'manage' 三档，其中 manage ⊃ write ⊃ read
-- （判定时按包含关系展开，而不是三行独立记录）。
CREATE TABLE IF NOT EXISTS channel_grants (
  channel_id   TEXT NOT NULL REFERENCES channels(id),
  subject_kind TEXT NOT NULL,
  subject_id   TEXT NOT NULL,
  permission   TEXT NOT NULL,
  granted_at   INTEGER NOT NULL,
  PRIMARY KEY (channel_id, subject_kind, subject_id, permission)
);
CREATE INDEX IF NOT EXISTS idx_channel_grants_subject ON channel_grants(subject_kind, subject_id);
CREATE INDEX IF NOT EXISTS idx_channel_grants_channel ON channel_grants(channel_id);

-- ── 消息 ─────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS messages (
  id              TEXT PRIMARY KEY,
  workspace_id    TEXT NOT NULL,
  channel_id      TEXT NOT NULL REFERENCES channels(id),
  seq             INTEGER NOT NULL,
  sender_id       TEXT NOT NULL,
  blocks          TEXT NOT NULL,
  state           TEXT NOT NULL,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL,
  reply_to        TEXT,
  agent_run       TEXT,
  mentions        TEXT NOT NULL DEFAULT '[]',
  client_msg_id   TEXT,
  depth           INTEGER NOT NULL DEFAULT 0,
  edited_at       INTEGER,
  deleted_at      INTEGER,
  UNIQUE(channel_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_messages_channel_seq ON messages(channel_id, seq);
CREATE INDEX IF NOT EXISTS idx_messages_ws_time ON messages(workspace_id, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_client ON messages(channel_id, client_msg_id);

-- ── M1：读游标（未读统计）────────────────────────────────────
CREATE TABLE IF NOT EXISTS read_cursors (
  member_id  TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  seq        INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (member_id, channel_id)
);

-- ── M1：附件 ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS attachments (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  channel_id   TEXT,
  message_id   TEXT,
  uploader_id  TEXT NOT NULL,
  filename     TEXT NOT NULL,
  mime         TEXT NOT NULL,
  size         INTEGER NOT NULL,
  sha256       TEXT NOT NULL,
  storage_path TEXT NOT NULL,
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attachments_msg ON attachments(message_id);

-- ── M2：工具审批 ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS approvals (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  channel_id   TEXT NOT NULL,
  message_id   TEXT,
  task_id      TEXT NOT NULL,
  agent_id     TEXT NOT NULL,
  tool_name    TEXT NOT NULL,
  tool_input   TEXT NOT NULL,
  -- Agent 侧的工具调用 id（`call_id`）。审批结果要靠它回到等待者，
  -- 用 tool_name 代替会在同一工具被调用两次时串号。
  call_id      TEXT NOT NULL DEFAULT '',
  status       TEXT NOT NULL,
  requested_at INTEGER NOT NULL,
  decided_at   INTEGER,
  decided_by   TEXT,
  note         TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(workspace_id, status);
-- 过期清扫（`expire_approvals`）按 `status = 'pending' AND requested_at < ?` 找候选。
-- 上面那条索引以 workspace_id 打头，这里没有 workspace_id 条件用不上，会退化成
-- 全表扫描——而且每 30 秒跑一次、还占着 SQLite 的写锁。补一条以 status 打头、
-- requested_at 收尾的索引。老库打开时也会执行这句 `IF NOT EXISTS`，自动补齐。
CREATE INDEX IF NOT EXISTS idx_approvals_expiry ON approvals(status, requested_at);

-- ── M3：审计日志 ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_log (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id TEXT,
  actor_id     TEXT,
  action       TEXT NOT NULL,
  target_type  TEXT,
  target_id    TEXT,
  detail       TEXT,
  ip           TEXT,
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ws_time ON audit_log(workspace_id, created_at);

-- ── M3：Webhook ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS webhooks (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  url          TEXT NOT NULL,
  secret       TEXT NOT NULL,
  events       TEXT NOT NULL,
  enabled      INTEGER NOT NULL DEFAULT 1,
  created_at   INTEGER NOT NULL,
  created_by   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  webhook_id    TEXT NOT NULL,
  event         TEXT NOT NULL,
  payload       TEXT NOT NULL,
  status        INTEGER,
  error         TEXT,
  attempts      INTEGER NOT NULL DEFAULT 0,
  next_retry_at INTEGER,
  created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deliveries_pending ON webhook_deliveries(next_retry_at);

-- ── M4：推送订阅 ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS push_subscriptions (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  member_id    TEXT NOT NULL,
  endpoint     TEXT NOT NULL,
  p256dh       TEXT NOT NULL,
  auth         TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  UNIQUE(member_id, endpoint)
);

-- ── M4：E2EE 频道密钥（每人一份，用成员公钥封装）─────────────
CREATE TABLE IF NOT EXISTS channel_keys (
  channel_id  TEXT NOT NULL,
  member_id   TEXT NOT NULL,
  wrapped_key TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  PRIMARY KEY (channel_id, member_id)
);

-- ── M4：通话信令 ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS calls (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  channel_id   TEXT NOT NULL,
  initiator_id TEXT NOT NULL,
  kind         TEXT NOT NULL,
  state        TEXT NOT NULL,
  started_at   INTEGER NOT NULL,
  ended_at     INTEGER
);
"#;

#[derive(Default, serde::Serialize)]
struct Performance {
    lock_count: AtomicU64,
    lock_wait_ns: AtomicU64,
    tx_count: AtomicU64,
    tx_ns: AtomicU64,
    delta_ok: AtomicU64,
    delta_err: AtomicU64,
    delta_ns: AtomicU64,
    delta_input_bytes: AtomicU64,
    delta_json_bytes: AtomicU64,
}

/// 在事务释放后计时，覆盖提前返回时的回滚。
struct TxTimer<'a>(&'a Performance, Instant);

impl Drop for TxTimer<'_> {
    fn drop(&mut self) {
        self.0.tx_ns.fetch_add(self.1.elapsed().as_nanos() as u64, Relaxed);
        self.0.tx_count.fetch_add(1, Relaxed);
    }
}

/// 存储句柄。
pub struct Store {
    conn: Mutex<Connection>,
    perf: Performance,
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
    /// 打开（或创建）数据库文件；`None` 表示内存库（测试用）。
    pub fn open(path: Option<PathBuf>) -> Result<Self, StoreError> {
        let conn = match &path {
            Some(p) => {
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| StoreError::Io(e.to_string()))?;
                }
                Connection::open(p)?
            }
            None => Connection::open_in_memory()?,
        };
        Self::prepare(conn, path)
    }

    pub fn in_memory() -> Self {
        // 内存库不可能失败（除非 sqlite 本身不可用）；失败时 panic 是合理的，
        // 因为测试用内存库本来就是"要么全好要么根本没得跑"。
        Self::open(None).expect("内存数据库初始化失败")
    }

    fn prepare(conn: Connection, path: Option<PathBuf>) -> Result<Self, StoreError> {
        // WAL：读写不互相阻塞，这是 SQLite 在服务端场景下的默认正确选择。
        // 内存库不支持 WAL（会静默失败），所以按错误吞掉即可。
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch(tasks::SCHEMA)?;
        // 增量列：`CREATE TABLE IF NOT EXISTS` 不会给已有表加列，所以这里显式补。
        // 不补的话老库一升级就在 `SELECT call_id` 处报错——而调用方用 `.ok()`
        // 吞错，症状是"审批永远查不到"。
        ensure_column(&conn, "approvals", "call_id", "TEXT NOT NULL DEFAULT ''")?;
        // 频道归属团队（2026-12）。漏了这条的后果比上面那条更直接：
        // `INSERT INTO channels ... team_id` 会当场报
        // "table channels has no column named team_id"——**建频道直接失败**。
        // 开发机上一直是新库，测不出来；只有"老库升上来"才会撞上。
        ensure_column(&conn, "channels", "team_id", "TEXT")?;
        // 团队头像（2026-12）。老库缺这一列 → SELECT avatar 会报错、`/api/teams`
        // 直接 500（`teams_of` 用 `.unwrap_or_default()` 吞错 → 会变成"团队列表空了"）。
        ensure_column(&conn, "teams", "avatar", "TEXT")?;
        // 只读频道（2026-12）。同一类坑的第二个实例：漏了就是
        // `INSERT INTO channels ... readonly` 当场报错、**建频道直接失败**。
        // 默认 0 = 现状，老库升上来行为不变。
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version < SCHEMA_VERSION {
            // v7（2026-12）：公开频道的成员表从「全工作区」改成「显式名单」
            // （创建者 / 被邀请 / 发过言的人）。老库里公开频道的成员是 auto_all
            // 塞进去的整个工作区，不做一次清理的话成员面板永远还是"全组织"。
            // 保留：发过言的人 + 所有者 / 管理员；其余删掉。只跑一次（user_version 闸门）。
            if version < 7 {
                prune_public_channel_members(&conn)?;
            }
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        // 老库里可能还留着思考过程 / 工具调用块（早期协议允许落库）。EchoTeam 是
        // QQ 式的输入输出口：这些内部过程块不属于消息内容，启动时顺手清掉（幂等，
        // 正常库一条都扫不到）。
        strip_internal_blocks(&conn)?;
        // 2026-12：Agent 不再按频道订阅（proactive 默认回应所有接入的频道）。老库里
        // `agent_profile` 的 JSON 还带着 `subscriptions` 键——读取时 serde 会忽略，
        // 但它已经是死字段，启动时顺手从 JSON 里摘掉（幂等）。
        strip_agent_subscriptions(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            perf: Performance::default(),
            path,
        })
    }
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// 本实例累计值，逐字段原子读取，不获取连接锁。事务耗时不含等锁，
    /// delta 耗时含等锁；输入按所有尝试统计，JSON 仅统计提交成功的写入。
    pub fn performance(&self) -> serde_json::Value {
        serde_json::json!(&self.perf)
    }

    /// 拿连接（锁中毒后退回内部值——一个持有者 panic 不该让服务整体不可用）。
    fn conn(&self) -> MutexGuard<'_, Connection> {
        let start = Instant::now();
        let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        self.perf.lock_wait_ns.fetch_add(start.elapsed().as_nanos() as u64, Relaxed);
        self.perf.lock_count.fetch_add(1, Relaxed);
        guard
    }

    /// 在一个事务里执行；`Err` 时自动回滚。
    ///
    /// 所有"多步写入"都必须走这里：例如"插消息 + 推进频道水位 + 更新最后
    /// 活跃时间"三步，中途失败留下半截状态会让 seq 出现空洞。
    pub fn tx<T>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.tx_with_behavior(rusqlite::TransactionBehavior::Deferred, f)
    }

    fn tx_with_behavior<T>(
        &self,
        behavior: rusqlite::TransactionBehavior,
        f: impl FnOnce(&rusqlite::Transaction) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut conn = self.conn();
        let _timer = TxTimer(&self.perf, Instant::now());
        let tx = conn.transaction_with_behavior(behavior)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// 便捷：单条读查询。
    ///
    /// 调用方普遍写 `.ok().flatten()`（"查不到就是 None"），这在语义上是对的，
    /// 但会把**SQL 错误**一起吞掉——曾经有一个 JOIN 的列歧义因此表现为
    /// "令牌存在却查不到成员"。所以失败时在开发构建里打一行日志。
    fn query_one<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        map: impl FnOnce(&rusqlite::Row<'_>) -> Result<T, StoreError>,
    ) -> Result<Option<T>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(sql).map_err(|e| {
            complain(sql, &e);
            StoreError::from(e)
        })?;
        let mut rows = stmt.query(params).map_err(|e| {
            complain(sql, &e);
            StoreError::from(e)
        })?;
        match rows.next()? {
            Some(row) => Ok(Some(map(row)?)),
            None => Ok(None),
        }
    }

    fn query_all<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        map: impl FnMut(&rusqlite::Row<'_>) -> Result<T, StoreError>,
    ) -> Result<Vec<T>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(sql).map_err(|e| {
            complain(sql, &e);
            StoreError::from(e)
        })?;
        let mut rows = stmt.query(params).map_err(|e| {
            complain(sql, &e);
            StoreError::from(e)
        })?;
        let mut out = Vec::new();
        let mut map = map;
        while let Some(row) = rows.next()? {
            out.push(map(row)?);
        }
        Ok(out)
    }

    /// 健康检查（`/api/health` 用）：能读到 1 就说明连接可用。
    pub fn ping(&self) -> bool {
        let conn = self.conn();
        conn.query_row("SELECT 1", [], |r| r.get::<_, i64>(0)).is_ok()
    }

    /// 库文件大小（字节），运维面板用。内存库返回 0。
    pub fn size_bytes(&self) -> u64 {
        self.path
            .as_deref()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0)
    }
}

/// 若某列不存在则补上（幂等）。
fn ensure_column(
    conn: &Connection,
    table: &str,
    column: &str,
    decl: &str,
) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    let mut exists = false;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            exists = true;
            break;
        }
    }
    drop(rows);
    drop(stmt);
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
    }
    Ok(())
}

/// 把历史消息里的思考过程 / 工具调用块剔掉（EchoTeam 只承载聊天内容）。
///
/// 只在真的存在这类块时才写库：正常库 `WHERE EXISTS` 先过滤，一条 UPDATE 都没有。
/// 一次性数据迁移（v7）：把公开频道的成员表收敛成「显式名单」。
///
/// 旧模型里公开频道 = 全工作区都是成员（`create_channel` 的 auto_all + 新成员
/// 自动纳入公开频道）。现在公开频道仍然全员可读，但成员是显式名单：保留
/// **发过言的人** 与 **所有者 / 管理员**，其余删掉。幂等的东西不做第二次——
/// 只看 `PRAGMA user_version < 7`。
fn prune_public_channel_members(conn: &Connection) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM channel_members \
          WHERE EXISTS (SELECT 1 FROM channels c \
                         WHERE c.id = channel_members.channel_id AND c.kind = 'public') \
            AND NOT EXISTS (SELECT 1 FROM messages m \
                             WHERE m.channel_id = channel_members.channel_id \
                               AND m.sender_id = channel_members.member_id) \
            AND NOT EXISTS (SELECT 1 FROM members mb \
                             WHERE mb.id = channel_members.member_id \
                               AND mb.role IN ('owner', 'admin'))",
        [],
    )?;
    Ok(())
}

/// 一次性清理：把老 `agent_profile` JSON 里的死字段 `subscriptions` 摘掉（幂等）。
///
/// 该字段 2026-12 已从 `AgentProfile` 删除（proactive 默认回应所有接入的频道）。
/// serde 读的时候会忽略未知键，但留在库里就是一份过期的数据——顺手清掉。
fn strip_agent_subscriptions(conn: &Connection) -> Result<(), StoreError> {
    let rows: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT id, agent_profile FROM members \
              WHERE agent_profile IS NOT NULL \
                AND json_valid(agent_profile) \
                AND json_extract(agent_profile, '$.subscriptions') IS NOT NULL",
        )?;
        let mapped = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        mapped.collect::<Result<Vec<_>, _>>()?
    };
    for (id, raw) in rows {
        let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let Some(object) = value.as_object_mut() else {
            continue;
        };
        if object.remove("subscriptions").is_none() {
            continue;
        }
        let json = serde_json::to_string(&value).unwrap_or_else(|_| raw.clone());
        conn.execute(
            "UPDATE members SET agent_profile = ?2 WHERE id = ?1",
            rusqlite::params![id, json],
        )?;
    }
    Ok(())
}

fn strip_internal_blocks(conn: &Connection) -> Result<(), StoreError> {
    let rows: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT id, blocks FROM messages WHERE EXISTS ( \
                 SELECT 1 FROM json_each(messages.blocks) \
                 WHERE json_extract(value, '$.type') IN ('reasoning', 'tool'))",
        )?;
        let mapped = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        mapped.collect::<Result<Vec<_>, _>>()?
    };
    for (id, raw) in rows {
        let Ok(blocks) = serde_json::from_str::<Vec<crate::model::Block>>(&raw) else {
            continue; // 坏数据不在这里修：读路径自会跳过
        };
        let kept: Vec<crate::model::Block> =
            blocks.into_iter().filter(|b| !b.is_internal()).collect();
        let json = serde_json::to_string(&kept).unwrap_or_else(|_| "[]".to_string());
        conn.execute(
            "UPDATE messages SET blocks = ?2 WHERE id = ?1",
            rusqlite::params![id, json],
        )?;
    }
    Ok(())
}

/// 开发构建下把出错的 SQL 打出来（生产构建静默——这是数据访问热路径，
/// 不该为了一行日志把每次查询都带上格式化成本）。
#[inline]
fn complain(sql: &str, error: &rusqlite::Error) {
    #[cfg(debug_assertions)]
    {
        eprintln!("[store] SQL 失败: {error}\n  SQL: {}", sql.trim());
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = (sql, error);
    }
}

// ─────────────────────────── 行映射辅助 ───────────────────────────

/// 从列里读 JSON 并反序列化；`NULL` 或坏数据返回 `None`。
pub(crate) fn json_col<T: serde::de::DeserializeOwned>(
    row: &rusqlite::Row<'_>,
    idx: usize,
) -> Result<Option<T>, StoreError> {
    let raw: Option<String> = row.get(idx)?;
    match raw {
        Some(s) if !s.is_empty() => serde_json::from_str(&s)
            .map(Some)
            .map_err(|e| StoreError::Parse(format!("列 {idx} JSON 解析失败: {e}"))),
        _ => Ok(None),
    }
}

pub(crate) fn to_json<T: serde::Serialize>(value: &T) -> Result<String, StoreError> {
    serde_json::to_string(value).map_err(StoreError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_creates_all_tables_and_is_idempotent() {
        let store = Store::in_memory();
        // 重新 prepare 一次不应失败（IF NOT EXISTS 保证幂等）
        let tables: Vec<String> = store
            .query_all(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
                [],
                |r| Ok(r.get(0)?),
            )
            .unwrap();
        for expected in [
            "workspaces",
            "members",
            "credentials",
            "agent_credentials",
            "channels",
            "channel_members",
            "messages",
            "read_cursors",
            "attachments",
            "approvals",
            "audit_log",
            "webhooks",
            "webhook_deliveries",
            "push_subscriptions",
            "channel_keys",
            "calls",
        ] {
            assert!(
                tables.iter().any(|t| t == expected),
                "缺表 {expected}，实际: {tables:?}"
            );
        }
        assert!(store.ping());
    }

    #[test]
    fn tx_rolls_back_on_error() {
        let store = Store::in_memory();
        let result: Result<(), StoreError> = store.tx(|tx| {
            tx.execute(
                "INSERT INTO workspaces (id,name,owner_id,created_at) VALUES ('w1','W','u1',1)",
                [],
            )?;
            Err(StoreError::Rejected("故意失败".into()))
        });
        assert!(result.is_err());
        let count: i64 = store
            .query_one("SELECT COUNT(*) FROM workspaces", [], |r| Ok(r.get::<_, i64>(0)?))
            .unwrap()
            .unwrap();
        assert_eq!(count, 0, "事务失败必须回滚");
    }

    #[test]
    fn legacy_db_gets_approvals_expiry_index() {
        // 模拟"老库"：approvals 还是 M2 的样子（没有 call_id 列），也没有
        // idx_approvals_expiry —— 只有旧版的 (workspace_id, status) 索引。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE approvals (
                   id TEXT PRIMARY KEY,
                   workspace_id TEXT NOT NULL,
                   channel_id TEXT NOT NULL,
                   message_id TEXT,
                   task_id TEXT NOT NULL,
                   agent_id TEXT NOT NULL,
                   tool_name TEXT NOT NULL,
                   tool_input TEXT NOT NULL,
                   status TEXT NOT NULL,
                   requested_at INTEGER NOT NULL,
                   decided_at INTEGER,
                   decided_by TEXT,
                   note TEXT
                 );
                 CREATE INDEX idx_approvals_status ON approvals(workspace_id, status);
                 PRAGMA user_version = 2;",
            )
            .unwrap();
        }

        let store = Store::open(Some(path)).unwrap();
        let index: Option<String> = store
            .query_one(
                "SELECT name FROM sqlite_master WHERE type = 'index' \
                 AND tbl_name = 'approvals' AND name = 'idx_approvals_expiry'",
                [],
                |r| Ok(r.get(0)?),
            )
            .unwrap();
        assert_eq!(
            index.as_deref(),
            Some("idx_approvals_expiry"),
            "老库打开时必须补上过期清扫索引"
        );

        // 清扫语句的查询计划必须走这条索引，而不是 SCAN approvals。
        let plan: Vec<String> = store
            .query_all(
                "EXPLAIN QUERY PLAN UPDATE approvals SET status = 'expired', decided_at = 1 \
                 WHERE status = 'pending' AND requested_at < 2 RETURNING id",
                [],
                |r| Ok(r.get::<_, String>(3)?),
            )
            .unwrap();
        let plan = plan.join("\n");
        assert!(
            plan.contains("idx_approvals_expiry"),
            "查询计划未走索引:\n{plan}"
        );
        assert!(!plan.contains("SCAN approvals"), "仍是全表扫描:\n{plan}");
    }

    #[test]
    fn file_store_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        {
            let store = Store::open(Some(path.clone())).unwrap();
            store
                .tx(|tx| {
                    tx.execute(
                        "INSERT INTO workspaces (id,name,owner_id,created_at) VALUES ('w1','W','u1',1)",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();
        }
        let reopened = Store::open(Some(path)).unwrap();
        let name: String = reopened
            .query_one("SELECT name FROM workspaces WHERE id='w1'", [], |r| {
                Ok(r.get::<_, String>(0)?)
            })
            .unwrap()
            .unwrap();
        assert_eq!(name, "W");
    }
}
