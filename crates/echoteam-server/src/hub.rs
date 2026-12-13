//! 连接中心：谁在线、订阅了哪些频道、哪些 Agent 任务正在跑。
//!
//! 这一层**不碰存储**，只做三件事：
//!
//! 1. 维护 `conn → 发送队列` 的注册表（人 / Agent 两套）；
//! 2. 按成员可见性把帧投递给对应连接；
//! 3. 记住 `task_id → 消息` 的映射，让 Agent 的 `Delta` 帧能找到落点。
//!
//! 可见性判定由调用方（routes）用 store 算出成员列表后传入——Hub 不知道
//! 频道成员关系，也就不可能和 store 的判断跑偏成两份真相。

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use echoteam_domain::model::{AgentCapabilities, Id};
use echoteam_domain::{AgentOutbound, ServerFrame};
use tokio::sync::mpsc;

/// 单条连接的下行队列容量。满了说明客户端读得太慢，直接断开比无限堆积好。
pub const OUTBOX_CAPACITY: usize = 512;

#[derive(Debug)]
struct ClientConn {
    member_id: Id,
    tx: mpsc::Sender<ServerFrame>,
    subscriptions: HashSet<Id>,
}

#[derive(Debug)]
struct AgentConn {
    tx: mpsc::Sender<AgentOutbound>,
}

/// 一次已派发的 Agent 任务。
#[derive(Debug, Clone)]
pub struct TaskState {
    pub task_id: String,
    pub agent_id: Id,
    pub channel_id: Id,
    /// 触发任务的消息。
    pub trigger_message_id: Id,
    /// `Begin` 之后才有：产出的那条流式消息。
    pub message_id: Option<Id>,
}

#[derive(Debug, Default)]
struct HubInner {
    clients: HashMap<u64, ClientConn>,
    agents: HashMap<Id, AgentConn>,
    tasks: HashMap<String, TaskState>,
}

#[derive(Debug)]
pub struct Hub {
    inner: RwLock<HubInner>,
    next_conn: AtomicU64,
}

impl Default for Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Hub {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HubInner::default()),
            next_conn: AtomicU64::new(1),
        }
    }

    // ───────────── 注册 / 注销 ─────────────

    pub fn register_client(
        &self,
        member_id: &str,
    ) -> (u64, mpsc::Sender<ServerFrame>, mpsc::Receiver<ServerFrame>) {
        let (tx, rx) = mpsc::channel(OUTBOX_CAPACITY);
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.clients.insert(
            id,
            ClientConn {
                member_id: member_id.to_string(),
                tx: tx.clone(),
                subscriptions: HashSet::new(),
            },
        );
        (id, tx, rx)
    }

    pub fn register_agent(
        &self,
        member_id: &str,
        _capabilities: AgentCapabilities,
    ) -> (mpsc::Sender<AgentOutbound>, mpsc::Receiver<AgentOutbound>) {
        let (tx, rx) = mpsc::channel(OUTBOX_CAPACITY);
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.agents.insert(
            member_id.to_string(),
            AgentConn { tx: tx.clone() },
        );
        (tx, rx)
    }

    pub fn unregister_client(&self, conn_id: u64) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.clients.remove(&conn_id);
    }

    /// 某成员当前还有几条客户端连接（多端登录时用于判断是否真的下线）。
    pub fn client_count_of(&self, member_id: &str) -> usize {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner
            .clients
            .values()
            .filter(|c| c.member_id == member_id)
            .count()
    }

    /// 注销 Agent 连接。
    ///
    /// 已知局限：同一 Agent 重连时，旧连接的收尾任务可能晚于新连接注册而执行
    /// 到这里，把新连接误删。生产实现应给连接带上代次号并比对；M0 用
    /// "重连即接管"的语义，误删的代价是该 Agent 漏收一条任务，重连即可恢复。
    pub fn unregister_agent(&self, member_id: &str) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.agents.remove(member_id);
    }

    pub fn agent_online(&self, member_id: &str) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.agents.contains_key(member_id)
    }



    pub fn subscribe(&self, conn_id: u64, channel_ids: &[Id]) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = inner.clients.get_mut(&conn_id) {
            for id in channel_ids {
                c.subscriptions.insert(id.clone());
            }
        }
    }

    pub fn unsubscribe(&self, conn_id: u64, channel_ids: &[Id]) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = inner.clients.get_mut(&conn_id) {
            for id in channel_ids {
                c.subscriptions.remove(id);
            }
        }
    }

    // ───────────── 投递 ─────────────

    /// 向一组成员的所有在线连接投递（同一成员多端登录会全部收到）。
    pub fn send_to_members(&self, member_ids: &[Id], frame: &ServerFrame) {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let targets: HashSet<&str> = member_ids.iter().map(String::as_str).collect();
        for conn in inner.clients.values() {
            if targets.contains(conn.member_id.as_str()) {
                // try_send：客户端读得太慢时**丢帧**而不是阻塞整个广播。
                // 代价是前端可能漏掉一条 MessageCreated；M0 没有游标补拉，
                // 刷新页面即可恢复（M1 会用 seq 做增量补拉）。
                let _ = conn.tx.try_send(frame.clone());
            }
        }
    }

    /// 向所有连接投递（成员状态变化等全局事件）。
    pub fn broadcast(&self, frame: &ServerFrame) {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        for conn in inner.clients.values() {
            let _ = conn.tx.try_send(frame.clone());
        }
    }

    /// 向单个成员投递（错误回报）。
    pub fn send_to_member(&self, member_id: &str, frame: &ServerFrame) {
        self.send_to_members(&[member_id.to_string()], frame);
    }

    /// 向**一条连接**投递。
    ///
    /// 客户端更新必须按连接走而不是按成员走：同一个人可能同时开着桌面程序和
    /// 浏览器标签页，前者要 `.exe`、后者只要刷新页面——按成员广播会让两个都
    /// 收到同一份包。
    pub fn send_to_conn(&self, conn_id: u64, frame: &ServerFrame) {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = inner.clients.get(&conn_id) {
            let _ = conn.tx.try_send(frame.clone());
        }
    }

    /// 取某 Agent 的下行发送队列（心跳等点对点帧）。

    /// 向 Agent 投递网关帧。
    pub fn send_to_agent(&self, agent_id: &str, frame: &AgentOutbound) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match inner.agents.get(agent_id) {
            Some(conn) => conn.tx.try_send(frame.clone()).is_ok(),
            None => false,
        }
    }

    /// 订阅了某频道的全部在线 Agent（主动式 Agent 收消息用）。

    // ───────────── 任务 ─────────────

    pub fn track_task(&self, task: TaskState) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.tasks.insert(task.task_id.clone(), task);
    }

    pub fn task(&self, task_id: &str) -> Option<TaskState> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.tasks.get(task_id).cloned()
    }

    /// 记录 `Begin` 产出的消息 id（同一任务只允许 Begin 一次）。
    pub fn bind_task_message(&self, task_id: &str, message_id: &str) -> Option<TaskState> {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let task = inner.tasks.get_mut(task_id)?;
        if task.message_id.is_some() {
            return None;
        }
        task.message_id = Some(message_id.to_string());
        Some(task.clone())
    }

    /// 取走某 Agent 的全部在途任务（连接断开时清理用）。
    pub fn take_tasks_of_agent(&self, agent_id: &str) -> Vec<TaskState> {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<String> = inner
            .tasks
            .values()
            .filter(|t| t.agent_id == agent_id)
            .map(|t| t.task_id.clone())
            .collect();
        ids.iter()
            .filter_map(|id| inner.tasks.remove(id))
            .collect()
    }

    pub fn finish_task(&self, task_id: &str) -> Option<TaskState> {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.tasks.remove(task_id)
    }

    /// 在线且具备主动能力的 Agent（订阅关系由调用方按 store 判定——
    /// Hub 不认识频道成员，避免两份真相）。

    pub fn agent_active_tasks(&self, agent_id: &str) -> u32 {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner
            .tasks
            .values()
            .filter(|t| t.agent_id == agent_id)
            .count() as u32
    }

    pub fn agent_tasks_of_channel(&self, agent_id: &str, channel_id: &str) -> Vec<TaskState> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner
            .tasks
            .values()
            .filter(|t| t.agent_id == agent_id && t.channel_id == channel_id)
            .cloned()
            .collect()
    }

    pub fn stats(&self) -> HubStats {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        HubStats {
            clients: inner.clients.len(),
            agents: inner.agents.len(),
            tasks: inner.tasks.len(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubStats {
    pub clients: usize,
    pub agents: usize,
    pub tasks: usize,
}
