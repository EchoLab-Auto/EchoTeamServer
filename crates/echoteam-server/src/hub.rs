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
use tokio::sync::{mpsc, watch};

pub const OUTBOX_CAPACITY: usize = 512;
// 不另起异步发送任务，突发缓冲与常规队列共享 FIFO 和硬上限。
const BURST: usize = 64;

#[derive(Debug)]
struct Outbox<T> {
    queue: mpsc::Sender<T>,
    stop: watch::Sender<bool>,
}

fn outbox<T>() -> (Outbox<T>, watch::Receiver<bool>, mpsc::Receiver<T>) {
    let (queue, rx) = mpsc::channel(OUTBOX_CAPACITY + BURST);
    let (stop, signal) = watch::channel(false);
    (Outbox { queue, stop }, signal, rx)
}

enum Delivery {
    Queued,
    Unreachable,
    Congested,
}

impl<T> Outbox<T> {
    fn push(&self, frame: T) -> bool {
        matches!(self.try_push(frame), Delivery::Queued)
    }

    fn try_push(&self, frame: T) -> Delivery {
        if *self.stop.borrow() {
            return Delivery::Unreachable;
        }
        match self.queue.try_send(frame) {
            Ok(()) => Delivery::Queued,
            Err(mpsc::error::TrySendError::Closed(_)) => Delivery::Unreachable,
            Err(mpsc::error::TrySendError::Full(_)) => {
                if !self.stop.send_replace(true) {
                    tracing::warn!(frame = std::any::type_name::<T>(), "下行队列超限，关闭慢连接以触发重新同步");
                }
                Delivery::Congested
            }
        }
    }
}

#[derive(Debug)]
struct ClientConn {
    member_id: Id,
    tx: Outbox<ServerFrame>,
    subscriptions: HashSet<Id>,
}

#[derive(Debug)]
struct AgentConn {
    generation: u64,
    tx: Outbox<AgentOutbound>,
}

/// 一次已派发的 Agent 任务。
#[derive(Debug, Clone)]
pub struct TaskState {
    pub task_id: String,
    pub agent_id: Id,
    pub channel_id: Id,
    /// 触发任务的消息。
    pub trigger_message_id: Id,
    /// 仅显式触发者接收 Begin 前的失败提示；后台订阅不打扰发言人。
    pub notify_on_failure: Option<Id>,
    /// `Begin` 之后才有：产出的那条流式消息。
    pub message_id: Option<Id>,
    /// Agent 侧块下标 → 存储侧块下标（`None` = 思考 / 工具等内部过程块，已丢弃不落库）。
    ///
    /// Agent 自己按它发出的块计数（SDK 的 `push_block` 就是自增计数），所以丢弃
    /// 内部块后下标会错位——这张表负责把 Agent 的 `block_index` 翻译成存储下标。
    pub block_slots: Vec<Option<usize>>,
}

#[derive(Debug, Default)]
struct HubInner {
    clients: HashMap<u64, ClientConn>,
    agents: HashMap<Id, AgentConn>,
    tasks: HashMap<String, TaskState>,
    dispatch_ok: u64,
    dispatch_unreachable: u64,
    dispatch_congested: u64,
}

#[derive(Debug)]
pub struct Hub {
    inner: RwLock<HubInner>,
    next_conn: AtomicU64,
    lifecycle: [std::sync::Mutex<()>; 64],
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
            lifecycle: std::array::from_fn(|_| std::sync::Mutex::new(())),
        }
    }

    // ───────────── 注册 / 注销 ─────────────

    pub fn register_client(
        &self,
        member_id: &str,
    ) -> (u64, watch::Receiver<bool>, mpsc::Receiver<ServerFrame>) {
        let (tx, stop, rx) = outbox();
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.clients.insert(
            id,
            ClientConn {
                member_id: member_id.to_string(),
                tx,
                subscriptions: HashSet::new(),
            },
        );
        (id, stop, rx)
    }

    pub fn register_agent(
        &self,
        member_id: &str,
        _capabilities: AgentCapabilities,
    ) -> (u64, watch::Receiver<bool>, mpsc::Receiver<AgentOutbound>) {
        let (tx, stop, rx) = outbox();
        let generation = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.agents.insert(member_id.to_string(), AgentConn { tx, generation });
        (generation, stop, rx)
    }

    pub fn unregister_client(&self, conn_id: u64) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.clients.remove(&conn_id);
    }

    /// 快照去重后再查库，不持有 Hub 锁做数据库操作。
    pub fn online_client_ids(&self) -> HashSet<Id> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.clients.values().map(|c| c.member_id.clone()).collect()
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

    /// 生命周期锁不跨网络等待；同身份的注册、旧任务收尾、令牌轮换互斥。
    pub fn lifecycle(&self, id: &str) -> std::sync::MutexGuard<'_, ()> {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut hash = DefaultHasher::new();
        id.hash(&mut hash);
        self.lifecycle[hash.finish() as usize % self.lifecycle.len()]
            .lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn current_agent(&self, id: &str, generation: u64) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.agents.get(id).is_some_and(|c| c.generation == generation)
    }

    pub fn unregister_agent(&self, id: &str, generation: u64) -> bool {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if !inner.agents.get(id).is_some_and(|c| c.generation == generation) { return false; }
        inner.agents.remove(id);
        true
    }

    pub fn disconnect_agent(&self, id: &str) {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = inner.agents.get(id) { conn.tx.stop.send_replace(true); }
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
                conn.tx.push(frame.clone());
            }
        }
    }

    /// 向所有连接投递（成员状态变化等全局事件）。
    pub fn broadcast(&self, frame: &ServerFrame) {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        for conn in inner.clients.values() {
            conn.tx.push(frame.clone());
        }
    }

    /// 向单个成员投递（错误回报 / 未读汇总 / 历史补拉）。
    ///
    /// 直接遍历而不绕 `send_to_members`：那条路要先 `to_string()` 造一个
    /// 单元素 `Vec`，再收成 `HashSet<&str>`。这个函数在"每条消息 × 每个
    /// 在线成员"与 WS 逐帧回复上都很热，两次分配没必要。
    pub fn send_to_member(&self, member_id: &str, frame: &ServerFrame) {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        for conn in inner.clients.values() {
            if conn.member_id == member_id {
                conn.tx.push(frame.clone());
            }
        }
    }

    /// 向**一条连接**投递。
    ///
    /// 客户端更新必须按连接走而不是按成员走：同一个人可能同时开着桌面程序和
    /// 浏览器标签页，前者要 `.exe`、后者只要刷新页面——按成员广播会让两个都
    /// 收到同一份包。
    pub fn send_to_conn(&self, conn_id: u64, frame: &ServerFrame) {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = inner.clients.get(&conn_id) {
            conn.tx.push(frame.clone());
        }
    }

    /// 向 Agent 投递网关帧。
    pub fn send_to_agent(&self, agent_id: &str, frame: &AgentOutbound) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match inner.agents.get(agent_id) {
            Some(conn) => conn.tx.push(frame.clone()),
            None => false,
        }
    }

    // ───────────── 任务 ─────────────

    // 投递和登记不可被断开/接管分割。
    pub fn dispatch_task(&self, task: TaskState, frame: AgentOutbound) -> bool {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let result = match inner.agents.get(&task.agent_id) {
            Some(conn) => conn.tx.try_push(frame),
            None => Delivery::Unreachable,
        };
        match result {
            Delivery::Queued => {
                inner.tasks.insert(task.task_id.clone(), task);
                inner.dispatch_ok += 1;
                true
            }
            Delivery::Unreachable => {
                inner.dispatch_unreachable += 1;
                false
            }
            Delivery::Congested => {
                inner.dispatch_congested += 1;
                false
            }
        }
    }

    /// 实例累计派发结果（成功仅指入队）和瞬时负载。在线口径同 stats，容量含突发缓冲。
    pub fn performance(&self) -> serde_json::Value {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut used = 0;
        let mut capacity = 0;
        let mut max_used = 0;
        for conn in inner.agents.values() {
            let queue = &conn.tx.queue;
            let depth = queue.max_capacity() - queue.capacity();
            capacity += queue.max_capacity();
            used += depth;
            max_used = max_used.max(depth);
        }
        let (ok, unreachable, congested) = (
            inner.dispatch_ok,
            inner.dispatch_unreachable,
            inner.dispatch_congested,
        );
        let online = inner.agents.len();
        let active = inner.tasks.len();
        drop(inner);
        serde_json::json!({
            "dispatch_total": ok + unreachable + congested,
            "dispatch_ok": ok,
            "dispatch_unreachable": unreachable,
            "dispatch_congested": congested,
            "online_agents": online,
            "agent_queue_used": used,
            "agent_queue_capacity": capacity,
            "agent_queue_max_used": max_used,
            "active_tasks": active,
        })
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

    /// 记录 `Begin` 时建立的块槽位映射（Agent 下标 → 存储下标）。
    pub fn set_block_slots(&self, task_id: &str, slots: Vec<Option<usize>>) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(task) = inner.tasks.get_mut(task_id) {
            task.block_slots = slots;
        }
    }

    /// 查某个 Agent 侧块下标对应的存储下标。
    ///
    /// - `Some(Some(i))` → 存储块 `i`；
    /// - `Some(None)` → 该槽位是已丢弃的内部过程块；
    /// - `None` → 没有这份记录（越界 / 老任务），调用方按原下标处理。
    pub fn block_slot(&self, task_id: &str, index: usize) -> Option<Option<usize>> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner
            .tasks
            .get(task_id)
            .and_then(|task| task.block_slots.get(index).copied())
    }

    /// `PushBlock` 追加一个槽位：内部过程块记 `None`，其余记新落库的下标。
    pub fn push_block_slot(&self, task_id: &str, slot: Option<usize>) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(task) = inner.tasks.get_mut(task_id) {
            task.block_slots.push(slot);
        }
    }

    /// `SetBlock` 把一个已丢弃的槽位改写成了可见块：更新映射到新落库的下标。
    pub fn set_block_slot(&self, task_id: &str, index: usize, slot: Option<usize>) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(task) = inner.tasks.get_mut(task_id) {
            if let Some(entry) = task.block_slots.get_mut(index) {
                *entry = slot;
            }
        }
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

#[cfg(test)]
mod delivery_tests {
    use super::*;

    #[test]
    fn stale_close_cannot_remove_new_session() {
        let hub = Hub::new();
        let (old, signal, _rx) = hub.register_agent("a", Default::default());
        let (new, _, mut rx) = hub.register_agent("a", Default::default());
        assert!(signal.has_changed().is_err());
        assert!(!hub.unregister_agent("a", old));
        assert!(hub.send_to_agent("a", &AgentOutbound::Ping));
        assert!(matches!(rx.try_recv(), Ok(AgentOutbound::Ping)));
        assert!(hub.unregister_agent("a", new));
    }

    #[test]
    fn burst_preserves_order_and_overflow_is_local() {
        let hub = Hub::new();
        let (slow, stopped, mut rx) = hub.register_client("u");
        let (_, healthy, mut other) = hub.register_client("u");
        for _ in 0..OUTBOX_CAPACITY { hub.send_to_conn(slow, &ServerFrame::Pong); }
        hub.send_to_conn(slow, &ServerFrame::error("last", "marker"));
        for _ in 0..OUTBOX_CAPACITY { assert!(matches!(rx.try_recv(), Ok(ServerFrame::Pong))); }
        assert!(matches!(rx.try_recv(), Ok(ServerFrame::Error { .. })));
        assert!(!*stopped.borrow());
        for _ in 0..OUTBOX_CAPACITY + BURST { hub.send_to_conn(slow, &ServerFrame::Pong); }
        hub.broadcast(&ServerFrame::Pong);
        assert!(*stopped.borrow());
        assert!(!*healthy.borrow());
        assert!(matches!(other.try_recv(), Ok(ServerFrame::Pong)));
    }

    #[test]
    fn agent_backpressure_rejects_new_work() {
        let hub = Hub::new();
        let (_, stop, mut rx) = hub.register_agent("a", Default::default());
        for _ in 0..OUTBOX_CAPACITY + BURST { assert!(hub.send_to_agent("a", &AgentOutbound::Ping)); }
        assert!(!hub.send_to_agent("a", &AgentOutbound::Ping));
        assert!(*stop.borrow());
        rx.try_recv().unwrap();
        assert!(!hub.send_to_agent("a", &AgentOutbound::Ping));
    }

    fn dispatch(hub: &Hub, agent: &str) -> bool {
        let task = TaskState {
            task_id: "private-task".into(),
            agent_id: agent.into(),
            channel_id: "private-channel".into(),
            trigger_message_id: "private-trigger".into(),
            notify_on_failure: None,
            message_id: None,
            block_slots: vec![],
        };
        hub.dispatch_task(task, AgentOutbound::Ping)
    }

    #[test]
    fn performance_is_instance_local_and_tracks_live_load() {
        let hub = Hub::new();
        let (_, _, mut rx) = hub.register_agent("a", Default::default());
        let (generation, _, _other) = hub.register_agent("b", Default::default());
        assert!(hub.send_to_agent("b", &AgentOutbound::Ping));
        assert!(dispatch(&hub, "a"));
        assert_eq!(hub.performance(), serde_json::json!({
            "dispatch_total": 1, "dispatch_ok": 1, "dispatch_unreachable": 0,
            "dispatch_congested": 0, "online_agents": 2, "agent_queue_used": 2,
            "agent_queue_capacity": 2 * (OUTBOX_CAPACITY + BURST),
            "agent_queue_max_used": 1, "active_tasks": 1,
        }));
        assert_eq!(Hub::new().performance()["dispatch_total"], 0);
        rx.try_recv().unwrap();
        assert!(hub.unregister_agent("b", generation));
        assert_eq!(hub.performance()["agent_queue_used"], 0);
        assert_eq!(hub.performance()["active_tasks"], 1);
        hub.finish_task("private-task").unwrap();
        assert_eq!(hub.performance()["active_tasks"], 0);
        assert_eq!(hub.performance()["dispatch_ok"], 1);
    }

    #[test]
    fn dispatch_distinguishes_full_from_missing_closed_or_stopped() {
        let hub = Hub::new();
        assert!(!dispatch(&hub, "missing"));
        let (_, _, rx) = hub.register_agent("closed", Default::default());
        drop(rx);
        assert!(!dispatch(&hub, "closed"));
        let (_, stop, _rx) = hub.register_agent("slow", Default::default());
        for _ in 0..OUTBOX_CAPACITY + BURST {
            assert!(hub.send_to_agent("slow", &AgentOutbound::Ping));
        }
        assert!(!dispatch(&hub, "slow"));
        assert!(*stop.borrow());
        assert!(!dispatch(&hub, "slow"));
        let stats = hub.performance();
        assert_eq!(stats["dispatch_total"], 4);
        assert_eq!(stats["dispatch_congested"], 1);
        assert_eq!(stats["dispatch_unreachable"], 3);
        assert_eq!(stats["dispatch_ok"], 0);
        assert_eq!(stats["active_tasks"], 0);
    }
}
