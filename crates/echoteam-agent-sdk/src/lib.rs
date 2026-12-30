//! EchoTeam Agent SDK
//!
//! 目标：让"写一个 Agent"只需要关心**生成什么内容**，不必重复实现连接、
//! 注册、重连、心跳与 `begin/delta/end` 的时序。
//!
//! ```no_run
//! use std::time::Duration;
//! use echoteam_agent_sdk::{run_agent, TaskContext};
//!
//! # async fn demo() -> anyhow::Result<()> {
//! run_agent("ws://127.0.0.1:8787/ws/agent", "atk_…", |ctx: TaskContext| async move {
//!     ctx.begin_text()?;                       // 建一条流式消息
//!     ctx.stream(0, "你好，我是示例 Agent。", 3, Duration::from_millis(20)).await?;
//!     ctx.finish()?;                           // 收尾为 final
//!     Ok(())
//! })
//! .await
//! # }
//! ```
//!
//! 三个设计取舍：
//!
//! - **闭包而不是 trait**：不需要 `async-trait`，也不需要处理 object safety；
//!   一个 Agent 就是一个 `Fn(TaskContext) -> impl Future`。
//! - **取消是协作式的**：`TaskContext::cancelled()` 由 SDK 后台更新，业务在
//!   长循环里自己检查；SDK 不会强制 abort 你的 future（那会丢掉清理逻辑）。
//! - **重连在 SDK 里**：常驻 Agent 不该因为服务端重启就退出。

mod buffer;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use echoteam_domain::model::{Block, Member, Message, ToolStatus};
use echoteam_domain::protocol::{AgentInbound, AgentOutbound, AgentTask};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_tungstenite::tungstenite::Message as WsMessage;

/// 出站帧队列（多个任务并发时共用一个 sink）。
type Outbox = mpsc::UnboundedSender<AgentInbound>;
/// 被取消的任务集合。
type Cancelled = Arc<Mutex<HashSet<String>>>;
/// 等待中的审批：`call_id -> 回传通道`。
type PendingApprovals = Arc<Mutex<HashMap<String, oneshot::Sender<ApprovalOutcome>>>>;

/// 审批结果。
#[derive(Debug, Clone)]
pub struct ApprovalOutcome {
    pub approved: bool,
    pub note: Option<String>,
    /// 决策人显示名（Agent 可以在回复里写"经 X 批准"）。
    pub decided_by: Option<String>,
}

/// 一次任务的处理上下文。
///
/// 所有方法都是"发一帧给服务端"，失败只说明连接已断（下一个 `?` 会结束任务），
/// 因此返回 `anyhow::Result` 而不是把错误吞掉。
pub struct TaskContext {
    task: AgentTask,
    out: Outbox,
    cancelled: Cancelled,
    agent: AgentInfo,
    /// 已发出的块数（`begin` 时设定，`push_block` 自增），用于返回真实下标
    /// 而不是让调用方自己数——数错就会把工具状态写到别的块上。
    blocks: Arc<AtomicUsize>,
    /// 等待中的审批回调（`call_id` 索引）。
    approvals: PendingApprovals,
}

/// Agent 自身的标识信息（注册成功后才有）。
#[derive(Debug, Clone)]
pub struct AgentInfo {
    pub me: Member,
    pub server_version: String,
}

impl TaskContext {
    /// 服务端派发的原始任务（含频道、触发消息、历史）。
    pub fn task(&self) -> &AgentTask {
        &self.task
    }

    pub fn agent(&self) -> &AgentInfo {
        &self.agent
    }

    /// 触发消息的纯文本（已剔除工具/推理块）。
    pub fn trigger_text(&self) -> String {
        self.task.trigger.message.plain_text()
    }

    /// 频道里的历史消息（升序，含触发消息）。
    pub fn history(&self) -> &[Message] {
        &self.task.history
    }

    /// 用户是否已经取消了这个任务。
    pub fn cancelled(&self) -> bool {
        // 同步查询用 try_lock：取消是幂等的标志位，阻塞等待锁只会拖慢业务循环
        self.cancelled
            .try_lock()
            .map(|set| set.contains(&self.task.task_id))
            .unwrap_or(false)
    }

    /// 建一条流式消息（一个空 text 块）。同一个任务只能调用一次。
    pub fn begin_text(&self) -> anyhow::Result<()> {
        self.begin(vec![Block::Text {
            text: String::new(),
        }])
    }

    /// 用自定义的初始块建消息。
    ///
    /// 思考（`Block::Reasoning`）与工具（`Block::Tool`）块属于 Agent 内部过程：
    /// 服务端接受但丢弃，不会落库或展示。
    pub fn begin(&self, blocks: Vec<Block>) -> anyhow::Result<()> {
        self.blocks.store(blocks.len(), Ordering::SeqCst);
        self.send(AgentInbound::Begin {
            task_id: self.task.task_id.clone(),
            blocks,
        })
    }

    /// 往第 `index` 块追加增量。
    pub fn delta(&self, index: usize, delta: impl Into<String>) -> anyhow::Result<()> {
        self.send(AgentInbound::Delta {
            task_id: self.task.task_id.clone(),
            block_index: index,
            delta: delta.into(),
        })
    }

    /// 追加一个新块，返回它的下标。
    ///
    /// 思考 / 工具块仍可调用（不会报错），但服务端会丢弃它们；
    /// 下标仍按发出顺序计数，后续 `delta` / `set_block` 不会错位。
    pub fn push_block(&self, block: Block) -> anyhow::Result<usize> {
        let index = self.blocks.fetch_add(1, Ordering::SeqCst);
        self.send(AgentInbound::PushBlock {
            task_id: self.task.task_id.clone(),
            block,
        })?;
        Ok(index)
    }

    /// 整块替换（工具状态流转：running → succeeded/failed）。
    pub fn set_block(&self, index: usize, block: Block) -> anyhow::Result<()> {
        self.send(AgentInbound::SetBlock {
            task_id: self.task.task_id.clone(),
            block_index: index,
            block,
        })
    }

    /// 声明一次工具调用开始（插入 tool 块，`running`），返回块下标。
    pub fn tool_start(
        &self,
        call_id: &str,
        name: &str,
        input: impl Into<String>,
    ) -> anyhow::Result<usize> {
        self.push_block(Block::Tool {
            call_id: call_id.to_string(),
            name: name.to_string(),
            input: input.into(),
            output: None,
            status: ToolStatus::Running,
            error: None,
        })
    }

    /// 工具完成：把 `index` 处的块替换成结果状态（保留原始入参，便于前端回看）。
    pub fn tool_finish(
        &self,
        index: usize,
        call_id: &str,
        name: &str,
        input: impl Into<String>,
        output: impl Into<String>,
    ) -> anyhow::Result<()> {
        self.set_block(
            index,
            Block::Tool {
                call_id: call_id.to_string(),
                name: name.to_string(),
                input: input.into(),
                output: Some(output.into()),
                status: ToolStatus::Succeeded,
                error: None,
            },
        )
    }

    /// 工具失败：状态置 failed 并带上错误文本。
    pub fn tool_fail(
        &self,
        index: usize,
        call_id: &str,
        name: &str,
        input: impl Into<String>,
        error: impl Into<String>,
    ) -> anyhow::Result<()> {
        self.set_block(
            index,
            Block::Tool {
                call_id: call_id.to_string(),
                name: name.to_string(),
                input: input.into(),
                output: None,
                status: ToolStatus::Failed,
                error: Some(error.into()),
            },
        )
    }

    /// 结束任务（消息转 `final`）。
    pub fn finish(&self) -> anyhow::Result<()> {
        self.send(AgentInbound::End {
            task_id: self.task.task_id.clone(),
        })
    }

    /// 任务失败（消息转 `failed`，并追加一条 notice 说明原因）。
    pub fn fail(&self, reason: impl Into<String>) -> anyhow::Result<()> {
        self.send(AgentInbound::Fail {
            task_id: self.task.task_id.clone(),
            error: reason.into(),
        })
    }

    /// 把一段文本按字符切块流式写入第 `index` 块，带可取消的节奏。
    ///
    /// `chunk` 是每次写入的字符数（不是字节——按字符切不会切坏 UTF-8），
    /// `delay` 是每块之间的停顿。
    pub async fn stream(
        &self,
        index: usize,
        text: &str,
        chunk: usize,
        delay: Duration,
    ) -> anyhow::Result<()> {
        let chars: Vec<char> = text.chars().collect();
        for part in chars.chunks(chunk.max(1)) {
            if self.cancelled() {
                return Ok(());
            }
            self.delta(index, part.iter().collect::<String>())?;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        Ok(())
    }

    /// 请求人工审批一次工具调用，并**阻塞等待**结果。
    ///
    /// 这是 M2 的核心交互：Agent 想在真实环境里执行有副作用的动作（删文件、
    /// 发请求、改仓库），必须先拿到人的同意。调用方应该在 `tool_start` 之后、
    /// 真正执行之前调用它。
    ///
    /// 返回 `Err` 表示连接断了（不是"被拒绝"——拒绝是 `Ok(approved=false)`）。
    pub async fn request_approval(
        &self,
        call_id: &str,
        tool_name: &str,
        tool_input: &str,
        reason: Option<String>,
    ) -> anyhow::Result<ApprovalOutcome> {
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.approvals.lock().await;
            map.insert(call_id.to_string(), tx);
        }
        self.send(AgentInbound::RequestApproval {
            task_id: self.task.task_id.clone(),
            call_id: call_id.to_string(),
            tool_name: tool_name.to_string(),
            tool_input: tool_input.to_string(),
            reason,
        })?;
        // 取消优先：用户点了停止就不必再等审批
        tokio::select! {
            outcome = rx => outcome.map_err(|_| anyhow::anyhow!("审批通道已关闭")),
            _ = wait_cancelled(&self.cancelled, &self.task.task_id) => {
                Ok(ApprovalOutcome {
                    approved: false,
                    note: Some("任务已取消".to_string()),
                    decided_by: None,
                })
            }
        }
    }

    /// 清理某个 call 的等待槽（`request_approval` 超时或放弃时调用）。
    pub async fn forget_approval(&self, call_id: &str) {
        self.approvals.lock().await.remove(call_id);
    }

    /// 主动发一条完整消息（不依赖任务，常用于主动式 Agent 或 DM 补一句）。
    pub fn send_message(&self, channel_id: &str, blocks: Vec<Block>) -> anyhow::Result<()> {
        self.send(AgentInbound::SendMessage {
            client_msg_id: None,
            channel_id: channel_id.to_string(),
            blocks,
            reply_to: None,
        })
    }

    fn send(&self, frame: AgentInbound) -> anyhow::Result<()> {
        self.out
            .send(frame)
            .map_err(|_| anyhow::anyhow!("Agent 连接已断开"))
    }
}

/// 连接网关并持续处理任务；断线自动重连，直到进程退出。
///
/// `handler` 会被并发调用（多个频道同时 @ 你时），所以它必须是 `Fn` 而不是
/// `FnOnce`，并且内部不要持有需要串行的可变状态（要串行就自己加锁）。
pub async fn run_agent<F, Fut>(
    url: impl Into<String>,
    token: impl Into<String>,
    handler: F,
) -> anyhow::Result<()>
where
    F: Fn(TaskContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let url = url.into();
    let token = token.into();
    let handler = Arc::new(handler);
    let mut backoff = Duration::from_secs(1);

    loop {
        tracing::info!(%url, "连接 Agent 网关");
        match session(&url, &token, handler.clone()).await {
            Ok(()) => {
                tracing::info!("会话结束，1s 后重连");
                backoff = Duration::from_secs(1);
            }
            Err(e) => {
                tracing::error!(error = %e, "会话失败，{}s 后重连", backoff.as_secs());
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

/// 等到某个任务被取消（用于与审批等待做 `select!`）。
async fn wait_cancelled(cancelled: &Cancelled, task_id: &str) {
    loop {
        if cancelled.lock().await.contains(task_id) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn session<F, Fut>(url: &str, token: &str, handler: Arc<F>) -> anyhow::Result<()>
where
    F: Fn(TaskContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let (ws, _) = tokio_tungstenite::connect_async(url).await?;
    let (mut sink, mut stream) = ws.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<AgentInbound>();
    out_tx.send(AgentInbound::Register {
        token: token.to_string(),
        capabilities: None,
        tools: None,
    })?;

    let cancelled: Cancelled = Arc::new(Mutex::new(HashSet::new()));
    let approvals: PendingApprovals = Arc::new(Mutex::new(HashMap::new()));
    let mut agent_info: Option<AgentInfo> = None;

    let batch = std::env::var("ECHOTEAM_STREAM_BATCH").as_deref() != Ok("0");
    let mut buffer = buffer::Buffer::default();
    loop {
        tokio::select! {
            _ = buffer.deadline() => {
                if let Some(frame) = buffer.flush() {
                    sink.send(WsMessage::Text(serde_json::to_string(&frame)?)).await?;
                }
            }
            Some(frame) = out_rx.recv() => {
                if let AgentInbound::Delta { task_id, .. } = &frame {
                    if cancelled.lock().await.contains(task_id) { continue; }
                }
                let frames = if batch { buffer.push(frame) } else { [Some(frame), None] };
                for item in frames.into_iter().flatten() {
                    sink.send(WsMessage::Text(serde_json::to_string(&item)?)).await?;
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(WsMessage::Text(text))) => {
                        match serde_json::from_str::<AgentOutbound>(&text) {
                            Ok(AgentOutbound::Registered { me, server, .. }) => {
                                tracing::info!(agent = %me.display_name, "已注册");
                                agent_info = Some(AgentInfo {
                                    me,
                                    server_version: server.version,
                                });
                            }
                            Ok(AgentOutbound::Task { task }) => {
                                let Some(info) = agent_info.clone() else {
                                    tracing::warn!("任务在注册完成前到达，忽略");
                                    continue;
                                };
                                tracing::info!(task = %task.task_id, channel = %task.channel.name, "收到任务");
                                let ctx = TaskContext {
                                    task,
                                    out: out_tx.clone(),
                                    cancelled: cancelled.clone(),
                                    agent: info,
                                    blocks: Arc::new(AtomicUsize::new(0)),
                                    approvals: approvals.clone(),
                                };
                                let handler = handler.clone();
                                tokio::spawn(async move {
                                    if let Err(e) = handler(ctx).await {
                                        tracing::error!(error = %e, "任务处理失败");
                                    }
                                });
                            }
                            Ok(AgentOutbound::Cancel { task_id }) => {
                                tracing::info!(%task_id, "收到取消");
                                buffer.cancel(&task_id);
                                cancelled.lock().await.insert(task_id);
                            }
                            Ok(AgentOutbound::ApprovalDecision { call_id, approved, note, decided_by, .. }) => {
                                tracing::info!(%call_id, approved, "收到审批结果");
                                let sender = approvals.lock().await.remove(&call_id);
                                if let Some(tx) = sender {
                                    // 接收端可能已经放弃等待（取消/超时），忽略发送失败
                                    let _ = tx.send(ApprovalOutcome { approved, note, decided_by });
                                } else {
                                    tracing::warn!(%call_id, "审批结果找不到等待者（可能已取消）");
                                }
                            }
                            Ok(AgentOutbound::Message { message }) => {
                                tracing::debug!(id = %message.id, "旁听消息");
                            }
                            Ok(AgentOutbound::History { request_id, messages, .. }) => {
                                // SDK 形态不主动查历史（任务帧已带好上下文）；
                                // 走到这里说明服务端回了别人发起的查询，记一条便于排查。
                                tracing::debug!(%request_id, count = messages.len(), "历史响应");
                            }
                            Ok(AgentOutbound::Members { request_id, members }) => {
                                tracing::debug!(%request_id, count = members.len(), "成员响应");
                            }
                            Ok(AgentOutbound::MessageAck { message_id, .. }) => {
                                tracing::debug!(%message_id, "主动消息已落库");
                            }
                            Ok(AgentOutbound::MessageRejected { code, message, .. })
                            | Ok(AgentOutbound::Error { code, message }) => {
                                tracing::error!(%code, %message, "服务端错误");
                            }
                            Ok(AgentOutbound::Ping) => {
                                let _ = out_tx.send(AgentInbound::Pong);
                            }
                            Err(e) => tracing::warn!(error = %e, "无法解析的下行帧"),
                        }
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        let _ = sink.send(WsMessage::Pong(payload)).await;
                    }
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        tracing::error!(error = %e, "读取失败");
                        break;
                    }
                }
            }
            else => break,
        }
    }
    Ok(())
}
