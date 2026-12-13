//! 与 Team 服务端的长连（`/ws/agent`）。
//!
//! # 三条设计约束
//!
//! **一、进程不能因为服务端没起就退出。**
//! 模块是宿主拉起来的子进程，退出会被当成崩溃并按 backoff 重启。所以连接放在
//! 后台监督任务里，工具调用在未连接时返回一句「正在连接」，而不是让整个进程死。
//!
//! **二、未连接时出站队列必须是 `None`，不能让帧滞留。**
//! 如果启动就建好队列，工具调用会把帧塞进去，等连上时这些帧早已过期（尤其是
//! `SendMessage`——用户以为发出去了，其实是十秒前的事）。所以 `out` 与连接同生灭。
//!
//! **三、`QueryHistory` 是并发安全的。**
//! 帧协议本身没有 RPC 语义，靠 `request_id` 配对；登记等待者必须**先于**发帧，
//! 否则响应够快时会先到、发现没人等、然后被丢掉。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use echoteam_domain::model::{Block, Channel, Member, Message};
use echoteam_domain::protocol::{AgentInbound, AgentOutbound};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::config::Config;

type Ws = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;
type WsSink = futures_util::stream::SplitSink<Ws, WsMessage>;

/// 事件队列容量。满了丢新（旁听消息积压不影响正确性，只是少看到几条）。
const EVENT_QUEUE: usize = 64;

/// 连接状态（对外只读快照）。
#[derive(Debug, Clone)]
pub enum LinkState {
    /// 正在连 / 连上但还没收到 `Registered`。
    Connecting,
    /// 已注册，可以收发。
    Ready(Ready),
    /// 断开，附原因。
    Down(String),
}

/// 注册后拿到的身份与可见频道。
#[derive(Debug, Clone)]
pub struct Ready {
    pub me: Member,
    pub channels: Vec<Channel>,
    pub server_version: String,
}

/// 一页历史。
#[derive(Debug, Clone)]
pub struct HistoryPage {
    pub messages: Vec<Message>,
    pub has_more: bool,
}

/// 共享状态。
struct Inner {
    url: String,
    token: String,
    query_timeout: Duration,
    state: RwLock<LinkState>,
    /// 与连接同生灭的出站队列（见模块文档第二条）。
    out: RwLock<Option<mpsc::UnboundedSender<AgentInbound>>>,
    /// 等待中的历史查询：`request_id -> 回传通道`。
    pending: Mutex<HashMap<String, oneshot::Sender<AgentOutbound>>>,
    events_tx: mpsc::Sender<AgentOutbound>,
    events_rx: Mutex<mpsc::Receiver<AgentOutbound>>,
    /// `request_id` 序号。
    seq: AtomicU64,
}

/// 连到 Team 的客户端。克隆无意义，`spawn` 一次即可。
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl Client {
    pub fn new(config: &Config) -> Self {
        let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
        Self {
            inner: Arc::new(Inner {
                url: config.url.clone(),
                token: config.token.clone(),
                query_timeout: Duration::from_secs(config.query_timeout_secs),
                state: RwLock::new(LinkState::Connecting),
                out: RwLock::new(None),
                pending: Mutex::new(HashMap::new()),
                events_tx,
                events_rx: Mutex::new(events_rx),
                seq: AtomicU64::new(0),
            }),
        }
    }

    /// 启动后台监督循环（连上、收发、断了重连），立刻返回。
    pub fn spawn(&self) {
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                match session(&inner).await {
                    Ok(()) => {
                        tracing::info!("连接已关闭，1s 后重连");
                        backoff = Duration::from_secs(1);
                    }
                    Err(error) => {
                        tracing::warn!(%error, "连接失败，{}s 后重连", backoff.as_secs());
                    }
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        });
    }

    pub async fn state(&self) -> LinkState {
        self.inner.state.read().await.clone()
    }

    /// 取就绪身份；未就绪时给一句人话（直接交给模型看）。
    pub async fn ready(&self) -> Result<Ready, String> {
        match self.state().await {
            LinkState::Ready(ready) => Ok(ready),
            LinkState::Connecting => Err(format!(
                "正在连接 Team 服务端（{}），请稍后重试",
                self.inner.url
            )),
            LinkState::Down(reason) => Err(format!(
                "与 Team 服务端的连接已断开（{reason}），正在自动重连，请稍后重试"
            )),
        }
    }

    /// 查成员目录（`channel_id = None` 时是整个工作区）。
    pub async fn request_members(
        &self,
        channel_id: Option<String>,
    ) -> Result<Vec<Member>, String> {
        let request_id = format!("mq-{}", self.inner.seq.fetch_add(1, Ordering::Relaxed));
        let frame = AgentInbound::QueryMembers {
            request_id: request_id.clone(),
            channel_id,
        };
        match self.request(frame, request_id).await? {
            AgentOutbound::Members { members, .. } => Ok(members),
            _ => Err("收到了非预期的响应帧".to_string()),
        }
    }

    /// 查一页频道历史。
    pub async fn request_history(
        &self,
        channel_id: &str,
        limit: usize,
        before_seq: Option<u64>,
    ) -> Result<HistoryPage, String> {
        let request_id = format!("hq-{}", self.inner.seq.fetch_add(1, Ordering::Relaxed));
        let frame = AgentInbound::QueryHistory {
            request_id: request_id.clone(),
            channel_id: channel_id.to_string(),
            limit,
            before_seq,
        };
        match self.request(frame, request_id).await? {
            AgentOutbound::History {
                messages, has_more, ..
            } => Ok(HistoryPage { messages, has_more }),
            _ => Err("收到了非预期的响应帧".to_string()),
        }
    }

    /// 发一个带 `request_id` 的查询，等对应的响应。
    ///
    /// 登记等待者必须**先于**发帧（见模块文档第三条）。
    async fn request(
        &self,
        frame: AgentInbound,
        request_id: String,
    ) -> Result<AgentOutbound, String> {
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending
            .lock()
            .await
            .insert(request_id.clone(), tx);

        if let Err(error) = self.send(frame).await {
            self.inner.pending.lock().await.remove(&request_id);
            return Err(error);
        }

        match tokio::time::timeout(self.inner.query_timeout, rx).await {
            Ok(Ok(frame)) => Ok(frame),
            // oneshot 被丢弃 = 连接断了（收尾时清空 pending）
            Ok(Err(_)) => Err("连接已断开，查询未完成".to_string()),
            Err(_) => {
                self.inner.pending.lock().await.remove(&request_id);
                Err(format!(
                    "查询超时（{}s），服务端未响应",
                    self.inner.query_timeout.as_secs()
                ))
            }
        }
    }


    /// 发一条消息。
    ///
    /// **没有回执**：服务端对 `SendMessage` 成功时不回帧，只在失败时回 `Error`。
    /// 所以这里只能保证"帧已交给连接"，不能保证"已落库"——不要对调用方假装
    /// 有更强的保证。
    pub async fn send_message(
        &self,
        channel_id: &str,
        text: &str,
        reply_to: Option<String>,
    ) -> Result<(), String> {
        self.send(AgentInbound::SendMessage {
            channel_id: channel_id.to_string(),
            blocks: vec![Block::Text {
                text: text.to_string(),
            }],
            reply_to,
        })
        .await
    }

    /// 取一条事件（`Task` / `Message` / `Cancel` / `ApprovalDecision` / `Error`）。
    ///
    /// `Ok(None)` = 等到超时也没事件。这是 `team_wait_events` 的正常返回，
    /// 不是错误：模型据此决定继续等还是先做别的。
    pub async fn next_event(
        &self,
        timeout: Duration,
    ) -> Result<Option<AgentOutbound>, String> {
        let mut rx = self.inner.events_rx.lock().await;
        match tokio::time::timeout(timeout, rx.recv()).await {
            Ok(Some(frame)) => Ok(Some(frame)),
            Ok(None) => Err("事件通道已关闭（进程内异常）".to_string()),
            Err(_) => Ok(None),
        }
    }

    async fn send(&self, frame: AgentInbound) -> Result<(), String> {
        let guard = self.inner.out.read().await;
        match guard.as_ref() {
            Some(tx) => tx.send(frame).map_err(|_| "连接已断开".to_string()),
            None => Err(self.ready().await.err().unwrap_or_else(|| {
                "连接尚未就绪".to_string()
            })),
        }
    }
}

// ─────────────────────────── 监督循环 ───────────────────────────

async fn session(inner: &Arc<Inner>) -> anyhow::Result<()> {
    *inner.state.write().await = LinkState::Connecting;
    tracing::info!(url = %inner.url, "连接 Agent 网关");
    let (ws, _) = tokio_tungstenite::connect_async(inner.url.as_str()).await?;
    let (mut sink, mut stream) = ws.split();

    // 首帧注册直接写 sink，不经队列：队列里的帧必须排在注册之后，
    // 而这时候队列还没建（下面才建）。
    write_frame(
        &mut sink,
        &AgentInbound::Register {
            token: inner.token.clone(),
            capabilities: None,
            tools: None,
        },
    )
    .await?;

    let (tx, mut rx) = mpsc::unbounded_channel();
    *inner.out.write().await = Some(tx);

    let result = loop {
        tokio::select! {
            frame = rx.recv() => match frame {
                Some(frame) => {
                    if let Err(error) = write_frame(&mut sink, &frame).await {
                        break Err(error);
                    }
                }
                None => break Ok(()),
            },
            incoming = stream.next() => match incoming {
                Some(Ok(WsMessage::Text(text))) => handle_down(inner, text.as_str()).await,
                Some(Ok(WsMessage::Ping(payload))) => {
                    let _ = sink.send(WsMessage::Pong(payload)).await;
                }
                Some(Ok(WsMessage::Close(_))) | None => break Ok(()),
                Some(Ok(_)) => {}
                Some(Err(error)) => break Err(anyhow::anyhow!("读取失败: {error}")),
            },
        }
    };

    // 收尾顺序：先断出站（新的工具调用立刻拿到「正在连接」），
    // 再清 pending（让所有在等的查询立刻失败，而不是等满超时）。
    *inner.out.write().await = None;
    inner.pending.lock().await.clear();
    let reason = match &result {
        Ok(()) => "连接被关闭".to_string(),
        Err(error) => error.to_string(),
    };
    *inner.state.write().await = LinkState::Down(reason);
    result
}

async fn write_frame(sink: &mut WsSink, frame: &AgentInbound) -> anyhow::Result<()> {
    let json = serde_json::to_string(frame)?;
    sink.send(WsMessage::Text(json.into())).await?;
    Ok(())
}

async fn handle_down(inner: &Arc<Inner>, text: &str) {
    let Ok(frame) = serde_json::from_str::<AgentOutbound>(text) else {
        tracing::warn!("无法解析的下行帧，已忽略");
        return;
    };

    // 查询响应先处理：它要交给具体的等待者，不进事件队列
    let request_id = match &frame {
        AgentOutbound::History { request_id, .. } => Some(request_id.clone()),
        AgentOutbound::Members { request_id, .. } => Some(request_id.clone()),
        _ => None,
    };
    if let Some(request_id) = request_id {
        let waiter = inner.pending.lock().await.remove(&request_id);
        match waiter {
            Some(tx) => {
                let _ = tx.send(frame);
            }
            // 超时后才到的响应：丢掉是正确行为，但记一条便于排查慢查询
            None => tracing::warn!(%request_id, "查询响应找不到等待者（可能已超时）"),
        }
        return;
    }

    match frame {
        // 已在上面的分支里处理过，这里只为穷尽匹配
        AgentOutbound::History { .. } | AgentOutbound::Members { .. } => {}
        AgentOutbound::Registered {
            me,
            channels,
            server,
        } => {
            tracing::info!(
                agent = %me.display_name,
                channels = channels.len(),
                "已注册"
            );
            *inner.state.write().await = LinkState::Ready(Ready {
                me,
                channels,
                server_version: server.version,
            });
        }
        AgentOutbound::Ping => {
            // 心跳必须立刻回：等下次工具调用再回等于没回，
            // 服务端会认为这条连接已经死了。
            let sender = inner.out.read().await.clone();
            if let Some(tx) = sender {
                let _ = tx.send(AgentInbound::Pong);
            }
        }
        other => {
            // Task / Message / Cancel / ApprovalDecision / Error 都交给事件队列。
            // 满了只丢新的：旁听消息少看几条不影响正确性，而阻塞读会让
            // 整个连接卡住。
            if inner.events_tx.try_send(other).is_err() {
                tracing::warn!("事件队列已满，丢弃一条");
            }
        }
    }
}
