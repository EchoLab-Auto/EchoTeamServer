//! 示例 Agent：通过 Agent 网关接入 EchoTeam。
//!
//! 它演示了"完备接入"需要的四件事，也是协议的可执行文档：
//!
//! 1. **流式**：`begin` 建消息，`delta` 逐字追加；
//! 2. **推理**：`push_block` 插入 reasoning 块后再往里写；
//! 3. **工具调用**：插入 tool 块，`running` → `succeeded` 用 `set_block` 替换；
//! 4. **取消**：收到 `cancel` 立即停止发帧（而不是让服务端丢掉半截消息）。
//!
//! 令牌来源：`ECHOTEAM_AGENT_TOKEN` 或 `<data_dir>/agent-token.txt`。

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use echoteam_domain::model::{Block, ToolStatus};
use echoteam_domain::protocol::{AgentInbound, AgentOutbound, AgentTask};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::Message;

type Outbox = mpsc::UnboundedSender<AgentInbound>;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let token = load_token()?;
    let url = std::env::var("ECHOTEAM_AGENT_URL")
        .unwrap_or_else(|_| "ws://127.0.0.1:8787/ws/agent".to_string());

    // 断线重连：Agent 是常驻进程，服务端重启/网络抖动都不该让它退化成
    // "人肉重启"。退避上限 30s，成功连上后重置。
    let mut backoff = Duration::from_secs(1);
    loop {
        tracing::info!(%url, "连接 Agent 网关");
        match run_session(&url, &token).await {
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

/// 一次完整的连接生命周期：注册 → 收任务 → 处理 → 断开时返回。
async fn run_session(url: &str, token: &str) -> anyhow::Result<()> {
    let (ws, _) = tokio_tungstenite::connect_async(url).await?;
    let (mut sink, mut stream) = ws.split();

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<AgentInbound>();
    out_tx.send(AgentInbound::Register {
        token: token.to_string(),
        capabilities: None,
        tools: None,
    })?;

    let cancelled: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));

    loop {
        tokio::select! {
            Some(frame) = out_rx.recv() => {
                let json = serde_json::to_string(&frame)?;
                if sink.send(Message::Text(json)).await.is_err() {
                    tracing::warn!("发送失败，连接可能已断开");
                    break;
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<AgentOutbound>(&text) {
                            Ok(AgentOutbound::Registered { me, channels, .. }) => {
                                tracing::info!(
                                    agent = %me.display_name,
                                    channels = channels.len(),
                                    "已注册"
                                );
                            }
                            Ok(AgentOutbound::Task { task }) => {
                                tracing::info!(
                                    task = %task.task_id,
                                    channel = %task.channel.name,
                                    "收到任务"
                                );
                                let out = out_tx.clone();
                                let guard = cancelled.clone();
                                tokio::spawn(async move {
                                    if let Err(e) = run_task(task, out, guard).await {
                                        tracing::error!(error = %e, "任务处理失败");
                                    }
                                });
                            }
                            Ok(AgentOutbound::Cancel { task_id }) => {
                                tracing::info!(%task_id, "收到取消");
                                cancelled.lock().await.insert(task_id);
                            }
                            Ok(AgentOutbound::Message { message }) => {
                                tracing::debug!(id = %message.id, "频道消息（旁听）");
                            }
                            Ok(AgentOutbound::Error { code, message }) => {
                                tracing::error!(%code, %message, "服务端错误");
                            }
                            Ok(AgentOutbound::Ping) => {
                                let _ = out_tx.send(AgentInbound::Pong);
                            }
                            Err(e) => tracing::warn!(error = %e, raw = %text, "无法解析的下行帧"),
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = sink.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        tracing::info!("网关关闭连接");
                        break;
                    }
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

fn load_token() -> anyhow::Result<String> {
    if let Ok(t) = std::env::var("ECHOTEAM_AGENT_TOKEN") {
        if !t.trim().is_empty() {
            return Ok(t.trim().to_string());
        }
    }
    let candidates = [
        std::path::PathBuf::from("data/agent-token.txt"),
        std::path::PathBuf::from("../data/agent-token.txt"),
        std::path::PathBuf::from(std::env::var("ECHOTEAM_DATA_DIR").unwrap_or_else(|_| "data".into()))
            .join("agent-token.txt"),
    ];
    for path in candidates {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let t = raw.trim().to_string();
            if !t.is_empty() {
                tracing::info!(file = %path.display(), "从文件读取 Agent 令牌");
                return Ok(t);
            }
        }
    }
    anyhow::bail!(
        "找不到 Agent 令牌：设置 ECHOTEAM_AGENT_TOKEN，或在服务端 data/agent-token.txt 可读位置运行"
    )
}

/// 处理一次任务：推理 → 工具调用 → 正文，全程可被取消。
async fn run_task(
    task: AgentTask,
    out: Outbox,
    cancelled: Arc<Mutex<HashSet<String>>>,
) -> anyhow::Result<()> {
    let task_id = task.task_id.clone();
    let text = task.trigger.message.plain_text();
    let ask_time =
        text.contains("时间") || text.contains("几点") || text.to_lowercase().contains("time");

    // 0 号块：正文（先建空壳，稍后逐步填充）
    out.send(AgentInbound::Begin {
        task_id: task_id.clone(),
        blocks: vec![Block::Text {
            text: String::new(),
        }],
    })?;

    if stopped(&cancelled, &task_id).await {
        return Ok(());
    }

    // 1 号块：推理
    tokio::time::sleep(Duration::from_millis(120)).await;
    out.send(AgentInbound::PushBlock {
        task_id: task_id.clone(),
        block: Block::Reasoning {
            text: String::new(),
        },
    })?;
    let reasoning = if ask_time {
        "用户问的是时间，这需要一次工具调用而不是凭空回答。"
    } else {
        "这条消息要求复述，不需要外部工具；直接流式回显即可。"
    };
    for ch in reasoning.chars() {
        if stopped(&cancelled, &task_id).await {
            return Ok(());
        }
        out.send(AgentInbound::Delta {
            task_id: task_id.clone(),
            block_index: 1,
            delta: ch.to_string(),
        })?;
        tokio::time::sleep(Duration::from_millis(18)).await;
    }

    // 2 号块：工具调用
    let tool_name = if ask_time { "clock" } else { "echo" };
    let tool_input = if ask_time {
        "format=unix".to_string()
    } else {
        text.clone()
    };
    out.send(AgentInbound::PushBlock {
        task_id: task_id.clone(),
        block: Block::Tool {
            call_id: "call-1".to_string(),
            name: tool_name.to_string(),
            input: tool_input.clone(),
            output: None,
            status: ToolStatus::Running,
            error: None,
        },
    })?;
    tokio::time::sleep(Duration::from_millis(450)).await;
    if stopped(&cancelled, &task_id).await {
        return Ok(());
    }
    let tool_output = if ask_time {
        format!("{} (unix 秒)", std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0))
    } else {
        format!("原样返回 {} 个字符", text.chars().count())
    };
    out.send(AgentInbound::SetBlock {
        task_id: task_id.clone(),
        block_index: 2,
        block: Block::Tool {
            call_id: "call-1".to_string(),
            name: tool_name.to_string(),
            input: tool_input,
            output: Some(tool_output.clone()),
            status: ToolStatus::Succeeded,
            error: None,
        },
    })?;

    // 正文流式回填 0 号块
    let answer = if ask_time {
        format!("现在是 {tool_output}。")
    } else {
        format!(
            "收到你的消息：\n\n> {}\n\n共 {} 个字符。这是示例 Agent 的流式回复。",
            text.replace('\n', "\n> "),
            text.chars().count()
        )
    };
    for chunk in chunk_chars(&answer, 3) {
        if stopped(&cancelled, &task_id).await {
            return Ok(());
        }
        out.send(AgentInbound::Delta {
            task_id: task_id.clone(),
            block_index: 0,
            delta: chunk,
        })?;
        tokio::time::sleep(Duration::from_millis(24)).await;
    }

    out.send(AgentInbound::End { task_id })?;
    Ok(())
}

async fn stopped(cancelled: &Arc<Mutex<HashSet<String>>>, task_id: &str) -> bool {
    cancelled.lock().await.contains(task_id)
}

/// 按字符切块（不切坏 UTF-8）。
fn chunk_chars(s: &str, n: usize) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    chars.chunks(n.max(1)).map(|c| c.iter().collect()).collect()
}
