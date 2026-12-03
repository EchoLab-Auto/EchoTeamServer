//! Agent 网关 WS（`/ws/agent`）。
//!
//! 生命周期与关键不变量：
//!
//! ```text
//! connect → Register(token) → Registered → Task* → [Begin → Delta/SetBlock → End|Fail] → 断开
//! ```
//!
//! - **注册优先**：首帧必须是 `Register`（10s 超时），之后才允许任何任务帧；
//! - **任务绑定**：`Begin` 之前 `Delta` 无落点，直接报错而不是静默丢弃；
//! - **一次 Begin**：同一 `task_id` 只能创建一条消息（`bind_task_message` 把关），
//!   防止 Agent 重发把频道刷成两条半截消息；
//! - **断开即收尾**：连接断开时把该 Agent 的在途任务标成 `Failed` 并写一条
//!   Notice，避免前端永远停在"生成中"。

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use echoteam_domain::id::now_millis;
use echoteam_domain::model::{Block, MessageMeta, MessageState, Presence};
use echoteam_domain::protocol::{AgentInbound, AgentOutbound};
use futures_util::{SinkExt, StreamExt};

use crate::bootstrap::token_hash;
use crate::dispatch;
use crate::state::AppState;

/// 首帧注册的超时。
const REGISTER_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    ws.on_upgrade(move |socket| run(socket, state, params))
        .into_response()
}

async fn run(
    socket: WebSocket,
    state: AppState,
    params: HashMap<String, String>,
) {
    let (mut sink, mut stream) = socket.split();

    // ── 1. 注册（支持 query 里带 token，省一次往返） ──
    let query_token = params.get("token").cloned().filter(|t| !t.is_empty());
    let register = match query_token {
        Some(token) => AgentInbound::Register {
            token,
            capabilities: None,
            tools: None,
        },
        None => match tokio::time::timeout(REGISTER_TIMEOUT, stream.next()).await {
            Ok(Some(Ok(WsMessage::Text(text)))) => {
                match serde_json::from_str::<AgentInbound>(text.as_str()) {
                    Ok(frame @ AgentInbound::Register { .. }) => frame,
                    Ok(_) => {
                        let _ = send(&mut sink, &AgentOutbound::error(
                            "register_first",
                            "首帧必须是 register",
                        ))
                        .await;
                        return;
                    }
                    Err(e) => {
                        let _ = send(&mut sink, &AgentOutbound::error(
                            "bad_frame",
                            format!("帧解析失败: {e}"),
                        ))
                        .await;
                        return;
                    }
                }
            }
            Ok(_) => return,
            Err(_) => {
                let _ = send(&mut sink, &AgentOutbound::error("timeout", "注册超时")).await;
                return;
            }
        },
    };

    let AgentInbound::Register {
        token,
        capabilities,
        tools,
    } = register
    else {
        return;
    };

    let hash = token_hash(&token);
    let found = state.store.read(|doc| doc.agent_by_token_hash(&hash).cloned());
    let Some(agent) = found else {
        let _ = send(&mut sink, &AgentOutbound::error("unauthorized", "Agent 令牌无效")).await;
        return;
    };
    let agent_id = agent.id.clone();

    // ── 2. 更新档案 + 上线 ──
    state.store.mutate(|doc| {
        if let Some(m) = doc.member_mut(&agent_id) {
            if let Some(profile) = m.agent.as_mut() {
                if let Some(caps) = capabilities {
                    profile.capabilities = caps;
                }
                if let Some(tools) = tools {
                    profile.tools = tools;
                }
            }
        }
        if let Some(cred) = doc
            .agent_credentials
            .iter_mut()
            .find(|c| c.member_id == agent_id && c.token_hash == hash)
        {
            cred.last_seen_at = Some(now_millis());
        }
        Ok(())
    })
    .ok();

    let caps = state
        .store
        .read(|doc| doc.member(&agent_id).and_then(|m| m.agent.as_ref()).map(|p| p.capabilities))
        .unwrap_or_default();
    let (_tx, mut rx) = state.hub.register_agent(&agent_id, caps);
    dispatch::mark_presence(&state, &agent_id, Presence::Online);

    let me = state.store.read(|doc| doc.member(&agent_id).cloned());
    let channels = state.store.read(|doc| doc.visible_channels(&agent_id));
    if let Some(me) = me {
        if send(
            &mut sink,
            &AgentOutbound::Registered {
                me,
                channels,
                server: (*state.server).clone(),
            },
        )
        .await
        .is_err()
        {
            state.hub.unregister_agent(&agent_id);
            return;
        }
    }
    tracing::info!(agent = %agent.username, "Agent 已连接");

    // ── 3. 主循环 ──
    loop {
        tokio::select! {
            outgoing = rx.recv() => {
                match outgoing {
                    Some(frame) => {
                        if send(&mut sink, &frame).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(WsMessage::Text(text))) => {
                        if let Err(err) = handle_agent_frame(&state, &agent_id, text.as_str()).await {
                            let _ = send(&mut sink, &err).await;
                        }
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        let _ = sink.send(WsMessage::Pong(payload)).await;
                    }
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        tracing::debug!(agent = %agent_id, error = %e, "Agent WS 读失败");
                        break;
                    }
                }
            }
        }
    }

    state.hub.unregister_agent(&agent_id);
    let orphans = state.hub.take_tasks_of_agent(&agent_id);
    for task in orphans {
        if let Some(message_id) = task.message_id {
            finish_failed(
                &state,
                &task.channel_id,
                &message_id,
                "Agent 连接已断开，任务中断",
            );
        }
    }
    dispatch::mark_presence(&state, &agent_id, Presence::Offline);
    tracing::info!(agent = %agent_id, "Agent 连接关闭");
}

type Sink = futures_util::stream::SplitSink<WebSocket, WsMessage>;

async fn send(sink: &mut Sink, frame: &AgentOutbound) -> Result<(), ()> {
    let Ok(json) = serde_json::to_string(frame) else {
        return Ok(());
    };
    sink.send(WsMessage::Text(json.into())).await.map_err(|_| ())
}

fn err(code: &str, message: impl Into<String>) -> AgentOutbound {
    AgentOutbound::error(code, message)
}

/// 处理一帧 Agent 上行消息。
async fn handle_agent_frame(
    state: &AppState,
    agent_id: &str,
    raw: &str,
) -> Result<(), AgentOutbound> {
    let frame: AgentInbound = serde_json::from_str(raw)
        .map_err(|e| err("bad_frame", format!("帧解析失败: {e}")))?;

    match frame {
        AgentInbound::Register { .. } => Err(err("already_registered", "连接已注册")),
        AgentInbound::TaskAccept { .. } => Ok(()),
        AgentInbound::Begin { task_id, blocks } => {
            let task = state
                .hub
                .task(&task_id)
                .ok_or_else(|| err("unknown_task", format!("未知任务 {task_id}")))?;
            if task.agent_id != agent_id {
                return Err(err("forbidden", "任务不属于该 Agent"));
            }
            let meta = MessageMeta {
                agent_run: Some(echoteam_domain::model::AgentRunRef {
                    agent_id: agent_id.to_string(),
                    task_id: task_id.clone(),
                    model: state.store.read(|doc| {
                        doc.member(agent_id)
                            .and_then(|m| m.agent.as_ref())
                            .and_then(|p| p.model.clone())
                    }),
                }),
                ..Default::default()
            };
            let message = state
                .store
                .mutate(|doc| {
                    doc.push_message(
                        &task.channel_id,
                        agent_id,
                        blocks,
                        MessageState::Streaming,
                        Some(task.trigger_message_id.clone()),
                        meta,
                    )
                })
                .map_err(|e| err("store", e.to_string()))?;
            if state.hub.bind_task_message(&task_id, &message.id).is_none() {
                return Err(err("already_begun", "该任务已经 Begin 过"));
            }
            dispatch::announce_message(state, &message);
            Ok(())
        }
        AgentInbound::Delta {
            task_id,
            block_index,
            delta,
        } => {
            let (channel_id, message_id) = task_message(state, agent_id, &task_id)?;
            state
                .store
                .mutate(|doc| doc.apply_delta(&message_id, block_index, &delta))
                .map_err(|e| err("store", e.to_string()))?;
            dispatch::announce_delta(state, &channel_id, &message_id, block_index, &delta);
            Ok(())
        }
        AgentInbound::SetBlock {
            task_id,
            block_index,
            block,
        } => {
            let (channel_id, message_id) = task_message(state, agent_id, &task_id)?;
            state
                .store
                .mutate(|doc| doc.set_block(&message_id, block_index, block))
                .map_err(|e| err("store", e.to_string()))?;
            let updated = state.store.read(|doc| doc.message(&message_id).cloned());
            if let Some(msg) = updated {
                dispatch::announce_update(state, &msg);
            }
            let _ = channel_id;
            Ok(())
        }
        AgentInbound::PushBlock { task_id, block } => {
            let (channel_id, message_id) = task_message(state, agent_id, &task_id)?;
            let index = state
                .store
                .mutate(|doc| doc.push_block(&message_id, block))
                .map_err(|e| err("store", e.to_string()))?;
            let updated = state.store.read(|doc| doc.message(&message_id).cloned());
            if let Some(msg) = updated {
                dispatch::announce_update(state, &msg);
            }
            let _ = (channel_id, index);
            Ok(())
        }
        AgentInbound::End { task_id } => {
            let (channel_id, message_id) = task_message(state, agent_id, &task_id)?;
            let updated = state
                .store
                .mutate(|doc| doc.set_message_state(&message_id, MessageState::Final))
                .map_err(|e| err("store", e.to_string()))?;
            dispatch::announce_update(state, &updated);
            dispatch::announce_state(state, &channel_id, &message_id, MessageState::Final);
            state.hub.finish_task(&task_id);
            bump_activity(state, agent_id);
            Ok(())
        }
        AgentInbound::Fail { task_id, error } => {
            if let Some(task) = state.hub.task(&task_id) {
                if task.agent_id != agent_id {
                    return Err(err("forbidden", "任务不属于该 Agent"));
                }
                if let Some(message_id) = task.message_id {
                    finish_failed(
                        state,
                        &task.channel_id,
                        &message_id,
                        &format!("任务失败：{error}"),
                    );
                }
                state.hub.finish_task(&task_id);
                bump_activity(state, agent_id);
            }
            Ok(())
        }
        AgentInbound::SendMessage {
            channel_id,
            blocks,
            reply_to,
        } => {
            let meta = MessageMeta {
                agent_run: Some(echoteam_domain::model::AgentRunRef {
                    agent_id: agent_id.to_string(),
                    task_id: String::new(),
                    model: None,
                }),
                ..Default::default()
            };
            let message = state
                .store
                .mutate(|doc| {
                    doc.push_message(
                        &channel_id,
                        agent_id,
                        blocks,
                        MessageState::Final,
                        reply_to,
                        meta,
                    )
                })
                .map_err(|e| err("store", e.to_string()))?;
            dispatch::announce_message(state, &message);
            Ok(())
        }
        AgentInbound::Typing { channel_id } => {
            let members = state.store.read(|doc| {
                doc.channel(&channel_id)
                    .map(|c| c.member_ids.clone())
                    .unwrap_or_default()
            });
            state.hub.send_to_members(
                &members,
                &echoteam_domain::ServerFrame::Typing {
                    channel_id,
                    member_id: agent_id.to_string(),
                },
            );
            Ok(())
        }
        AgentInbound::Pong => Ok(()),
    }
}

/// 取任务对应的 `(channel_id, message_id)`；`Begin` 之前调用即报错。
fn task_message(
    state: &AppState,
    agent_id: &str,
    task_id: &str,
) -> Result<(String, String), AgentOutbound> {
    let task = state
        .hub
        .task(task_id)
        .ok_or_else(|| err("unknown_task", format!("未知任务 {task_id}")))?;
    if task.agent_id != agent_id {
        return Err(err("forbidden", "任务不属于该 Agent"));
    }
    match task.message_id {
        Some(message_id) => Ok((task.channel_id, message_id)),
        None => Err(err("not_begun", "请先发送 begin 再发送内容")),
    }
}

/// 把消息标成 Failed 并追加一条错误 Notice。
fn finish_failed(state: &AppState, channel_id: &str, message_id: &str, reason: &str) {
    let blocked = state.store.mutate(|doc| {
        let idx = doc.push_block(message_id, Block::notice(reason))?;
        let updated = doc.set_message_state(message_id, MessageState::Failed)?;
        Ok((idx, updated))
    });
    if let Ok((_, updated)) = blocked {
        dispatch::announce_update(state, &updated);
        dispatch::announce_state(state, channel_id, message_id, MessageState::Failed);
    }
}

fn bump_activity(state: &AppState, agent_id: &str) {
    let active = state.hub.agent_active_tasks(agent_id);
    state.hub.broadcast(&echoteam_domain::ServerFrame::AgentActivity {
        member_id: agent_id.to_string(),
        active_tasks: active,
    });
    if active == 0 {
        dispatch::mark_presence(state, agent_id, Presence::Online);
    }
}
