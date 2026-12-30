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
//! - **一次 Begin**：同一 `task_id` 只能创建一条消息，防止 Agent 重发把频道
//!   刷成两条半截消息；
//! - **断开即收尾**：连接断开时把该 Agent 的在途任务标成 `Failed` 并写一条
//!   Notice，避免前端永远停在"生成中"；
//! - **审批是阻塞的**：`RequestApproval` 之后 Agent 只该等 `ApprovalDecision`，
//!   不该自己继续执行（协议层拦不住，靠文档 + 示例 SDK 的正确用法）。

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use echoteam_domain::model::{Block, ChannelKind, MessageMeta, MessageState, Presence};
use echoteam_domain::protocol::{AgentInbound, AgentOutbound};
use echoteam_domain::store::{ApprovalRecord, ApprovalStatus};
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

async fn run(socket: WebSocket, state: AppState, params: HashMap<String, String>) {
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
                        let _ = send(
                            &mut sink,
                            &AgentOutbound::error("register_first", "首帧必须是 register"),
                        )
                        .await;
                        return;
                    }
                    Err(e) => {
                        let _ = send(
                            &mut sink,
                            &AgentOutbound::error("bad_frame", format!("帧解析失败: {e}")),
                        )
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
    let Some(agent) = state.store.member_by_agent_token(&hash) else {
        let _ = send(
            &mut sink,
            &AgentOutbound::error("unauthorized", "Agent 令牌无效"),
        )
        .await;
        return;
    };
    let agent_id = agent.id.clone();

    let (generation, mut stop, mut rx) = {
        let _guard = state.hub.lifecycle(&agent_id);
        // 令牌可能在首次查询和取得生命周期锁之间轮换。
        if state.store.member_by_agent_token(&hash).is_none() { return; }
        if state.hub.agent_online(&agent_id) {
            state.hub.disconnect_agent(&agent_id);
            finish_session(&state, &agent_id, &agent.workspace_id);
        }
        if capabilities.is_some() || tools.is_some() {
            let mut updated = agent.clone();
            if let Some(profile) = updated.agent.as_mut() {
                if let Some(caps) = capabilities {
                    profile.capabilities = caps;
                }
                if let Some(tools) = tools {
                    profile.tools = tools;
                }
            }
            let _ = state.store.update_member(&updated);
        }
        state.store.touch_agent_seen(&agent_id);

        let caps = state
            .store
            .member(&agent_id)
            .and_then(|m| m.agent.map(|p| p.capabilities))
            .unwrap_or_default();
        let connection = state.hub.register_agent(&agent_id, caps);
        dispatch::mark_presence(&state, &agent_id, Presence::Online);
        connection
    };

    if let Some(me) = state.store.member(&agent_id) {
        let channels = state.store.visible_channels(&me.workspace_id, &agent_id);
        if send(
            &mut sink,
            &AgentOutbound::Registered {
                message_ack: true,
                me,
                channels,
                server: (*state.server).clone(),
            },
        )
        .await
        .is_err()
        {
            close_generation(&state, &agent_id, &agent.workspace_id, generation);
            return;
        }
    }
    tracing::info!(agent = %agent.username, "Agent 已连接");

    // ── 3. 主循环 ──
    loop {
        tokio::select! {
            _ = stop.changed() => break,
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
                        let result = {
                            let _guard = state.hub.lifecycle(&agent_id);
                            if !state.hub.current_agent(&agent_id, generation) || *stop.borrow() { break; }
                            handle_agent_frame(&state, &agent_id, text.as_str())
                        };
                        if let Err(e) = result {
                            if send(&mut sink, &e).await.is_err() { break; }
                        }
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        if !matches!(tokio::time::timeout(REGISTER_TIMEOUT, sink.send(WsMessage::Pong(payload))).await, Ok(Ok(()))) { break; }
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

    close_generation(&state, &agent_id, &agent.workspace_id, generation);
}

fn close_generation(state: &AppState, agent_id: &str, workspace_id: &str, generation: u64) {
    let _guard = state.hub.lifecycle(agent_id);
    if !state.hub.unregister_agent(agent_id, generation) { return; }
    finish_session(state, agent_id, workspace_id);
    dispatch::mark_presence(state, agent_id, Presence::Offline);
    tracing::info!(agent = %agent_id, generation, "Agent 连接关闭");
}

// 未 Begin 时没有可标记 Failed 的回复。只通知原发起人，不转发上游内部错误。
fn notify_before_begin(state: &AppState, recipient: Option<&str>) {
    if let Some(member_id) = recipient {
        state.hub.send_to_member(
            member_id,
            &echoteam_domain::ServerFrame::error(
                "agent_unreachable",
                "消息已保存，但 Agent 在开始回复前中断。请先确认执行情况，避免重复操作。",
            ),
        );
    }
}

fn finish_session(state: &AppState, agent_id: &str, workspace_id: &str) {
    let orphans = state.hub.take_tasks_of_agent(agent_id);
    for task in orphans {
        record_status(state, &task.task_id, "interrupted");
        if let Some(message_id) = task.message_id {
            finish_failed(
                &state,
                &task.channel_id,
                &message_id,
                "Agent 连接已断开，任务中断",
            );
        } else {
            notify_before_begin(state, task.notify_on_failure.as_deref());
        }
    }
    // 该 Agent 的待审批请求全部作废（没人等待了）
    for record in state.store.approvals_of(workspace_id, Some(ApprovalStatus::Pending)) {
        if record.agent_id == agent_id {
            let _ = state.store.decide_approval(
                &record.id,
                ApprovalStatus::Expired,
                &agent_id,
                Some("Agent 连接已断开"),
            );
        }
    }
    state.hub.broadcast(&echoteam_domain::ServerFrame::AgentActivity {
        member_id: agent_id.to_string(), active_tasks: 0,
    });
}

type Sink = futures_util::stream::SplitSink<WebSocket, WsMessage>;

async fn send(sink: &mut Sink, frame: &AgentOutbound) -> Result<(), ()> {
    let Ok(json) = serde_json::to_string(frame) else {
        return Ok(());
    };
    tokio::time::timeout(REGISTER_TIMEOUT, sink.send(WsMessage::Text(json.into())))
        .await.map_err(|_| ())?.map_err(|_| ())
}

fn err(code: &str, message: impl Into<String>) -> AgentOutbound {
    AgentOutbound::error(code, message)
}

// Hub 仍负责在途连接；持久化异常不能触发重复执行，启动恢复按结果未知处理。
fn record_status(state: &AppState, task_id: &str, status: &str) {
    if let Err(error) = state.store.set_task_status(task_id, status) {
        tracing::error!(%task_id, %status, %error, "保存 Agent 任务状态失败");
    }
}

fn post_agent_message(
    state: &AppState,
    agent_id: &str,
    channel_id: &str,
    blocks: Vec<Block>,
    reply_to: Option<String>,
    client_msg_id: Option<String>,
) -> Result<(String, u64), AgentOutbound> {
    if client_msg_id.as_ref().is_some_and(|id| id.trim().is_empty() || id.len() > 256) {
        return Err(err("invalid_id", "client_msg_id 不能为空或超过 256 字节"));
    }
    let channel = state
        .store
        .channel(channel_id)
        .ok_or_else(|| err("not_found", "频道不存在"))?;
    // Agent 主动发言也要过权限：访客/加密频道规则同样适用
    let member = state
        .store
        .member(agent_id)
        .ok_or_else(|| err("unauthorized", "Agent 不存在"))?;
    if channel.encrypted {
        return Err(err(
            "encrypted_channel",
            "Agent 不能向加密频道发言（没有频道密钥）",
        ));
    }
    crate::permissions::allow_post_channel(state, &member, &channel)
        .map_err(|d| err(d.code, d.message))?;
    // 思考 / 工具调用是内部过程，不进消息内容
    let blocks: Vec<Block> = blocks.into_iter().filter(|b| !b.is_internal()).collect();
    if blocks.is_empty() {
        return Err(err("empty", "消息内容为空"));
    }
    let mentions = state.store.resolve_mentions(&channel.workspace_id, &blocks);
    // Agent 发的附件块（`Block::Attachment`）同样要绑定到消息上：
    // 与人类消息（`MessageService::send`）一致，否则附件记录里
    // 的 `message_id` 永远为空，删消息时也找不到它。
    let att_ids = crate::message_service::attachment_ids(&blocks);
    let depth = match &reply_to {
        Some(parent) => state
            .store
            .message(parent)
            .map(|m| m.depth + 1)
            .unwrap_or(1),
        None => 1,
    };
    let write = state
        .store
        .insert_message_once(
            &member.workspace_id,
            channel_id,
            agent_id,
            blocks,
            MessageState::Final,
            echoteam_domain::store::NewMessage {
                reply_to: reply_to.clone(),
                meta: MessageMeta {
                    agent_run: Some(echoteam_domain::model::AgentRunRef {
                        agent_id: agent_id.to_string(),
                        task_id: String::new(),
                        model: None,
                    }),
                    mentions,
                    client_msg_id,
                },
                depth,
            },
        )
        .map_err(|e| err("store", e.to_string()))?;
    let message = write.message;
    if !write.inserted {
        return Ok((message.id, message.seq));
    }
    if !att_ids.is_empty() {
        state.store.bind_attachments(&message.id, &att_ids);
    }
    dispatch::announce_message(state, &message);
    // Agent @ Agent：走同一套唤醒规则（深度上限在 dispatch 里把关）
    dispatch::wake_agents(state, &channel, &message);
    Ok((message.id, message.seq))
}

/// 处理一帧 Agent 上行消息。
fn handle_agent_frame(
    state: &AppState,
    agent_id: &str,
    raw: &str,
) -> Result<(), AgentOutbound> {
    let frame: AgentInbound =
        serde_json::from_str(raw).map_err(|e| err("bad_frame", format!("帧解析失败: {e}")))?;

    match frame {
        AgentInbound::Register { .. } => Err(err("already_registered", "连接已注册")),
        AgentInbound::TaskAccept { task_id } => {
            let task = state.hub.task(&task_id).ok_or_else(|| err("unknown_task", "任务不存在"))?;
            if task.agent_id != agent_id {
                return Err(err("forbidden", "任务不属于该 Agent"));
            }
            if task.message_id.is_none() {
                record_status(state, &task_id, "accepted");
            }
            Ok(())
        }
        AgentInbound::Pong => Ok(()),
        AgentInbound::Begin { task_id, blocks } => {
            begin(state, agent_id, &task_id, blocks)?;
            record_status(state, &task_id, "running");
            Ok(())
        }
        AgentInbound::Delta {
            task_id,
            block_index,
            delta,
        } => {
            let (channel_id, message_id) = task_message(state, agent_id, &task_id)?;
            // 思考 / 工具调用等内部过程块已丢弃：落在这些槽位上的增量静默忽略。
            let Some(index) = stored_block_index(state, &task_id, block_index) else {
                return Ok(());
            };
            state
                .store
                .apply_delta(&message_id, index, &delta)
                .map_err(|e| err("store", e.to_string()))?;
            dispatch::announce_delta(state, &channel_id, &message_id, index, &delta);
            Ok(())
        }
        AgentInbound::PushBlock { task_id, block } => {
            let (_channel_id, message_id) = task_message(state, agent_id, &task_id)?;
            if block.is_internal() {
                // 内部过程块：占一个 Agent 侧槽位，但不落库、不广播
                state.hub.push_block_slot(&task_id, None);
                return Ok(());
            }
            let index = state
                .store
                .push_block(&message_id, block)
                .map_err(|e| err("store", e.to_string()))?;
            state.hub.push_block_slot(&task_id, Some(index));
            if let Some(msg) = state.store.message(&message_id) {
                dispatch::announce_update(state, &msg);
            }
            Ok(())
        }
        AgentInbound::SetBlock {
            task_id,
            block_index,
            block,
        } => {
            let (_channel_id, message_id) = task_message(state, agent_id, &task_id)?;
            // 想改写成内部过程块：不落库，原槽位保持原样
            if !block.is_internal() {
                match state.hub.block_slot(&task_id, block_index) {
                    Some(Some(index)) => {
                        state
                            .store
                            .set_block(&message_id, index, block)
                            .map_err(|e| err("store", e.to_string()))?;
                    }
                    Some(None) => {
                        // 已丢弃的槽位被改成可见内容：作为新块补存，并更新槽位映射
                        let index = state
                            .store
                            .push_block(&message_id, block)
                            .map_err(|e| err("store", e.to_string()))?;
                        state.hub.set_block_slot(&task_id, block_index, Some(index));
                    }
                    None => {
                        state
                            .store
                            .set_block(&message_id, block_index, block)
                            .map_err(|e| err("store", e.to_string()))?;
                    }
                }
                if let Some(msg) = state.store.message(&message_id) {
                    dispatch::announce_update(state, &msg);
                }
            }
            Ok(())
        }
        AgentInbound::RequestApproval {
            task_id,
            call_id,
            tool_name,
            tool_input,
            reason,
        } => request_approval(
            state, agent_id, &task_id, &call_id, &tool_name, &tool_input, reason,
        ),
        AgentInbound::End { task_id } => {
            let (channel_id, message_id) = task_message(state, agent_id, &task_id)?;
            let updated = state
                .store
                .set_message_state(&message_id, MessageState::Final)
                .map_err(|e| err("store", e.to_string()))?;
            dispatch::announce_update(state, &updated);
            dispatch::announce_state(state, &channel_id, &message_id, MessageState::Final);
            // 消息收尾后通知该频道的主动式旁听者与外部系统
            dispatch::publish_event(state, "message.final", message_payload(&updated));
            record_status(state, &task_id, "completed");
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
                } else {
                    notify_before_begin(state, task.notify_on_failure.as_deref());
                }
                record_status(state, &task_id, "failed");
                state.hub.finish_task(&task_id);
                bump_activity(state, agent_id);
            }
            Ok(())
        }
        AgentInbound::SendMessage { channel_id, blocks, reply_to, client_msg_id } => {
            let result = post_agent_message(state, agent_id, &channel_id, blocks, reply_to, client_msg_id.clone());
            let Some(client_msg_id) = client_msg_id else { return result.map(|_| ()); };
            let reply = match result {
                Ok((message_id, seq)) => AgentOutbound::MessageAck {
                    client_msg_id, channel_id, message_id, seq,
                },
                Err(AgentOutbound::Error { code, message }) => AgentOutbound::MessageRejected {
                    client_msg_id, channel_id, code, message,
                },
                Err(other) => return Err(other),
            };
            // 仍持有此连接的 lifecycle 锁，回执不会发给接管的新连接。
            state.hub.send_to_agent(agent_id, &reply);
            Ok(())
        }
        AgentInbound::QueryHistory {
            request_id,
            channel_id,
            limit,
            before_seq,
        } => {
            // 能读历史的前提是「在这个频道里」：Agent 令牌只代表它自己，
            // 不能让一个不在私有频道的 Agent 靠猜 id 把别人的消息读走。
            let channel = state
                .store
                .channel(&channel_id)
                .ok_or_else(|| err("not_found", "频道不存在"))?;
            // 公开频道对全员可见（Agent 不必在成员表里）；私有 / 单聊仍必须
            // 是成员——不然知道 id 就能读别人的私聊。
            if channel.kind != ChannelKind::Public
                && !channel.member_ids.iter().any(|m| m.as_str() == agent_id)
            {
                return Err(err("forbidden", "该 Agent 不是这个频道的成员"));
            }
            if channel.encrypted {
                return Err(err(
                    "encrypted_channel",
                    "Agent 不能读加密频道（服务端没有频道密钥）",
                ));
            }
            let (messages, has_more) = state.store.channel_messages(&channel_id, before_seq, limit);
            // 回帧走 hub 而不是返回给主循环：主循环拿到的是 `Result<(), _>`
            // （只够发错误帧），而这里的响应要带回 `request_id` 供并发查询配对。
            let frame = AgentOutbound::History {
                request_id,
                channel_id,
                messages,
                has_more,
            };
            if !state.hub.send_to_agent(agent_id, &frame) {
                return Err(err("outbox_full", "回传通道已满，请稍后重试"));
            }
            Ok(())
        }
        AgentInbound::QueryMembers {
            request_id,
            channel_id,
        } => {
            let me = state
                .store
                .member(agent_id)
                .ok_or_else(|| err("unauthorized", "Agent 不存在"))?;
            let members = match &channel_id {
                Some(id) => {
                    // 非成员不能拿到成员名单：频道成员关系本身就是信息
                    let channel = state
                        .store
                        .channel(id)
                        .ok_or_else(|| err("not_found", "频道不存在"))?;
                    if channel.kind != ChannelKind::Public
                        && !channel.member_ids.iter().any(|m| m.as_str() == agent_id)
                    {
                        return Err(err("forbidden", "该 Agent 不是这个频道的成员"));
                    }
                    channel
                        .member_ids
                        .iter()
                        .filter_map(|id| state.store.member(id))
                        .collect::<Vec<_>>()
                }
                None => state.store.members_of(&me.workspace_id, true),
            };
            let frame = AgentOutbound::Members {
                request_id,
                members,
            };
            if !state.hub.send_to_agent(agent_id, &frame) {
                return Err(err("outbox_full", "回传通道已满，请稍后重试"));
            }
            Ok(())
        }
        AgentInbound::Typing { channel_id } => {
            let members = crate::dispatch::channel_members(state, &channel_id);
            let targets: Vec<String> = members.into_iter().filter(|m| m != agent_id).collect();
            state.hub.send_to_members(
                &targets,
                &echoteam_domain::ServerFrame::Typing {
                    channel_id,
                    member_id: agent_id.to_string(),
                },
            );
            Ok(())
        }
    }
}

fn begin(
    state: &AppState,
    agent_id: &str,
    task_id: &str,
    blocks: Vec<Block>,
) -> Result<(), AgentOutbound> {
    let task = state
        .hub
        .task(task_id)
        .ok_or_else(|| err("unknown_task", format!("未知任务 {task_id}")))?;
    if task.agent_id != agent_id {
        return Err(err("forbidden", "任务不属于该 Agent"));
    }
    let channel = state
        .store
        .channel(&task.channel_id)
        .ok_or_else(|| err("not_found", "频道不存在"))?;
    if channel.encrypted {
        return Err(err(
            "encrypted_channel",
            "Agent 不能在加密频道产出内容（没有频道密钥）",
        ));
    }
    // 触发消息的深度 + 1：这条 Agent 消息有多"深"，决定了它能否再唤醒别人
    let depth = state
        .store
        .message(&task.trigger_message_id)
        .map(|m| m.depth + 1)
        .unwrap_or(1);
    let meta = MessageMeta {
        agent_run: Some(echoteam_domain::model::AgentRunRef {
            agent_id: agent_id.to_string(),
            task_id: task_id.to_string(),
            model: state
                .store
                .member(agent_id)
                .and_then(|m| m.agent.and_then(|p| p.model)),
        }),
        mentions: Vec::new(),
        client_msg_id: None,
    };
    // 思考 / 工具调用是 Agent 的内部过程：EchoTeam 是 QQ 式的输入输出口，不保留。
    // Agent 自己按它发出的块计数（SDK 的块下标就是自增计数），所以这里记下
    // 「Agent 下标 → 存储下标」的槽位映射，后续 delta / set_block 才能对得上。
    let mut slots: Vec<Option<usize>> = Vec::with_capacity(blocks.len());
    let mut kept: Vec<Block> = Vec::with_capacity(blocks.len());
    for block in blocks {
        if block.is_internal() {
            slots.push(None);
        } else {
            slots.push(Some(kept.len()));
            kept.push(block);
        }
    }
    let message = state
        .store
        .insert_message(
            &channel.workspace_id,
            &task.channel_id,
            agent_id,
            kept,
            MessageState::Streaming,
            echoteam_domain::store::NewMessage {
                reply_to: Some(task.trigger_message_id.clone()),
                meta,
                depth,
            },
        )
        .map_err(|e| err("store", e.to_string()))?;
    if state.hub.bind_task_message(task_id, &message.id).is_none() {
        // 已经 Begin 过：把刚插进去的空壳撤回，避免留下幽灵消息
        let _ = state.store.recall_message(&message.id);
        return Err(err("already_begun", "该任务已经 Begin 过"));
    }
    state.hub.set_block_slots(task_id, slots);
    dispatch::announce_message(state, &message);
    Ok(())
}

/// Agent 侧块下标 → 存储侧块下标；`None` = 该槽位是已丢弃的内部过程块。
///
/// 没有槽位记录（越界 / 老任务）时按原下标交给存储层，由它判定「块不存在」。
fn stored_block_index(state: &AppState, task_id: &str, index: usize) -> Option<usize> {
    match state.hub.block_slot(task_id, index) {
        Some(Some(stored)) => Some(stored),
        Some(None) => None,
        None => Some(index),
    }
}

fn request_approval(
    state: &AppState,
    agent_id: &str,
    task_id: &str,
    call_id: &str,
    tool_name: &str,
    tool_input: &str,
    reason: Option<String>,
) -> Result<(), AgentOutbound> {
    let (channel_id, message_id) = task_message(state, agent_id, task_id)?;
    let channel = state
        .store
        .channel(&channel_id)
        .ok_or_else(|| err("not_found", "频道不存在"))?;
    let mut record = ApprovalRecord::new(
        &channel.workspace_id,
        &channel_id,
        task_id,
        agent_id,
        tool_name,
        tool_input,
        call_id,
    );
    record.message_id = Some(message_id.clone());
    record.note = reason;
    state
        .store
        .insert_approval(&record)
        .map_err(|e| err("store", e.to_string()))?;

    // 广播审批卡片给频道成员
    let frame = crate::http_admin::approval_frame(state, &record);
    let members = crate::dispatch::channel_members(state, &channel_id);
    state.hub.send_to_members(&members, &frame);
    // 让 Agent 在工具块上看到"等待审批"

    tracing::info!(
        agent = %agent_id,
        tool = %tool_name,
        approval = %record.id,
        "Agent 请求工具审批"
    );
    Ok(())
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
    let result = state.store.push_block(message_id, Block::notice(reason)).and_then(|_| {
        state.store.set_message_state(message_id, MessageState::Failed)
    });
    if let Ok(updated) = result {
        dispatch::announce_update(state, &updated);
        dispatch::announce_state(state, channel_id, message_id, MessageState::Failed);
    }
}

fn bump_activity(state: &AppState, agent_id: &str) {
    let active = state.hub.agent_active_tasks(agent_id);
    state
        .hub
        .broadcast(&echoteam_domain::ServerFrame::AgentActivity {
            member_id: agent_id.to_string(),
            active_tasks: active,
        });
    if active == 0 {
        dispatch::mark_presence(state, agent_id, Presence::Online);
    }
}

fn message_payload(message: &echoteam_domain::model::Message) -> serde_json::Value {
    serde_json::json!({
        "id": message.id,
        "channel_id": message.channel_id,
        "seq": message.seq,
        "sender_id": message.sender_id,
        "state": "final",
        "text": message.plain_text(),
        "created_at": message.created_at,
        "mentions": message.meta.mentions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use echoteam_domain::model::{AgentProfile, Block, Member};
    use serde_json::json;

    /// 建一个带 Agent 成员与在途任务的最小运行环境，返回 (state, agent_id, channel_id)。
    fn task_env() -> (AppState, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let auth = echoteam_domain::TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let state = AppState::new(
            echoteam_domain::Store::in_memory(),
            crate::hub::Hub::new(),
            auth,
            config,
            None,
        );
        let (ws, _owner, general) = state
            .store
            .bootstrap_workspace("T", "admin", "pw")
            .unwrap();
        let agent = Member::new_agent("echo", "Echo", AgentProfile::new("d")).in_workspace(&ws.id);
        state.store.add_member(&agent).unwrap();
        // 保留接收端：投递用 try_send，接收端被丢弃会投递失败
        let _agent_conn = state.hub.register_agent(&agent.id, Default::default());
        assert!(state.hub.dispatch_task(
            crate::hub::TaskState {
                task_id: "tsk_test".into(),
                agent_id: agent.id.clone(),
                channel_id: general.id.clone(),
                trigger_message_id: String::new(),
                notify_on_failure: None,
                message_id: None,
                block_slots: Vec::new(),
            },
            AgentOutbound::Ping,
        ));
        (state, agent.id, general.id)
    }

    #[test]
    fn internal_blocks_are_dropped_and_agent_indices_still_line_up() {
        let (state, agent_id, channel_id) = task_env();
        let store = &state.store;
        let task_id = "tsk_test";
        let send = |frame: serde_json::Value| handle_agent_frame(&state, &agent_id, &frame.to_string());

        // 初始块：0 正文 + 1 思考 + 2 工具 → 只落库正文
        send(json!({"type": "begin", "task_id": task_id, "blocks": [
            {"type": "text", "text": ""},
            {"type": "reasoning", "text": "先想想"},
            {"type": "tool", "call_id": "c1", "name": "clock", "input": "x", "status": "running"}
        ]}))
        .unwrap();
        let message_id = state.hub.task(task_id).unwrap().message_id.unwrap();
        assert_eq!(store.message(&message_id).unwrap().blocks, vec![Block::text("")]);

        // 落在思考 / 工具槽位上的增量：静默忽略；正文槽位正常追加
        send(json!({"type": "delta", "task_id": task_id, "block_index": 1, "delta": "想"})).unwrap();
        send(json!({"type": "delta", "task_id": task_id, "block_index": 2, "delta": "x"})).unwrap();
        assert_eq!(store.message(&message_id).unwrap().blocks, vec![Block::text("")]);
        send(json!({"type": "delta", "task_id": task_id, "block_index": 0, "delta": "你好"})).unwrap();
        assert_eq!(store.message(&message_id).unwrap().blocks, vec![Block::text("你好")]);

        // 追加内部块（下标 3、4）不落库；下标 5 是新正文块，增量落在存储下标 1 上
        send(json!({"type": "push_block", "task_id": task_id,
            "block": {"type": "reasoning", "text": "再想想"}})).unwrap();
        send(json!({"type": "push_block", "task_id": task_id,
            "block": {"type": "tool", "call_id": "c2", "name": "echo", "input": "hi", "status": "succeeded"}})).unwrap();
        send(json!({"type": "push_block", "task_id": task_id,
            "block": {"type": "text", "text": "第二段"}})).unwrap();
        send(json!({"type": "delta", "task_id": task_id, "block_index": 5, "delta": "！"})).unwrap();
        assert_eq!(
            store.message(&message_id).unwrap().blocks,
            vec![Block::text("你好"), Block::text("第二段！")]
        );

        // 已丢弃的槽位被改写成可见内容：补存；工具块状态更新被忽略；可见块正常改写
        send(json!({"type": "set_block", "task_id": task_id, "block_index": 1,
            "block": {"type": "text", "text": "改写"}})).unwrap();
        send(json!({"type": "set_block", "task_id": task_id, "block_index": 2,
            "block": {"type": "tool", "call_id": "c1", "name": "clock", "input": "x", "status": "succeeded"}})).unwrap();
        send(json!({"type": "set_block", "task_id": task_id, "block_index": 0,
            "block": {"type": "text", "text": "改过"}})).unwrap();
        assert_eq!(
            store.message(&message_id).unwrap().blocks,
            vec![Block::text("改过"), Block::text("第二段！"), Block::text("改写")]
        );

        // 主动发言：只有内部块 → 拒绝；带正文 → 只存正文
        let only_internal = send(json!({"type": "send_message", "channel_id": channel_id,
            "blocks": [{"type": "reasoning", "text": "只想不说"}]}));
        assert!(matches!(only_internal, Err(AgentOutbound::Error { .. })));
        send(json!({"type": "send_message", "channel_id": channel_id, "blocks": [
            {"type": "reasoning", "text": "想"},
            {"type": "tool", "call_id": "c3", "name": "echo", "input": "hi", "status": "succeeded"},
            {"type": "text", "text": "嗨"}
        ]}))
        .unwrap();
        let latest = store.channel_messages(&channel_id, None, 10).0.pop().unwrap();
        assert_eq!(latest.blocks, vec![Block::text("嗨")]);
    }

    /// Agent 主动发附件（`Block::Attachment`）：附件块落库，并把附件记录绑定到
    /// 这条消息（与人类消息同一套 `bind_attachments`）。
    #[test]
    fn send_message_with_attachment_binds_record_to_message() {
        let (state, agent_id, channel_id) = task_env();
        let store = &state.store;
        let workspace_id = store.member(&agent_id).unwrap().workspace_id;
        let record = echoteam_domain::store::AttachmentRecord {
            id: "att_agent1".into(),
            workspace_id,
            channel_id: Some(channel_id.clone()),
            message_id: None,
            uploader_id: agent_id.clone(),
            filename: "设计.png".into(),
            mime: "image/png".into(),
            size: 9,
            sha256: "x".into(),
            storage_path: "aa/att_agent1".into(),
            created_at: 0,
        };
        store.insert_attachment(&record).unwrap();
        let frame = json!({
            "type": "send_message",
            "channel_id": channel_id,
            "blocks": [
                {"type": "text", "text": "图来了"},
                {"type": "attachment", "name": "设计.png",
                 "url": "/api/attachments/att_agent1/%E8%AE%BE%E8%AE%A1.png",
                 "mime": "image/png", "size": 9}
            ]
        });
        handle_agent_frame(&state, &agent_id, &frame.to_string()).unwrap();
        let latest = store.channel_messages(&channel_id, None, 10).0.pop().unwrap();
        assert_eq!(latest.blocks.len(), 2);
        assert!(
            matches!(&latest.blocks[1], Block::Attachment { name, .. } if name == "设计.png"),
            "{:?}",
            latest.blocks
        );
        let bound = store.attachment("att_agent1").unwrap();
        assert_eq!(bound.message_id.as_deref(), Some(latest.id.as_str()));
    }

    #[test]
    fn message_payload_contains_core_fields() {
        let msg = echoteam_domain::model::Message::new_text("chn_1", "agt_1", 3, "你好");
        let v = message_payload(&msg);
        assert_eq!(v["channel_id"], "chn_1");
        assert_eq!(v["seq"], 3);
        assert_eq!(v["text"], "你好");
    }
}
