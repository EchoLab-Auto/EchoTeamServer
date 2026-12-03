//! 人类客户端 WS（`/ws?token=...`）。
//!
//! 连接生命周期：
//!
//! ```text
//! upgrade → Hello + Snapshot → [订阅 / 收发消息 / 输入中 / 已读] → 断开
//! ```
//!
//! 下行帧由 `Hub` 推给每条连接自己的 mpsc，读写分离在 `select!` 里做——
//! 慢客户端只会丢自己的帧，不会拖住广播。

use std::collections::HashMap;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use echoteam_domain::model::{MessageMeta, MessageState, Presence};
use echoteam_domain::protocol::{ClientFrame, ServerFrame};
use futures_util::{SinkExt, StreamExt};

use crate::dispatch;
use crate::state::AppState;

pub async fn handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let token = params
        .get("token")
        .cloned()
        .or_else(|| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_string)
        })
        .unwrap_or_default();
    if token.is_empty() {
        return axum::http::StatusCode::UNAUTHORIZED.into_response();
    }
    let member_id = match state.auth.verify(&token) {
        Ok(claims) => claims.member_id,
        Err(_) => return axum::http::StatusCode::UNAUTHORIZED.into_response(),
    };
    let exists = state.store.read(|doc| doc.member(&member_id).is_some());
    if !exists {
        return axum::http::StatusCode::UNAUTHORIZED.into_response();
    }
    ws.on_upgrade(move |socket| run(socket, state, member_id))
        .into_response()
}

use axum::response::IntoResponse;

async fn run(socket: WebSocket, state: AppState, member_id: String) {
    let (mut sink, mut stream) = socket.split();
    let (conn_id, _tx, mut rx) = state.hub.register_client(&member_id);

    // 首帧：Hello + Snapshot
    let me = state.store.read(|doc| doc.member(&member_id).cloned());
    let Some(me) = me else {
        let _ = sink.close().await;
        state.hub.unregister_client(conn_id);
        return;
    };
    if send_frame(&mut sink, &ServerFrame::Hello {
        server: (*state.server).clone(),
        me: me.clone(),
    })
    .await
    .is_err()
    {
        state.hub.unregister_client(conn_id);
        return;
    }
    let snapshot = state.store.read(|doc| {
        (
            doc.workspace.clone(),
            doc.visible_channels(&member_id),
            doc.members.clone(),
        )
    });
    if let (Some(workspace), channels, members) = snapshot {
        let frame = ServerFrame::Snapshot {
            workspace,
            channels,
            members,
            me: me.clone(),
        };
        if send_frame(&mut sink, &frame).await.is_err() {
            state.hub.unregister_client(conn_id);
            return;
        }
    }
    dispatch::mark_presence(&state, &member_id, Presence::Online);

    loop {
        tokio::select! {
            outgoing = rx.recv() => {
                match outgoing {
                    Some(frame) => {
                        if send_frame(&mut sink, &frame).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(WsMessage::Text(text))) => {
                        if let Err(err) = handle_client_frame(&state, conn_id, &member_id, text.as_str()).await {
                            let _ = send_frame(&mut sink, &err).await;
                        }
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        let _ = sink.send(WsMessage::Pong(payload)).await;
                    }
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        tracing::debug!(member = %member_id, error = %e, "客户端 WS 读失败");
                        break;
                    }
                }
            }
        }
    }

    state.hub.unregister_client(conn_id);
    // 多端登录：只有最后一条连接断开才算下线，否则关掉一个标签页会
    // 把另一端也显示成离线。
    if state.hub.client_count_of(&member_id) == 0 {
        dispatch::mark_presence(&state, &member_id, Presence::Offline);
    }
    tracing::info!(member = %member_id, "客户端连接关闭");
}

type Sink = futures_util::stream::SplitSink<WebSocket, WsMessage>;

async fn send_frame(sink: &mut Sink, frame: &ServerFrame) -> Result<(), ()> {
    let Ok(json) = serde_json::to_string(frame) else {
        return Ok(());
    };
    sink.send(WsMessage::Text(json.into())).await.map_err(|_| ())
}

/// 处理一帧客户端消息；出错时返回要回给该客户端的错误帧。
async fn handle_client_frame(
    state: &AppState,
    conn_id: u64,
    member_id: &str,
    raw: &str,
) -> Result<(), ServerFrame> {
    let frame: ClientFrame = serde_json::from_str(raw)
        .map_err(|e| ServerFrame::error("bad_frame", format!("帧解析失败: {e}")))?;
    match frame {
        ClientFrame::Ping => {
            state.hub.send_to_member(member_id, &ServerFrame::Pong);
            Ok(())
        }
        ClientFrame::Subscribe { channel_ids } => {
            let visible: Vec<String> = state.store.read(|doc| {
                doc.visible_channels(member_id)
                    .into_iter()
                    .map(|c| c.id)
                    .filter(|id| channel_ids.contains(id))
                    .collect()
            });
            if visible.is_empty() {
                return Err(ServerFrame::error("not_found", "没有可订阅的频道"));
            }
            state.hub.subscribe(conn_id, &visible);
            for channel_id in visible {
                let (messages, has_more) = state.store.read(|doc| {
                    doc.channel_messages(&channel_id, None, 60)
                });
                state.hub.send_to_member(
                    member_id,
                    &ServerFrame::History {
                        channel_id,
                        messages,
                        has_more,
                    },
                );
            }
            Ok(())
        }
        ClientFrame::Unsubscribe { channel_ids } => {
            state.hub.unsubscribe(conn_id, &channel_ids);
            Ok(())
        }
        ClientFrame::Send {
            channel_id,
            blocks,
            text,
            reply_to,
            client_msg_id,
        } => {
            if !dispatch::can_post(state, member_id, &channel_id) {
                return Err(ServerFrame::error("forbidden", "无权在该频道发言"));
            }
            let blocks = dispatch::blocks_from_input(blocks, text);
            if blocks.is_empty() {
                return Err(ServerFrame::error("empty", "消息内容为空"));
            }
            let meta = MessageMeta {
                client_msg_id: client_msg_id.clone(),
                ..Default::default()
            };
            let message = state
                .store
                .mutate(|doc| {
                    doc.push_message(
                        &channel_id,
                        member_id,
                        blocks,
                        MessageState::Final,
                        reply_to,
                        meta,
                    )
                })
                .map_err(|e| ServerFrame::error("store", e.to_string()))?;
            if let Some(cid) = client_msg_id {
                state.hub.send_to_member(
                    member_id,
                    &ServerFrame::Ack {
                        client_msg_id: cid,
                        message_id: message.id.clone(),
                    },
                );
            }
            dispatch::announce_message(state, &message);
            if let Some(ch) = state.store.read(|doc| doc.channel(&channel_id).cloned()) {
                dispatch::wake_agents(state, &ch, &message);
            }
            Ok(())
        }
        ClientFrame::Edit { message_id, blocks } => {
            let owned = state.store.read(|doc| {
                doc.message(&message_id)
                    .map(|m| m.sender_id == member_id && m.state != MessageState::Streaming)
                    .unwrap_or(false)
            });
            if !owned {
                return Err(ServerFrame::error(
                    "forbidden",
                    "只能编辑自己的、已结束的消息",
                ));
            }
            let updated = state
                .store
                .mutate(|doc| doc.replace_blocks(&message_id, blocks))
                .map_err(|e| ServerFrame::error("store", e.to_string()))?;
            dispatch::announce_update(state, &updated);
            Ok(())
        }
        ClientFrame::Cancel { message_id } => {
            let target = state.store.read(|doc| {
                doc.message(&message_id)
                    .map(|m| (m.channel_id.clone(), m.state, m.sender_id.clone()))
            });
            let Some((channel_id, msg_state, sender)) = target else {
                return Err(ServerFrame::error("not_found", "消息不存在"));
            };
            if msg_state != MessageState::Streaming {
                return Err(ServerFrame::error("not_streaming", "该消息已结束"));
            }
            // 找到产出这条消息的任务，通知对应 Agent 停止
            let tasks = state
                .hub
                .agent_tasks_of_channel(&sender, &channel_id)
                .into_iter()
                .filter(|t| t.message_id.as_deref() == Some(message_id.as_str()))
                .collect::<Vec<_>>();
            if tasks.is_empty() {
                return Err(ServerFrame::error("no_task", "找不到对应的 Agent 任务"));
            }
            for task in tasks {
                state
                    .hub
                    .send_to_agent(&task.agent_id, &echoteam_domain::AgentOutbound::Cancel {
                        task_id: task.task_id.clone(),
                    });
                state.hub.finish_task(&task.task_id);
            }
            let updated = state
                .store
                .mutate(|doc| doc.set_message_state(&message_id, MessageState::Cancelled))
                .map_err(|e| ServerFrame::error("store", e.to_string()))?;
            dispatch::announce_update(state, &updated);
            dispatch::announce_state(state, &channel_id, &message_id, MessageState::Cancelled);
            Ok(())
        }
        ClientFrame::Typing { channel_id } => {
            let members = state.store.read(|doc| {
                doc.channel(&channel_id)
                    .map(|c| c.member_ids.clone())
                    .unwrap_or_default()
            });
            state.hub.send_to_members(
                &members,
                &ServerFrame::Typing {
                    channel_id,
                    member_id: member_id.to_string(),
                },
            );
            Ok(())
        }
        ClientFrame::Read { channel_id, seq } => {
            state
                .store
                .mutate_volatile(|doc| doc.advance_read(member_id, &channel_id, seq));
            Ok(())
        }
    }
}
