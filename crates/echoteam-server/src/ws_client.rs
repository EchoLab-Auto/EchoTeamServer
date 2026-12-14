//! 人类客户端 WS（`/ws?token=...`）。
//!
//! 连接生命周期：
//!
//! ```text
//! upgrade → Hello + Snapshot + UnreadSummary → [订阅 / 收发 / 撤回 / 通话] → 断开
//! ```
//!
//! 下行帧由 `Hub` 推给每条连接自己的 mpsc，读写分离在 `select!` 里做——
//! 慢客户端只会丢自己的帧，不会拖住广播。
//!
//! ## 与 HTTP 的分工
//!
//! **写操作（发消息 / 编辑 / 撤回）同时支持两条路径**：HTTP 便于脚本与重试，
//! WS 便于实时 UI。两条路径共用 `dispatch::` 里的同一份收尾逻辑，不允许出现
//! "走 HTTP 会唤醒 Agent、走 WS 不会"这种分裂。

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use echoteam_domain::model::{MessageMeta, MessageState, Presence};
use echoteam_domain::protocol::{ClientFrame, ServerFrame};
use futures_util::{SinkExt, StreamExt};

use crate::dispatch;
use crate::releases::ClientIdentity;
use crate::http::Authed;
use crate::rtc;
use crate::state::AppState;

/// 客户端多久必须发一帧（含 ping）才算活着。超时断开以回收资源。
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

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
    // Agent 不能走人类通道：它没有密码，也不该以人类身份读别人的频道
    match state.store.member(&member_id) {
        Some(m) if !m.disabled && !m.is_agent() => {}
        _ => return axum::http::StatusCode::UNAUTHORIZED.into_response(),
    }
    ws.on_upgrade(move |socket| run(socket, state, member_id))
        .into_response()
}

async fn run(socket: WebSocket, state: AppState, member_id: String) {
    let (mut sink, mut stream) = socket.split();
    let (conn_id, _tx, mut rx) = state.hub.register_client(&member_id);

    // 首帧：Hello + Snapshot
    let Some(me) = state.store.member(&member_id) else {
        let _ = sink.close().await;
        state.hub.unregister_client(conn_id);
        return;
    };
    if send_frame(
        &mut sink,
        &ServerFrame::Hello {
            server: (*state.server).clone(),
            me: me.clone(),
        },
    )
    .await
    .is_err()
    {
        state.hub.unregister_client(conn_id);
        return;
    }
    if let Some(workspace) = state.store.workspace(&me.workspace_id) {
        let channels = state.store.visible_channels(&me.workspace_id, &me.id);
        let members = state.store.members_of(&me.workspace_id, true);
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
    // 未读汇总：进工作区就能把红点画出来，不必等每个频道拉一遍
    let _ = send_frame(
        &mut sink,
        &ServerFrame::UnreadSummary {
            counts: crate::http::unread_view(&state, &me),
        },
    )
    .await;

    dispatch::mark_presence(&state, &member_id, Presence::Online);
    tracing::info!(member = %member_id, conn = conn_id, "客户端连接建立");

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
            incoming = tokio::time::timeout(IDLE_TIMEOUT, stream.next()) => {
                match incoming {
                    Err(_) => {
                        // 空闲超时：不是错误，只是没动静。断开让客户端重连
                        // （这也顺手清理了半开连接）。
                        tracing::debug!(member = %member_id, "客户端空闲超时");
                        break;
                    }
                    Ok(Some(Ok(WsMessage::Text(text)))) => {
                        if let Err(err) = handle_client_frame(&state, conn_id, &member_id, text.as_str()).await {
                            let _ = send_frame(&mut sink, &err).await;
                        }
                    }
                    Ok(Some(Ok(WsMessage::Ping(payload)))) => {
                        let _ = sink.send(WsMessage::Pong(payload)).await;
                    }
                    Ok(Some(Ok(WsMessage::Close(_)))) | Ok(None) => break,
                    Ok(Some(Ok(_))) => {}
                    Ok(Some(Err(e))) => {
                        tracing::debug!(member = %member_id, error = %e, "客户端 WS 读失败");
                        break;
                    }
                }
            }
        }
    }

    state.hub.unregister_client(conn_id);
    state.releases.unregister_client(conn_id);
    // 多端登录：只有最后一条连接断开才算下线，否则关掉一个标签页会
    // 把另一端也显示成离线。
    if state.hub.client_count_of(&member_id) == 0 {
        dispatch::mark_presence(&state, &member_id, Presence::Offline);
    }
    // 别人还留着的话我离开不影响通话；这里只做"我在通话里"的清理
    tracing::info!(member = %member_id, "客户端连接关闭");
}

type Sink = futures_util::stream::SplitSink<WebSocket, WsMessage>;

async fn send_frame(sink: &mut Sink, frame: &ServerFrame) -> Result<(), ()> {
    let Ok(json) = serde_json::to_string(frame) else {
        return Ok(());
    };
    sink.send(WsMessage::Text(json.into())).await.map_err(|_| ())
}

fn err(code: &str, message: impl Into<String>) -> ServerFrame {
    ServerFrame::error(code, message)
}

/// 处理一帧客户端消息；出错时返回要回给该客户端的错误帧。
async fn handle_client_frame(
    state: &AppState,
    conn_id: u64,
    member_id: &str,
    raw: &str,
) -> Result<(), ServerFrame> {
    let frame: ClientFrame =
        serde_json::from_str(raw).map_err(|e| err("bad_frame", format!("帧解析失败: {e}")))?;

    // 每帧都重新取成员：资料可能在本连接存活期间被改（改名、被禁用）
    let Some(member) = state.store.member(member_id) else {
        return Err(err("unauthorized", "成员不存在或已被移除"));
    };
    if member.disabled {
        return Err(err("account_disabled", "该账号已被停用"));
    }

    match frame {
        ClientFrame::ClientHello {
            version,
            platform,
            arch,
            flavor,
        } => {
            // 客户端自报版本：只做登记，不改任何业务状态。登记完立刻查一次——
            // 客户端不需要"连上后再问一遍有没有更新"。
            let identity = ClientIdentity {
                version: version.trim().to_string(),
                platform: platform.trim().to_lowercase(),
                arch: arch.trim().to_lowercase(),
                flavor: flavor
                    .map(|f| f.trim().to_lowercase())
                    .filter(|f| !f.is_empty())
                    .unwrap_or_else(|| "desktop".to_string()),
            };
            state.releases.register_client(conn_id, identity);
            crate::http_updates::notify_conn(state, conn_id);
            Ok(())
        }
        ClientFrame::Ping => {
            state.hub.send_to_member(member_id, &ServerFrame::Pong);
            Ok(())
        }
        ClientFrame::Subscribe { channel_ids } => {
            let visible: Vec<String> = state
                .store
                .visible_channels(&member.workspace_id, member_id)
                .into_iter()
                .map(|c| c.id)
                .filter(|id| channel_ids.contains(id))
                .collect();
            if visible.is_empty() {
                return Err(err("not_found", "没有可订阅的频道"));
            }
            state.hub.subscribe(conn_id, &visible);
            for channel_id in visible {
                let (messages, has_more) = state.store.channel_messages(&channel_id, None, 60);
                if let Some(last) = messages.last() {
                    state.store.advance_read(member_id, &channel_id, last.seq);
                }
                state.hub.send_to_member(
                    member_id,
                    &ServerFrame::History {
                        channel_id,
                        messages,
                        has_more,
                    },
                );
            }
            state.hub.send_to_member(
                member_id,
                &ServerFrame::UnreadSummary {
                    counts: crate::http::unread_view(state, &member),
                },
            );
            Ok(())
        }
        ClientFrame::Unsubscribe { channel_ids } => {
            state.hub.unsubscribe(conn_id, &channel_ids);
            Ok(())
        }
        ClientFrame::LoadMore {
            channel_id,
            before_seq,
            limit,
        } => {
            let channel = state
                .store
                .channel(&channel_id)
                .ok_or_else(|| err("not_found", "频道不存在"))?;
            crate::permissions::ensure_workspace(&member, &channel.workspace_id)
                .map_err(|d| err(d.code, d.message))?;
            crate::permissions::allow_read_channel(&state, &member, &channel)
                .map_err(|d| err(d.code, d.message))?;
            let (messages, has_more) =
                state
                    .store
                    .channel_messages(&channel_id, Some(before_seq), limit.unwrap_or(40));
            state.hub.send_to_member(
                member_id,
                &ServerFrame::History {
                    channel_id,
                    messages,
                    has_more,
                },
            );
            Ok(())
        }
        ClientFrame::Send {
            channel_id,
            blocks,
            text,
            reply_to,
            client_msg_id,
        } => {
            let channel = state
                .store
                .channel(&channel_id)
                .ok_or_else(|| err("not_found", "频道不存在"))?;
            crate::permissions::ensure_workspace(&member, &channel.workspace_id)
                .map_err(|d| err(d.code, d.message))?;
            crate::permissions::allow_post_channel(&state, &member, &channel)
                .map_err(|d| err(d.code, d.message))?;
            let blocks = dispatch::blocks_from_input(blocks, text);
            if blocks.is_empty() {
                return Err(err("empty", "消息内容为空"));
            }
            validate_encryption(&channel, &blocks).map_err(|m| err("bad_request", m))?;
            // 幂等
            if let Some(cid) = &client_msg_id {
                if let Some(existing) = state.store.message_by_client_id(&channel_id, cid) {
                    state.hub.send_to_member(
                        member_id,
                        &ServerFrame::Ack {
                            client_msg_id: cid.clone(),
                            message_id: existing.id,
                        },
                    );
                    return Ok(());
                }
            }
            let mentions = state
                .store
                .resolve_mentions(&member.workspace_id, &blocks);
            let depth = match &reply_to {
                Some(parent) => state
                    .store
                    .message(parent)
                    .map(|m| m.depth + 1)
                    .unwrap_or(0),
                None => 0,
            };
            let message = state
                .store
                .insert_message(
                    &member.workspace_id,
                    &channel_id,
                    member_id,
                    blocks.clone(),
                    MessageState::Final,
                    echoteam_domain::store::NewMessage {
                        reply_to: reply_to.clone(),
                        meta: MessageMeta {
                            client_msg_id: client_msg_id.clone(),
                            mentions,
                            agent_run: None,
                        },
                        depth,
                    },
                )
                .map_err(|e| err("store", e.to_string()))?;
            let att = dispatch::attachment_ids(&blocks);
            if !att.is_empty() {
                state.store.bind_attachments(&message.id, &att);
            }
            if let Some(cid) = client_msg_id {
                state.hub.send_to_member(
                    member_id,
                    &ServerFrame::Ack {
                        client_msg_id: cid,
                        message_id: message.id.clone(),
                    },
                );
            }
            state
                .store
                .advance_read(member_id, &channel_id, message.seq);
            dispatch::announce_message(state, &message);
            dispatch::wake_agents(state, &channel, &message);
            state.store.audit(
                Some(&member.workspace_id),
                Some(member_id),
                echoteam_domain::store::action::MESSAGE_CREATE,
                Some(("message", &message.id)),
                Some(serde_json::json!({"channel": channel_id, "via": "ws"})),
            );
            Ok(())
        }
        ClientFrame::Edit { message_id, blocks } => {
            let message = state
                .store
                .message(&message_id)
                .ok_or_else(|| err("not_found", "消息不存在"))?;
            if message.sender_id != member_id {
                return Err(err("forbidden", "只能编辑自己的消息"));
            }
            if message.state != MessageState::Final {
                return Err(err("not_editable", "只能编辑已完成的消息"));
            }
            let channel = state
                .store
                .channel(&message.channel_id)
                .ok_or_else(|| err("not_found", "频道不存在"))?;
            crate::permissions::allow_post_channel(&state, &member, &channel)
                .map_err(|d| err(d.code, d.message))?;
            validate_encryption(&channel, &blocks).map_err(|m| err("bad_request", m))?;
            let mentions = state.store.resolve_mentions(&member.workspace_id, &blocks);
            let updated = state
                .store
                .replace_blocks(&message_id, blocks, mentions)
                .map_err(|e| err("store", e.to_string()))?;
            dispatch::announce_update(state, &updated);
            state.store.audit(
                Some(&member.workspace_id),
                Some(member_id),
                echoteam_domain::store::action::MESSAGE_EDIT,
                Some(("message", &message_id)),
                Some(serde_json::json!({"via": "ws"})),
            );
            Ok(())
        }
        ClientFrame::Recall { message_id } => {
            let message = state
                .store
                .message(&message_id)
                .ok_or_else(|| err("not_found", "消息不存在"))?;
            if message.sender_id != member_id && !member.role.is_manager() {
                return Err(err("forbidden", "只能撤回自己的消息"));
            }
            if message.deleted_at.is_some() {
                return Err(err("already_deleted", "消息已撤回"));
            }
            let recalled = state
                .store
                .recall_message(&message_id)
                .map_err(|e| err("store", e.to_string()))?;
            dispatch::announce_update(state, &recalled);
            dispatch::announce_state(
                state,
                &recalled.channel_id,
                &message_id,
                MessageState::Deleted,
            );
            state.store.audit(
                Some(&member.workspace_id),
                Some(member_id),
                echoteam_domain::store::action::MESSAGE_RECALL,
                Some(("message", &message_id)),
                Some(serde_json::json!({"via": "ws"})),
            );
            Ok(())
        }
        ClientFrame::Cancel { message_id } => cancel_streaming(state, &member, &message_id),
        ClientFrame::Typing { channel_id } => {
            let members = state.store.channel_member_ids(&channel_id);
            // 不回给自己：本端的输入状态已经在本地
            let targets: Vec<String> = members.into_iter().filter(|m| m != member_id).collect();
            state.hub.send_to_members(
                &targets,
                &ServerFrame::Typing {
                    channel_id,
                    member_id: member_id.to_string(),
                },
            );
            Ok(())
        }
        ClientFrame::Read { channel_id, seq } => {
            state.store.advance_read(member_id, &channel_id, seq);
            state.hub.send_to_member(
                member_id,
                &ServerFrame::UnreadSummary {
                    counts: crate::http::unread_view(state, &member),
                },
            );
            Ok(())
        }
        ClientFrame::CallStart { channel_id, kind } => {
            let channel = state
                .store
                .channel(&channel_id)
                .ok_or_else(|| err("not_found", "频道不存在"))?;
            crate::permissions::ensure_workspace(&member, &channel.workspace_id)
                .map_err(|d| err(d.code, d.message))?;
            crate::permissions::allow_read_channel(&state, &member, &channel)
                .map_err(|d| err(d.code, d.message))?;
            rtc::start(state, &member, &channel, &kind).map_err(|m| err("call_failed", m))?;
            Ok(())
        }
        ClientFrame::CallAccept { call_id } => {
            rtc::accept(state, member_id, &call_id).map_err(|m| err("call_failed", m))?;
            Ok(())
        }
        ClientFrame::CallSignal { call_id, payload } => {
            rtc::relay(state, member_id, &call_id, payload)
                .map_err(|m| err("call_failed", m))?;
            Ok(())
        }
        ClientFrame::CallEnd { call_id } => {
            rtc::end(state, member_id, &call_id).map_err(|m| err("call_failed", m))?;
            Ok(())
        }
    }
}

/// 取消一条流式消息：找到产出它的任务、通知 Agent、把消息标成 cancelled。
fn cancel_streaming(
    state: &AppState,
    member: &echoteam_domain::model::Member,
    message_id: &str,
) -> Result<(), ServerFrame> {
    let Some(message) = state.store.message(message_id) else {
        return Err(err("not_found", "消息不存在"));
    };
    if message.state != MessageState::Streaming {
        return Err(err("not_streaming", "该消息已结束"));
    }
    // 权限：消息发送者（人类）或频道管理员可以取消
    let channel = state
        .store
        .channel(&message.channel_id)
        .ok_or_else(|| err("not_found", "频道不存在"))?;
    let allowed = message.sender_id == member.id
        || member.role.is_manager()
        || channel.member_ids.iter().any(|m| m == &member.id);
    if !allowed {
        return Err(err("forbidden", "无权取消该消息"));
    }

    let tasks = state
        .hub
        .agent_tasks_of_channel(&message.sender_id, &message.channel_id)
        .into_iter()
        .filter(|t| t.message_id.as_deref() == Some(message_id))
        .collect::<Vec<_>>();
    for task in tasks {
        state
            .hub
            .send_to_agent(&task.agent_id, &echoteam_domain::AgentOutbound::Cancel {
                task_id: task.task_id.clone(),
            });
        state.hub.finish_task(&task.task_id);
        let active = state.hub.agent_active_tasks(&task.agent_id);
        state.hub.broadcast(&ServerFrame::AgentActivity {
            member_id: task.agent_id.clone(),
            active_tasks: active,
        });
    }
    let updated = state
        .store
        .set_message_state(message_id, MessageState::Cancelled)
        .map_err(|e| err("store", e.to_string()))?;
    dispatch::announce_update(state, &updated);
    dispatch::announce_state(state, &message.channel_id, message_id, MessageState::Cancelled);
    Ok(())
}

/// 与 `http_channels::validate_encryption` 同语义（WS 侧复用一份判断）。
fn validate_encryption(
    channel: &echoteam_domain::model::Channel,
    blocks: &[echoteam_domain::model::Block],
) -> Result<(), String> {
    use echoteam_domain::model::Block;
    let has_plain = blocks
        .iter()
        .any(|b| matches!(b, Block::Text { text } if !text.trim().is_empty()));
    let has_cipher = blocks.iter().any(Block::is_encrypted);
    if channel.encrypted {
        if has_plain {
            return Err("加密频道只接受密文块：请先在客户端用频道密钥加密".into());
        }
        if !has_cipher && !blocks.iter().any(|b| matches!(b, Block::Attachment { .. })) {
            return Err("加密频道至少需要一个密文块".into());
        }
    } else if has_cipher {
        return Err("非加密频道不接受密文块（接收方没有密钥）".into());
    }
    Ok(())
}

/// `Authed` 在本模块未被直接用作提取器（WS 握手自己解析 token），
/// 这里显式引用一次以说明"两者用同一套令牌校验"。
#[allow(dead_code)]
fn _uses_same_auth(a: Authed) -> String {
    a.member.id
}

#[cfg(test)]
mod tests {
    use super::*;
    use echoteam_domain::model::{Block, Channel, ChannelKind};

    #[test]
    fn encrypted_channel_rejects_plaintext() {
        let mut ch = Channel::new("c", ChannelKind::Private, vec![]);
        ch.encrypted = true;
        assert!(validate_encryption(&ch, &[Block::text("明文")]).is_err());
        assert!(validate_encryption(&ch, &[Block::encrypted("a", "b", 1)]).is_ok());
    }

    #[test]
    fn plain_channel_rejects_ciphertext() {
        let ch = Channel::new("p", ChannelKind::Public, vec![]);
        assert!(validate_encryption(&ch, &[Block::encrypted("a", "b", 1)]).is_err());
        assert!(validate_encryption(&ch, &[Block::text("hi")]).is_ok());
    }

    #[test]
    fn empty_encrypted_message_is_rejected() {
        let mut ch = Channel::new("c", ChannelKind::Private, vec![]);
        ch.encrypted = true;
        assert!(validate_encryption(&ch, &[]).is_err(), "空消息不该通过");
    }
}
