//! 消息发布后的统一收尾：广播、唤醒 Agent、Webhook、推送。
//!
//! 这是"Agent 接入"真正落地的地方。人类发一条消息之后，服务端要回答五个
//! 问题，答案全在这里产生，HTTP 与 WS 两层共用同一份：
//!
//! 1. 谁看得见（可见性 → `permissions::allow_read_channel`）
//! 2. 谁会响应（唤醒规则 + 深度限制）
//! 3. 响应需要什么上下文（历史 + 线程 + 轮次）
//! 4. 谁要收到 Webhook（外部系统订阅）
//! 5. 谁要收到离线推送（不在线的成员）
//!
//! 把这五件事放在一处，是为了避免"HTTP 发的消息会唤醒 Agent、WS 发的不会"
//! 这类分裂——M0 就踩过（HTTP 侧唤醒、WS 侧漏了深度限制）。

use echoteam_domain::store::{PendingTask, StoreError};
use echoteam_domain::model::{
    Channel, ChannelKind, Id, Member, MemberKind, Message, MessageState,
    Presence,
};
use echoteam_domain::protocol::{AgentOutbound, AgentTask, ServerFrame, Trigger, TriggerKind};
// 只被 `mark_tool_pending_approval`（`#[cfg(test)]`）用到
#[cfg(test)]
use echoteam_domain::model::{Block, ToolStatus};


use crate::hub::TaskState;
use crate::state::AppState;

/// 派发时附带的频道历史条数上限。
pub const TASK_HISTORY_LIMIT: usize = 40;
/// 线程内附带的条数上限。
pub const TASK_THREAD_LIMIT: usize = 30;
/// Agent 触发链的最大深度。
///
/// 3 层的含义：人类 → Agent A（depth 1）→ Agent B（depth 2）→ Agent C（depth 3）。
/// 再往下不让继续，因为实际使用中几乎总是失控的互相踢皮球，而成本是线性的
/// token 消耗。真正的多 Agent 协作应该由编排器显式发起，而不是靠 @ 链。
pub const MAX_AGENT_DEPTH: i32 = 3;
/// 只轮询启动时的快照，等对应 Agent 重连。既不重新广播，也不重发 Webhook。
pub fn spawn_recovery(state: AppState) -> Result<(), StoreError> {
    let mut pending = state.store.recover_tasks()?;
    tokio::spawn(async move {
        while !pending.is_empty() {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            pending.retain(|item| match recover_one(&state, item) {
                Ok(done) => !done,
                Err(error) => {
                    tracing::error!(%error, task_id = %item.task_id, "恢复派发记录失败");
                    true
                }
            });
        }
    });
    Ok(())
}

fn recover_one(state: &AppState, item: &PendingTask) -> Result<bool, StoreError> {
    let store = &state.store;
    let id = &item.agent_id;
    let Some((channel, trigger, mentioned)) = (|| {
        let msg = store.message(&item.trigger_message_id)?;
        let ch = store.channel(&msg.channel_id)?;
        let sender = store.member(&msg.sender_id)?;
        if sender.is_agent()
            || sender.workspace_id != ch.workspace_id
            || store.check_post(&sender, &ch).is_err()
            || !allowed_agent(state, &ch, id)
            || msg.state != MessageState::Final
            || msg.edited_at.is_some()
            || msg.deleted_at.is_some()
            || msg.depth >= MAX_AGENT_DEPTH
            || ch.encrypted
        {
            return None;
        }
        let (_, mentioned) = store
            .agents_to_wake(&ch, &msg)
            .into_iter()
            .find(|(agent, _)| agent == id)?;
        Some((ch, msg, mentioned))
    })() else {
        store.discard_pending(&item.trigger_message_id, id)?;
        return Ok(true);
    };
    if !state.hub.agent_online(id) {
        return Ok(false);
    }
    wake_selected(
        state,
        &channel,
        &trigger,
        vec![(id.clone(), mentioned)],
        true,
    );
    store.discard_pending(&item.trigger_message_id, id)?;
    Ok(true)
}

// ─────────────────────────── 广播 ───────────────────────────

// 不能依靠客户端过滤全局广播：私聊双方身份和私有群名单也属于会话数据。
pub(crate) fn notify_channel(state: &AppState, channel: &Channel) {
    let targets: Vec<_> = state
        .hub
        .online_client_ids()
        .into_iter()
        .filter(|id| {
            state.store.member(id).is_some_and(|m| {
                m.workspace_id == channel.workspace_id
                    && !m.disabled
                    && (channel.kind == ChannelKind::Public || channel.member_ids.contains(id))
            })
        })
        .collect();
    state.hub.send_to_members(
        &targets,
        &ServerFrame::ChannelChanged {
            channel: channel.clone(),
        },
    );
}

pub fn announce_message(state: &AppState, message: &Message) {
    let members = channel_members(state, &message.channel_id);
    state.hub.send_to_members(
        &members,
        &ServerFrame::MessageCreated {
            message: message.clone(),
        },
    );
    push_unread_summary(state, &message.channel_id);
    notify_proactive_agents(state, message);
    publish_event(
        state,
        "message.create",
        message.workspace_event_payload(),
    );
    notify_push(state, message);
}

/// 未读提醒按可见性而非成员表投递。每人只计算一次，所有在线设备共享结果。
fn push_unread_summary(state: &AppState, channel_id: &str) {
    let Some(channel) = state.store.channel(channel_id) else { return };
    if channel.archived { return; }
    for id in state.hub.online_client_ids() {
        let Some(member) = state.store.member(&id) else { continue };
        if member.workspace_id != channel.workspace_id || state.store.check_read(&member, &channel).is_err() {
            continue;
        }
        let counts = state.store.unread_summary(&member.workspace_id, &member.id)
            .into_iter()
            .map(|(channel_id, count, first_seq)| echoteam_domain::protocol::UnreadCount {
                channel_id, count, first_seq,
            })
            .collect();
        state.hub.send_to_member(&id, &ServerFrame::UnreadSummary { counts });
    }
}

/// 给不在线的频道成员发 Web Push。
///
/// 三个必要条件，缺一不可：
/// 1. 服务端配了 VAPID（否则浏览器不该拿到订阅入口）；
/// 2. 该成员在本频道有订阅记录；
/// 3. 该成员**当前没有在线连接**——在线的人已经在 WS 上收到消息，
///    再推一条通知只会让手机和桌面同时响。
///
/// 发送本身放在 `tokio::spawn` 里：推送服务通常要 100ms~2s，而这条路径
/// 在发消息的请求线程上，不能等它。
fn notify_push(state: &AppState, message: &Message) {
    let Some(keys) = state.vapid.clone() else {
        return;
    };
    let subs = state.store.push_subscriptions_for_channel(&message.channel_id);
    if subs.is_empty() {
        return;
    }
    let sender_name = state
        .store
        .member(&message.sender_id)
        .map(|m| m.display_name)
        .unwrap_or_else(|| "有人".to_string());
    let channel_name = state
        .store
        .channel(&message.channel_id)
        .map(|c| c.name)
        .unwrap_or_default();
    let body = message.plain_text();
    // 加密频道的正文服务端读不到——推送里只能写"你有一条加密消息"
    let preview = if body.trim().is_empty() {
        "（加密消息，请在应用内查看）".to_string()
    } else {
        let chars: String = body.chars().take(80).collect();
        if body.chars().count() > 80 {
            format!("{chars}…")
        } else {
            chars
        }
    };
    // 提前把需要的字段摘出来：`message` 是借用，不能挪进 `spawn`
    let sender_id = message.sender_id.clone();
    let channel_id = message.channel_id.clone();
    let state = state.clone();

    tokio::spawn(async move {
        for record in subs {
            if record.member_id == sender_id {
                continue; // 自己发的不推给自己
            }
            if state.hub.client_count_of(&record.member_id) > 0 {
                continue; // 在线，实时链路已经送到
            }
            let sub = crate::push::Subscription::new(
                record.endpoint.clone(),
                record.p256dh.clone(),
                record.auth.clone(),
            );
            let payload = crate::push::PushPayload::new(
                format!("{sender_name} · {channel_name}"),
                preview.clone(),
            )
            .with_url(format!("/c/{channel_id}"))
            .with_tag(channel_id.clone());

            match crate::push::send(
                &keys,
                &sub,
                &payload,
                std::time::Duration::from_secs(10),
            )
            .await
            {
                Ok(true) => tracing::debug!(member = %record.member_id, "推送已送达"),
                Ok(false) => {
                    // 4xx：订阅已失效（用户清了站点数据 / 换浏览器），删掉
                    tracing::info!(member = %record.member_id, "推送订阅失效，已删除");
                    state
                        .store
                        .delete_push_subscription(&record.member_id, &record.endpoint);
                }
                Err(e) => tracing::warn!(member = %record.member_id, error = %e, "推送失败"),
            }
        }
    });
}

pub fn announce_update(state: &AppState, message: &Message) {
    let members = channel_members(state, &message.channel_id);
    state.hub.send_to_members(
        &members,
        &ServerFrame::MessageUpdated {
            message: message.clone(),
        },
    );
    publish_event(state, "message.update", message.workspace_event_payload());
}

pub fn announce_delta(
    state: &AppState,
    channel_id: &str,
    message_id: &str,
    block_index: usize,
    delta: &str,
) {
    let members = channel_members(state, channel_id);
    state.hub.send_to_members(
        &members,
        &ServerFrame::BlockDelta {
            channel_id: channel_id.to_string(),
            message_id: message_id.to_string(),
            block_index,
            delta: delta.to_string(),
        },
    );
    // 增量不发 Webhook：一条流式消息会产生几十次 delta，转发它们只会把
    // 订阅方的 QPS 打满，而订阅方本来只需要最终结果。
}

pub fn announce_state(
    state: &AppState,
    channel_id: &str,
    message_id: &str,
    new_state: MessageState,
) {
    let members = channel_members(state, channel_id);
    state
        .hub
        .send_to_members(&members, &ServerFrame::MessageStateChanged {
            channel_id: channel_id.to_string(),
            message_id: message_id.to_string(),
            state: new_state,
        });
}

/// 频道的成员 id 列表（广播目标）。
///
/// 公开频道：广播给**整个工作区**（谁能读这个频道——`check_read` 对 public 放行——
/// 实时消息也得都能收到；以前靠「全员都是成员」天然做到，现在成员表是显式名单，
/// 所以这里显式按可见性取广播目标）。私有 / 单聊：只给显式成员。
pub fn channel_members(state: &AppState, channel_id: &str) -> Vec<Id> {
    if let Some(channel) = state.store.channel(channel_id) {
        if channel.kind == ChannelKind::Public {
            return state
                .store
                .members_of(&channel.workspace_id, true)
                .into_iter()
                .filter(|member| !member.disabled)
                .map(|member| member.id)
                .collect();
        }
    }
    state.store.channel_member_ids(channel_id)
}

/// 一条消息给 Webhook 的载荷（不带密文解不开的内容说明）。
trait WorkspacePayload {
    fn workspace_event_payload(&self) -> serde_json::Value;
}

impl WorkspacePayload for Message {
    fn workspace_event_payload(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "channel_id": self.channel_id,
            "seq": self.seq,
            "sender_id": self.sender_id,
            "state": format!("{:?}", self.state).to_lowercase(),
            "text": self.plain_text(),
            "blocks": self.blocks,
            "created_at": self.created_at,
            "reply_to": self.reply_to,
            "mentions": self.meta.mentions,
        })
    }
}

// ─────────────────────────── 唤醒 ───────────────────────────

/// 触发消息之后，按规则唤醒 Agent。
///
/// 规则（与 `Store::agents_to_wake` 配套）：
/// - 文本里 `@username` 命中 → `Mention`（无论 Agent 是否 proactive）；
/// - 单聊 → `Dm`；
/// - `proactive` → `Proactive`（默认回应所有接入的频道；接入 = 公开频道全员可见 /
///   私有频道在成员表里）。
///
/// 后台订阅无法唤醒时静默跳过；只有明确请求才回报离线或不可达。
/// 消息在此之前已经落库。
pub fn wake_agents(state: &AppState, channel: &Channel, trigger: &Message) {
    let targets = state.store.agents_to_wake(channel, trigger);
    wake_selected(state, channel, trigger, targets, false);
}

fn allowed_agent(state: &AppState, channel: &Channel, id: &str) -> bool {
    state.store.member(id).is_some_and(|agent| {
        agent.is_agent() && agent.workspace_id == channel.workspace_id
            && (channel.kind == ChannelKind::Public || channel.member_ids.contains(&agent.id))
            && state.store.check_post(&agent, channel).is_ok()
    })
}

fn wake_selected(state: &AppState, channel: &Channel, trigger: &Message, targets: Vec<(Id, bool)>, durable: bool) {
    let triggerer = trigger.sender_id.clone();
    if targets.is_empty() {
        return;
    }
    let is_dm = channel.kind == ChannelKind::Dm;

    for (agent_id, mentioned) in targets {
        // 不向会话外的 Agent 转交消息和历史。公开频道对全员可见，Agent 不必先被
        // 拉进成员表（`agents_to_wake` 对公开频道已经放开了候选范围）；被 @ 的
        // 那个 Agent 顺手加入频道成员——成员表是显式名单，「被点名」= 真的在这个频道里。
        let is_member = channel.member_ids.contains(&agent_id);
        if agent_id == trigger.sender_id || !allowed_agent(state, channel, &agent_id) {
            continue;
        }
        if channel.kind == ChannelKind::Public && mentioned && !is_member {
            let _ = state
                .store
                .add_channel_members(&channel.id, std::slice::from_ref(&agent_id));
        }
        let kind = if mentioned {
            TriggerKind::Mention
        } else if is_dm {
            TriggerKind::Dm
        } else {
            TriggerKind::Proactive
        };
        // 后台订阅不是用户发起的请求；单个订阅者不可用不能影响其余目标。
        let online = state.hub.agent_online(&agent_id);
        if kind == TriggerKind::Proactive
            && (!online || channel.encrypted || trigger.depth >= MAX_AGENT_DEPTH)
        {
            continue;
        }
        let agent_name = state
            .store
            .member(&agent_id)
            .map(|m| m.display_name.clone())
            .unwrap_or_else(|| agent_id.clone());

        // ① 加密频道
        if channel.encrypted {
            state.hub.send_to_member(
                &triggerer,
                &ServerFrame::error(
                    "encrypted_channel",
                    format!("{agent_name} 无法加入加密频道（服务端没有频道密钥）"),
                ),
            );
            continue;
        }

        // ② 深度限制（只有被 @ 才需要提示，proactive 静默跳过）
        if trigger.depth >= MAX_AGENT_DEPTH {
            if mentioned {
                state.hub.send_to_member(
                    &triggerer,
                    &ServerFrame::error(
                        "depth_exceeded",
                        format!(
                            "Agent 触发链已达上限（{MAX_AGENT_DEPTH} 层），{agent_name} 不会再被唤起"
                        ),
                    ),
                );
            }
            continue;
        }


        // ③ 离线
        if !online {
            state.hub.send_to_member(
                &triggerer,
                &ServerFrame::error(
                    "agent_offline",
                    format!("消息已保存。{agent_name} 当前离线，无法回复这条消息。"),
                ),
            );
            state.hub.send_to_member(
                &triggerer,
                &ServerFrame::AgentActivity {
                    member_id: agent_id,
                    active_tasks: 0,
                },
            );
            continue;
        }

        dispatch_task(state, channel, trigger, &agent_id, &agent_name, kind, durable);
    }
}

/// 人类消息写入前固定收件人。保留完整目标用于离线提示，仅将合格目标写入事务。
pub(crate) struct WakePlan {
    targets: Vec<(Id, bool)>,
    intents: Vec<Id>,
}

impl WakePlan {
    pub(crate) fn prepare(
        state: &AppState,
        channel: &Channel,
        member: &Member,
        mentions: &[Id],
        depth: i32,
    ) -> Self {
        let targets = state.store.wake_targets(channel, &member.id, mentions);
        // 固定原始收件人；重启时绝不因新订阅而扩大投递范围。
        let intents: Vec<_> = targets
            .iter()
            .filter(|(id, mentioned)| {
                !channel.encrypted
                    && depth < MAX_AGENT_DEPTH
                    && id != &member.id
                    && allowed_agent(state, channel, id)
                    && (*mentioned || channel.kind == ChannelKind::Dm || state.hub.agent_online(id))
            })
            .map(|(id, _)| id.clone())
            .collect();
        Self { targets, intents }
    }

    pub(crate) fn intents(&self) -> &[Id] {
        &self.intents
    }

    pub(crate) fn deliver(self, state: &AppState, channel: &Channel, message: &Message) {
        let Self { targets, intents } = self;
        wake_selected(state, channel, message, targets, true);
        // 离线或策略拒绝：一期语义为立即失败，并非离线排队。已认领的记录不受影响。
        for id in intents {
            if let Err(error) = state.store.discard_pending(&message.id, &id) {
                tracing::error!(%error, "关闭未投递意图失败");
            }
        }
    }
}

fn dispatch_task(
    state: &AppState,
    channel: &Channel,
    trigger: &Message,
    agent_id: &str,
    agent_name: &str,
    kind: TriggerKind,
    durable: bool,
) {
    let task_id = match state.store.begin_dispatch(&trigger.id, agent_id, durable) {
        Ok(Some(id)) => id,
        Ok(None) => return,
        Err(error) => {
            tracing::error!(%error, "持久化派发失败，禁止投递");
            return;
        }
    };
    let (history, thread, turn_index) = build_context(state, channel, trigger, agent_id);
    let instruction = build_instruction(state, channel, trigger, agent_name, kind, turn_index);
    let task = AgentTask {
        task_id: task_id.clone(),
        channel: channel.clone(),
        trigger: Trigger {
            kind,
            message: trigger.clone(),
            mentioned_by: Some(trigger.sender_id.clone()),
        },
        history,
        thread,
        turn_index,
        instruction,
    };

    if !state.hub.dispatch_task(TaskState {
        task_id: task_id.clone(),
        agent_id: agent_id.to_string(),
        channel_id: channel.id.clone(),
        trigger_message_id: trigger.id.clone(),
        notify_on_failure: (kind != TriggerKind::Proactive).then(|| trigger.sender_id.clone()),
        message_id: None,
        block_slots: Vec::new(),
    }, AgentOutbound::Task { task }) {
        if let Err(error) = state.store.set_task_status(&task_id, "failed") {
            tracing::error!(%error, %task_id, "记录派发失败时出错");
        }
        // 在线检查与投递之间仍可能断线或队列溢出。
        if kind != TriggerKind::Proactive {
            state.hub.send_to_member(
                &trigger.sender_id,
                &ServerFrame::error("agent_unreachable", format!("消息已保存，但暂时无法投递给 {agent_name}。")),
            );
        }
        return;
    }

    let active = state.hub.agent_active_tasks(agent_id);
    state.hub.broadcast(&ServerFrame::AgentActivity {
        member_id: agent_id.to_string(),
        active_tasks: active,
    });
    mark_presence(state, agent_id, Presence::Busy);
}

/// 组装给 Agent 的上下文：频道历史 + 线程 + 该 Agent 在本频道的轮次。
fn build_context(
    state: &AppState,
    channel: &Channel,
    trigger: &Message,
    agent_id: &str,
) -> (Vec<Message>, Vec<Message>, i32) {
    let (history, _) = state
        .store
        .channel_messages(&channel.id, None, TASK_HISTORY_LIMIT);

    // 线程：触发消息若在某个线程里，把它上面那串回复一起带上，
    // 这样 Agent 看到的是"完整的一段对话"而不是孤零零一句话。
    let thread = match &trigger.reply_to {
        Some(parent_id) => {
            let mut chain = state.store.replies_to(parent_id);
            if let Some(parent) = state.store.message(parent_id) {
                chain.insert(0, parent);
            }
            chain.retain(|m| m.channel_id == channel.id);
            chain.truncate(TASK_THREAD_LIMIT);
            chain
        }
        None => Vec::new(),
    };

    // 轮次：本频道里该 Agent 已经产出过多少条消息（含流式中的）
    let turn_index = history
        .iter()
        .filter(|m| m.sender_id == agent_id && m.state != MessageState::Deleted)
        .count() as i32;

    (history, thread, turn_index)
}

/// 给 Agent 的指令文本：明确回答"为什么被叫来、上下文是什么、要做什么"。
fn build_instruction(
    state: &AppState,
    channel: &Channel,
    trigger: &Message,
    agent_name: &str,
    kind: TriggerKind,
    turn_index: i32,
) -> String {
    let sender_name = state
        .store
        .member(&trigger.sender_id)
        .map(|m| display_of(&m))
        .unwrap_or_else(|| trigger.sender_id.clone());
    // 附件（图片 / 文件）属于消息内容：只给模型一串 URL 它看不出"有什么"，
    // 所以把清单写进指令正文——名称、类型、大小与下载地址（Agent 可用自己的
    // 令牌 GET 该地址；Core 实例还会把图片/文件本体交给模型，见模块侧）。
    let mut body = trigger.plain_text();
    let attachments = trigger.attachments_summary();
    if !attachments.is_empty() {
        if !body.trim().is_empty() {
            body.push_str("\n\n");
        }
        body.push_str("附件：\n");
        body.push_str(&attachments);
    }
    let reason = match kind {
        TriggerKind::Mention => format!(
            "{sender_name} 在频道「{}」里 @ 了你。",
            channel.name
        ),
        TriggerKind::Dm => format!("{sender_name} 在单聊里给你发了一条消息。"),
        TriggerKind::Proactive => format!("频道「{}」有新消息。", channel.name),
        TriggerKind::Manual => format!(
            "{sender_name} 手动请你处理频道「{}」的消息。",
            channel.name
        ),
    };
    let turn_note = if turn_index == 0 {
        String::new()
    } else {
        format!("\n这是你在该频道的第 {} 轮对话，请保持与前文一致的立场。", turn_index + 1)
    };
    let reply_note = match &trigger.reply_to {
        Some(parent) => format!("\n这条消息是对消息 {parent} 的回复（线程上下文已一并提供）。"),
        None => String::new(),
    };
    format!(
        "{reason}\n你是 {agent_name}。请针对下面的消息给出回复（可以直接回答，也可以先说明思路）：\n\n{body}{turn_note}{reply_note}"
    )
}

fn display_of(member: &Member) -> String {
    if member.kind == MemberKind::Agent {
        format!("{}（Agent）", member.display_name)
    } else {
        member.display_name.clone()
    }
}

// ─────────────────────────── 主动式旁听 ───────────────────────────

/// 给该频道里所有主动式 Agent 推一份 `Message` 通知（默认回应所有接入的频道）。
///
/// 与 `Task` 的区别：`Task` 要求响应，`Message` 只让旁听者维持完整上下文。
fn notify_proactive_agents(state: &AppState, message: &Message) {
    let targets = state.store.read_proactive_watchers(&message.channel_id);
    for agent_id in targets {
        if agent_id == message.sender_id {
            continue;
        }
        state
            .hub
            .send_to_agent(&agent_id, &AgentOutbound::Message {
                message: message.clone(),
            });
    }
}

// ─────────────────────────── 状态与权限 ───────────────────────────

pub fn mark_presence(state: &AppState, member_id: &str, presence: Presence) {
    let changed = state.store.set_presence(member_id, presence);
    if changed.is_some() {
        state.hub.broadcast(&ServerFrame::PresenceChanged {
            member_id: member_id.to_string(),
            presence,
        });
    }
}

/// 把工具调用块标记成"等待审批"，前端据此渲染审批按钮。
///
/// 线上路径由 `approval` 帧驱动（见 `ws_agent`），这个函数只剩测试在用，
/// 所以只在测试构建里编译——留着 `#[allow(dead_code)]` 会掩盖真正的死代码。
#[cfg(test)]
pub fn mark_tool_pending_approval(blocks: &mut [Block], call_id: &str, reason: &str) {
    for block in blocks.iter_mut() {
        if let Block::Tool {
            call_id: id,
            status,
            error,
            ..
        } = block
        {
            if id == call_id {
                *status = ToolStatus::Running;
                *error = Some(format!("等待审批：{reason}"));
            }
        }
    }
}

// ─────────────────────────── 事件外发 ───────────────────────────

/// 发布一个业务事件：写 Webhook 队列 + 触发离线推送。
///
/// 由 `main` 里的后台 worker 异步投递，这里只落库，保证请求路径不变慢。
pub fn publish_event(state: &AppState, event: &str, payload: serde_json::Value) {
    // 工作区级 Webhook 不是私聊或私有群成员。
    let Some(id) = payload.get("channel_id").and_then(|v| v.as_str()) else { return };
    let Some(channel) = state.store.channel(id) else { return };
    if channel.kind != ChannelKind::Public { return; }
    let workspace_id = channel.workspace_id;
    let hooks = state.store.webhooks_of(&workspace_id);
    for hook in hooks {
        if !hook.matches(event) {
            continue;
        }
        let envelope = serde_json::json!({
            "event": event,
            "workspace_id": workspace_id,
            "delivered_at": echoteam_domain::id::now_millis(),
            "data": payload,
        });
        let _ = state.store.enqueue_delivery(&hook.id, event, &envelope);
    }
}

#[cfg(test)]
mod tests {
    use echoteam_domain::{model::MessageMeta, store::NewMessage};
    #[test]
    fn recovery_waits_for_reconnect_and_rechecks_permissions() {
        use crate::{config::Config, hub::Hub};
        use echoteam_domain::{model::AgentProfile, Store, TokenAuthority};
        let config = Config::default();
        let auth = TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let state = AppState::new(Store::in_memory(), Hub::new(), auth, config, None);
        let store = &state.store;
        let (ws, owner, ch) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let mut agent =
            Member::new_agent("bot", "Bot", AgentProfile::new("helper")).in_workspace(&ws.id);
        store.add_member(&agent).unwrap();
        for _ in 0..2 {
            store
                .insert_with_dispatch(
                    &ws.id,
                    &ch.id,
                    &owner.id,
                    vec![Block::text("@bot")],
                    MessageState::Final,
                    NewMessage {
                        meta: MessageMeta {
                            mentions: vec![agent.id.clone()],
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    &[],
                    std::slice::from_ref(&agent.id),
                )
                .unwrap();
        }
        let pending = store.recover_tasks().unwrap();
        assert!(!recover_one(&state, &pending[0]).unwrap());
        let (_, _stop, mut inbox) = state.hub.register_agent(&agent.id, Default::default());
        assert!(recover_one(&state, &pending[0]).unwrap());
        assert!(recover_one(&state, &pending[0]).unwrap());
        assert!(
            matches!(inbox.try_recv(), Ok(AgentOutbound::Task { task }) if task.task_id == pending[0].task_id)
        );
        agent.disabled = true;
        store.update_member(&agent).unwrap();
        assert!(recover_one(&state, &pending[1]).unwrap());
        assert!(inbox.is_empty());
        assert!(store.recover_tasks().unwrap().is_empty());
    }
    use super::*;

    #[test]
    fn build_instruction_lists_attachments() {
        use crate::{config::Config, hub::Hub};
        use echoteam_domain::model::MessageState;
        use echoteam_domain::{Store, TokenAuthority};
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().into(),
            ..Default::default()
        };
        let auth = TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let state = AppState::new(Store::in_memory(), Hub::new(), auth, config, None);
        let store = &state.store;
        let (ws, owner, general) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let msg = store
            .insert_message(
                &ws.id,
                &general.id,
                &owner.id,
                vec![
                    Block::text("@alice 看看这个"),
                    Block::Attachment {
                        name: "photo.png".into(),
                        url: "/api/attachments/att_1/photo.png".into(),
                        mime: "image/png".into(),
                        size: 2048,
                    },
                    Block::Attachment {
                        name: "报告.pdf".into(),
                        url: "/api/attachments/att_2/report.pdf".into(),
                        mime: "application/pdf".into(),
                        size: 3 * 1024 * 1024,
                    },
                ],
                MessageState::Final,
                echoteam_domain::store::NewMessage::default(),
            )
            .unwrap();
        let text = build_instruction(&state, &general, &msg, "Alice", TriggerKind::Mention, 0);
        assert!(text.contains("@alice 看看这个"), "{text}");
        assert!(
            text.contains("- 图片 photo.png（image/png，2.0 KB）：/api/attachments/att_1/photo.png"),
            "{text}"
        );
        assert!(
            text.contains("- 文件 报告.pdf（application/pdf，3.0 MB）：/api/attachments/att_2/report.pdf"),
            "{text}"
        );
        // 只有附件、没有正文：仍然要列出附件（否则指令是空的）
        let only = store
            .insert_message(
                &ws.id,
                &general.id,
                &owner.id,
                vec![Block::Attachment {
                    name: "a.bin".into(),
                    url: "/api/attachments/att_3/a.bin".into(),
                    mime: "application/octet-stream".into(),
                    size: 9,
                }],
                MessageState::Final,
                echoteam_domain::store::NewMessage::default(),
            )
            .unwrap();
        let text = build_instruction(&state, &general, &only, "Alice", TriggerKind::Mention, 0);
        assert!(text.contains("- 文件 a.bin（application/octet-stream，9 B）"), "{text}");
        // 没有附件的消息不出现空的「附件：」段
        let plain = store
            .insert_message(
                &ws.id,
                &general.id,
                &owner.id,
                vec![Block::text("hi")],
                MessageState::Final,
                echoteam_domain::store::NewMessage::default(),
            )
            .unwrap();
        let text = build_instruction(&state, &general, &plain, "Alice", TriggerKind::Mention, 0);
        assert!(!text.contains("附件："), "{text}");
    }

    #[test]
    fn offline_subscriptions_do_not_mask_direct_requests() {
        use crate::{config::Config, hub::Hub};
        use echoteam_domain::{Store, TokenAuthority};
        use echoteam_domain::model::{AgentProfile, Member, MessageMeta, MessageState};
        use echoteam_domain::store::NewMessage;
        let dir = tempfile::tempdir().unwrap();
        let config = Config { data_dir: dir.path().into(), ..Default::default() };
        let auth = TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let state = AppState::new(Store::in_memory(), Hub::new(), auth, config, None);
        let store = &state.store;
        let (ws, owner, general) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let mut profile = AgentProfile::new("watcher");
        profile.capabilities.proactive = true;
        let watcher = Member::new_agent("watch", "Watcher", profile).in_workspace(&ws.id);
        let alice = Member::new_agent("alice", "Alice", AgentProfile::new("helper")).in_workspace(&ws.id);
        store.add_member(&watcher).unwrap();
        store.add_member(&alice).unwrap();
        let room = store.channel(&general.id).unwrap();
        let dm = store.create_channel(&ws.id, "dm", ChannelKind::Dm,
            vec![owner.id.clone(), watcher.id.clone()]).unwrap();
        let (_, _, mut frames) = state.hub.register_client(&owner.id);
        let send = |ch: &Channel, text: &str| {
            let blocks = vec![Block::text(text)];
            let mentions = store.resolve_mentions(&ws.id, &blocks);
            let msg = store.insert_message(&ws.id, &ch.id, &owner.id, blocks, MessageState::Final,
                NewMessage { meta: MessageMeta { mentions, ..Default::default() }, ..Default::default() }).unwrap();
            wake_agents(&state, ch, &msg);
            msg
        };
        let plain = send(&room, "hello");
        assert!(frames.is_empty());
        for (ch, text) in [(&room, "@watch hello"), (&dm, "hello")] {
            send(ch, text);
            assert!(matches!(frames.try_recv(), Ok(ServerFrame::Error { code, .. }) if code == "agent_offline"));
            assert!(matches!(frames.try_recv(), Ok(ServerFrame::AgentActivity { .. })));
        }
        dispatch_task(&state, &room, &plain, &watcher.id, "Watcher", TriggerKind::Proactive, false);
        assert!(frames.is_empty());
        assert_eq!(state.hub.stats().tasks, 0);
        let (_, _stop, mut inbox) = state.hub.register_agent(&alice.id, Default::default());
        send(&room, "@alice hello");
        assert!(matches!(inbox.try_recv(), Ok(AgentOutbound::Task { task }) if task.trigger.kind == TriggerKind::Mention));
        while let Ok(frame) = frames.try_recv() { assert!(!matches!(frame, ServerFrame::Error { .. })); }
        let (_, _stop, mut watch) = state.hub.register_agent(&watcher.id, Default::default());
        send(&room, "hello");
        assert!(matches!(watch.try_recv(), Ok(AgentOutbound::Task { task }) if task.trigger.kind == TriggerKind::Proactive));
    }

    #[test]
    fn grant_only_unread_reaches_both_devices_until_revoked() {
        use crate::{config::Config, hub::Hub};
        use echoteam_domain::{Store, TokenAuthority};
        use echoteam_domain::model::{ChannelKind, ChannelPermission, GrantSubject, Member, MessageState};
        let dir = tempfile::tempdir().unwrap();
        let config = Config { data_dir: dir.path().into(), ..Default::default() };
        let auth = TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let state = AppState::new(Store::open(None).unwrap(), Hub::new(), auth, config, None);
        let store = &state.store;
        let ws = store.create_workspace("one", "owner").unwrap().id;
        let other = store.create_workspace("two", "other").unwrap().id;
        let owner = Member::new_human("owner", "Owner").in_workspace(&ws);
        let bob = Member::new_human("bob", "Bob").in_workspace(&ws);
        let outsider = Member::new_human("outside", "Outside").in_workspace(&other);
        for member in [&owner, &bob, &outsider] { store.add_member(member).unwrap(); }
        let id = store.create_channel(&ws, "secret", ChannelKind::Private, vec![owner.id.clone()]).unwrap().id;
        store.insert_message(&ws, &id, &owner.id, vec![Block::text("hello")], MessageState::Final,
            echoteam_domain::store::NewMessage::default()).unwrap();
        let (_, _, mut a) = state.hub.register_client(&bob.id);
        let (_, _, mut b) = state.hub.register_client(&bob.id);
        let (_, _, foreign) = state.hub.register_client(&outsider.id);
        store.add_channel_grant(&id, GrantSubject::Member, &bob.id, ChannelPermission::Read).unwrap();
        push_unread_summary(&state, &id);
        for rx in [&mut a, &mut b] {
            assert!(matches!(rx.try_recv(), Ok(ServerFrame::UnreadSummary { counts })
                if counts.iter().any(|c| c.channel_id == id && c.count == 1)));
        }
        store.remove_channel_grant(&id, GrantSubject::Member, &bob.id, ChannelPermission::Read).unwrap();
        push_unread_summary(&state, &id);
        assert!(a.is_empty() && b.is_empty());
        let public = store.create_channel(&ws, "public", ChannelKind::Public, vec![owner.id]).unwrap();
        push_unread_summary(&state, &public.id);
        assert!(!a.is_empty() && foreign.is_empty());
    }

    #[test]
    fn pending_approval_marks_only_target_tool() {
        let mut blocks = vec![
            Block::Tool {
                call_id: "c1".into(),
                name: "shell".into(),
                input: "rm x".into(),
                output: None,
                status: ToolStatus::Running,
                error: None,
            },
            Block::Tool {
                call_id: "c2".into(),
                name: "echo".into(),
                input: "hi".into(),
                output: None,
                status: ToolStatus::Running,
                error: None,
            },
        ];
        mark_tool_pending_approval(&mut blocks, "c1", "需要人工确认");
        match &blocks[0] {
            Block::Tool { error, .. } => {
                assert!(error.as_deref().unwrap().contains("等待审批"))
            }
            _ => panic!(),
        }
        match &blocks[1] {
            Block::Tool { error, .. } => assert!(error.is_none()),
            _ => panic!(),
        }
    }
}
