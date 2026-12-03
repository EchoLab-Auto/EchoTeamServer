//! 消息发布后的统一收尾：广播给频道成员 + 按规则唤醒 Agent。
//!
//! 这是"Agent 接入"真正落地的地方——人类发一条消息之后，服务端要回答三个
//! 问题：谁看得见（可见性）、谁会响应（唤醒规则）、响应需要什么上下文
//! （历史 + 指令）。三个答案都在这里产生，WS 层与 HTTP 层共用同一份。

use echoteam_domain::id::mint;
use echoteam_domain::model::{Block, Channel, ChannelKind, Id, Message, Presence};
use echoteam_domain::protocol::{AgentOutbound, AgentTask, ServerFrame, Trigger, TriggerKind};

use crate::hub::TaskState;
use crate::state::AppState;

/// 派发时附带给 Agent 的历史条数上限。
pub const TASK_HISTORY_LIMIT: usize = 40;

/// 把一条新消息广播给该频道的成员，并通知旁听的主动式 Agent。
pub fn announce_message(state: &AppState, message: &Message) {
    let members = channel_members(state, &message.channel_id);
    state.hub.send_to_members(
        &members,
        &ServerFrame::MessageCreated {
            message: message.clone(),
        },
    );
    notify_proactive_agents(state, message);
}

/// 给订阅了该频道的主动式 Agent 推一份 `Message` 通知。
///
/// 与 `wake_agents` 的 `Task` 是两种东西：`Task` 要求响应，`Message` 只是
/// 让旁听的 Agent 维持完整的频道上下文（它们可能在下一次被 @ 时需要历史）。
fn notify_proactive_agents(state: &AppState, message: &Message) {
    let targets = state.store.read(|doc| {
        let Some(ch) = doc.channel(&message.channel_id) else {
            return Vec::new();
        };
        doc.proactive_watchers(ch)
    });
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

/// 把一条消息的整份新状态广播出去（编辑、工具状态变化）。
pub fn announce_update(state: &AppState, message: &Message) {
    let members = channel_members(state, &message.channel_id);
    state.hub.send_to_members(
        &members,
        &ServerFrame::MessageUpdated {
            message: message.clone(),
        },
    );
}

/// 流式增量广播。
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
}

/// 消息状态变化广播。
pub fn announce_state(state: &AppState, channel_id: &str, message_id: &str, state_: echoteam_domain::model::MessageState) {
    let members = channel_members(state, channel_id);
    state.hub.send_to_members(
        &members,
        &ServerFrame::MessageStateChanged {
            channel_id: channel_id.to_string(),
            message_id: message_id.to_string(),
            state: state_,
        },
    );
}

fn channel_members(state: &AppState, channel_id: &str) -> Vec<Id> {
    state
        .store
        .read(|doc| {
            doc.channel(channel_id)
                .map(|c| c.member_ids.clone())
                .unwrap_or_default()
        })
}

/// 触发消息之后，按规则唤醒 Agent。
///
/// 规则（与 `Document::agents_to_wake` 配套）：
/// - 文本里 `@username` 命中 → `Mention`（无论 Agent 是否有 proactive 能力）；
/// - 单聊频道 → 对方若是 Agent 则 `Dm`；
/// - `proactive` 能力的 Agent 且（无订阅限制或订阅了该频道）→ `Proactive`。
///
/// 离线的 Agent 不会静默吞掉消息：给触发者回一条错误帧，让 UI 能提示。
pub fn wake_agents(state: &AppState, channel: &Channel, trigger: &Message) {
    let triggerer = trigger.sender_id.clone();
    let targets = state.store.read(|doc| doc.agents_to_wake(channel, trigger));
    let is_dm = channel.kind == ChannelKind::Dm;

    for (agent_id, mentioned) in targets {
        // Agent 自己发的消息不触发（防自激循环）
        if agent_id == trigger.sender_id {
            continue;
        }
        let kind = if mentioned {
            TriggerKind::Mention
        } else if is_dm {
            TriggerKind::Dm
        } else {
            TriggerKind::Proactive
        };

        let agent_name = state
            .store
            .read(|doc| doc.member(&agent_id).map(|m| m.display_name.clone()))
            .unwrap_or_else(|| agent_id.clone());

        if !state.hub.agent_online(&agent_id) {
            state.hub.send_to_member(
                &triggerer,
                &ServerFrame::error(
                    "agent_offline",
                    format!("{agent_name} 当前不在线，消息已保存但不会得到回复"),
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

        let task_id = mint("tsk");
        let history = state
            .store
            .read(|doc| doc.channel_messages(&channel.id, None, TASK_HISTORY_LIMIT).0);
        let instruction = build_instruction(state, channel, trigger, &agent_id, kind);
        let task = AgentTask {
            task_id: task_id.clone(),
            channel: channel.clone(),
            trigger: Trigger {
                kind,
                message: trigger.clone(),
                mentioned_by: Some(triggerer.clone()),
            },
            history,
            instruction,
        };

        state.hub.track_task(TaskState {
            task_id: task_id.clone(),
            agent_id: agent_id.clone(),
            channel_id: channel.id.clone(),
            trigger_message_id: trigger.id.clone(),
            message_id: None,
        });

        if !state
            .hub
            .send_to_agent(&agent_id, &AgentOutbound::Task { task })
        {
            state.hub.finish_task(&task_id);
            state.hub.send_to_member(
                &triggerer,
                &ServerFrame::error("agent_unreachable", format!("{agent_name} 的连接已断开")),
            );
            continue;
        }

        // 忙碌度广播：客户端据此渲染"思考中"
        let active = state.hub.agent_active_tasks(&agent_id);
        state.hub.broadcast(&ServerFrame::AgentActivity {
            member_id: agent_id.clone(),
            active_tasks: active,
        });
        mark_presence(state, &agent_id, Presence::Busy);
    }
}

/// 给 Agent 的指令文本：明确告诉它"为什么被叫来、要回什么"。
fn build_instruction(
    state: &AppState,
    channel: &Channel,
    trigger: &Message,
    agent_id: &str,
    kind: TriggerKind,
) -> String {
    let agent_name = state
        .store
        .read(|doc| doc.member(agent_id).map(|m| m.display_name.clone()))
        .unwrap_or_else(|| "agent".to_string());
    let sender_name = state
        .store
        .read(|doc| {
            doc.member(&trigger.sender_id)
                .map(|m| m.display_name.clone())
        })
        .unwrap_or_else(|| trigger.sender_id.clone());
    let body = trigger.plain_text();
    let reason = match kind {
        TriggerKind::Mention => format!("{sender_name} 在频道「{}」里 @ 了你。", channel.name),
        TriggerKind::Dm => format!("{sender_name} 在单聊里给你发了一条消息。"),
        TriggerKind::Proactive => format!("频道「{}」有新消息。", channel.name),
        TriggerKind::Manual => format!("{sender_name} 手动请你处理频道「{}」的消息。", channel.name),
    };
    format!(
        "{reason}\n你是 {agent_name}。请针对下面的消息给出回复（可以直接回答，也可以先说明思路）：\n\n{body}"
    )
}

/// 更新在线状态并广播（只在真正变化时广播）。
pub fn mark_presence(state: &AppState, member_id: &str, presence: Presence) {
    let changed = state
        .store
        .mutate_volatile(|doc| doc.set_presence(member_id, presence));
    if changed.is_some() {
        state.hub.broadcast(&ServerFrame::PresenceChanged {
            member_id: member_id.to_string(),
            presence,
        });
    }
}

/// 校验成员能否在频道发言（公开频道人人可发；私有/DM 必须是成员）。
pub fn can_post(state: &AppState, member_id: &str, channel_id: &str) -> bool {
    state.store.read(|doc| {
        let Some(ch) = doc.channel(channel_id) else {
            return false;
        };
        if doc.member(member_id).is_none() {
            return false;
        }
        match ch.kind {
            ChannelKind::Public => true,
            // 私有频道与单聊只对成员开放（频道成员关系是唯一判据，频道内不再细分）
            ChannelKind::Private | ChannelKind::Dm => ch.has_member(member_id),
        }
    })
}

/// 把纯文本转成一个 text 块（HTTP/WS 的便利路径共用）。
pub fn blocks_from_input(blocks: Vec<Block>, text: Option<String>) -> Vec<Block> {
    let mut blocks = blocks;
    if blocks.is_empty() {
        if let Some(t) = text {
            if !t.trim().is_empty() {
                blocks.push(Block::text(t));
            }
        }
    }
    blocks
}
