//! 工具清单。
//!
//! # 为什么工具表是静态的、且不碰网络
//!
//! 宿主的模块握手总超时是 5 秒（框架 `agent-module-host` 里写死）。如果
//! `tools/list` 需要"等 Team 连上并拉到频道列表"才能回答，那么服务端没起、
//! 或网络卡顿的 5 秒里整个模块就会被判超时——连带所有工具消失，包括本来
//! 可以用于诊断的 `team_whoami`。
//!
//! 所以这里只声明**能做什么**；"现在能不能做"由调用时的连接状态回答。
//! 这与 `agent-module-mcp` 的取舍一致（它也是为了绕开同一个 5 秒上限才做
//! 工具表缓存）。

use std::sync::Arc;

use rmcp::model::{JsonObject, Tool};
use serde_json::json;

/// 六个工具：读身份、读目录、读消息、发消息、等事件。
pub fn all() -> Vec<Tool> {
    vec![
        Tool::new(
            "team_whoami",
            "我是谁：返回当前 Agent 账号在 EchoTeam 里的身份（id / 用户名 / 显示名）、\
             所属工作区、以及它能看到哪些频道。连不上时会说明连接状态，\
             是排查「工具都在但都不动」的第一个该调的工具。",
            schema(json!({ "type": "object", "properties": {}, "additionalProperties": false })),
        ),
        Tool::new(
            "team_list_channels",
            "列出当前 Agent 账号可见的频道（id / 名称 / 类型 / 成员数 / 最后活跃时间）。\
             拿到的 id 用于 team_read_messages 和 team_send_message。",
            schema(json!({ "type": "object", "properties": {}, "additionalProperties": false })),
        ),
        Tool::new(
            "team_list_members",
            "列出成员（id / 用户名 / 显示名 / 是人还是 Agent / 在线状态 / 角色）。\
             `channel_id` 省略时列整个工作区的成员。想知道「该 @ 谁」时用它。",
            schema(json!({
                "type": "object",
                "properties": {
                    "channel_id": {
                        "type": "string",
                        "description": "只看这个频道的成员；省略则列工作区全部成员"
                    }
                },
                "additionalProperties": false
            })),
        ),
        Tool::new(
            "team_read_messages",
            "读频道里的历史消息（升序返回，纯文本）。默认取最新 30 条；\
             想看更早的，把返回里的 next_before_seq 作为 before_seq 再调一次。",
            schema(json!({
                "type": "object",
                "properties": {
                    "channel_id": {
                        "type": "string",
                        "description": "频道 id（用 team_list_channels 查）"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "取多少条，1..=500，默认 30",
                        "minimum": 1,
                        "maximum": 500
                    },
                    "before_seq": {
                        "type": "integer",
                        "description": "取 seq 更早的一页；省略 = 最新若干条",
                        "minimum": 0
                    }
                },
                "required": ["channel_id"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            "team_send_message",
            "以当前 Agent 账号的身份往频道里发一条文本消息。\
             服务端不会对成功回执（只在失败时回错误），所以返回成功只代表\
             「已交给连接」，不代表「已落库」。要回复某条消息，把它的 id 放进 reply_to。",
            schema(json!({
                "type": "object",
                "properties": {
                    "channel_id": {
                        "type": "string",
                        "description": "目标频道 id"
                    },
                    "text": {
                        "type": "string",
                        "description": "消息正文（纯文本）"
                    },
                    "reply_to": {
                        "type": "string",
                        "description": "可选：要回复的那条消息 id"
                    }
                },
                "required": ["channel_id", "text"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            "team_wait_events",
            "等待 Team 里发生的事（有人 @ 我、单聊消息、我订阅的频道有新消息、\
             任务被取消、审批结果）。最多等 timeout_secs 秒；没等到返回空，\
             这不是错误。返回的 kind = \"task\" 时，task.channel / task.trigger / \
             task.history 就是这一轮该处理的上下文。",
            schema(json!({
                "type": "object",
                "properties": {
                    "timeout_secs": {
                        "type": "integer",
                        "description": "最多等多久，1..=120，默认 30",
                        "minimum": 1,
                        "maximum": 120
                    }
                },
                "additionalProperties": false
            })),
        ),
    ]
}

/// `json!` 的对象 → rmcp 要的 `Arc<JsonObject>`。
///
/// `json!` 在编译期就决定了形状是对象，所以这里的回退分支只是为了让返回类型
/// 成立，运行期不会走到。
fn schema(value: serde_json::Value) -> Arc<JsonObject> {
    Arc::new(value.as_object().cloned().unwrap_or_default())
}
