//! 通话信令（M4）。
//!
//! ## 服务端只做三件事
//!
//! 1. 记录"某频道有一通电话正在进行"（同一频道同时只允许一个）；
//! 2. 把 SDP offer/answer 与 ICE candidate **原样转发**给同频道的其他人；
//! 3. 兜底清理（`ringing` 太久没人接 → `ended`）。
//!
//! 它**不解析** WebRTC 负载、不终止媒体流、不做混流。这是刻意的最小化：
//! 任何对 SDP 的理解都会让协议跟 WebRTC 版本绑死，而信令本身只是搬运。
//!
//! ## 媒体路径
//!
//! 媒体是 P2P（或经 TURN）。服务端不转发音频视频——那需要 SFU，是另一个量级
//! 的工程。同机/同局域网可直接连；跨 NAT 需要部署 TURN（`turn:` URL 由客户端
//! 配置，服务端不管）。
//!
//! ## 已知取舍
//!
//! - 只支持 1:1 与"多人各自 P2P"的简易模式（每人向其他人各发一路 offer）。
//!   频道超过 ~4 人时上行带宽会顶不住，那时该上 SFU。
//! - `participants` 存在内存（`AppState` 之外的通话表里只有 initiator），
//!   谁应答了由 Hub 侧记录，重启会丢——通话本来就是短生命周期，可接受。

use std::sync::RwLock;

use echoteam_domain::id::{mint, now_millis};
use echoteam_domain::model::{Channel, ChannelKind};
use echoteam_domain::protocol::{CallView, ServerFrame};
use echoteam_domain::store::CallRecord;

use crate::permissions;
use crate::state::AppState;

/// `ringing` 状态的最长存活时间：没人接就自动结束，避免"永远响着"。
pub const RING_TIMEOUT_MS: i64 = 60_000;

/// 进程内的参与者表：`call_id -> 已应答的成员`。
///
/// 不落库的原因见模块注释：通话是短生命周期状态，重启后残留的
/// `ringing` 记录应该被清掉而不是被"恢复"。
pub fn participants() -> &'static RwLock<std::collections::HashMap<String, Vec<String>>> {
    use std::sync::OnceLock;
    static TABLE: OnceLock<RwLock<std::collections::HashMap<String, Vec<String>>>> = OnceLock::new();
    TABLE.get_or_init(|| RwLock::new(std::collections::HashMap::new()))
}

fn with_participants<R>(call_id: &str, f: impl FnOnce(&mut Vec<String>) -> R) -> R {
    let mut map = participants().write().unwrap_or_else(|e| e.into_inner());
    let entry = map.entry(call_id.to_string()).or_default();
    f(entry)
}

fn participants_of(call_id: &str) -> Vec<String> {
    let map = participants().read().unwrap_or_else(|e| e.into_inner());
    map.get(call_id).cloned().unwrap_or_default()
}

fn view(record: &CallRecord) -> CallView {
    CallView {
        id: record.id.clone(),
        channel_id: record.channel_id.clone(),
        initiator_id: record.initiator_id.clone(),
        kind: record.kind.clone(),
        state: record.state.clone(),
        started_at: record.started_at,
        ended_at: record.ended_at,
        participants: participants_of(&record.id),
    }
}

/// 广播通话状态给频道成员。
fn broadcast_state(state: &AppState, record: &CallRecord) {
    let members = crate::dispatch::channel_members(state, &record.channel_id);
    state
        .hub
        .send_to_members(&members, &ServerFrame::CallState { call: view(record) });
}

fn validate_kind(kind: &str) -> Result<(), String> {
    match kind {
        "audio" | "video" => Ok(()),
        _ => Err("kind 必须是 audio 或 video".into()),
    }
}

/// 发起通话。
pub fn start(state: &AppState, caller: &echoteam_domain::model::Member, channel: &Channel, kind: &str)
    -> Result<CallRecord, String>
{
    validate_kind(kind)?;
    if let Some(existing) = state.store.active_call_of_channel(&channel.id) {
        return Err(format!("该频道已有一通进行中的通话（{}）", existing.id));
    }
    // 1:1 之外的多人通话要求发起人是频道成员（已由调用方校验），
    // 这里额外拦"只有自己一个人"的情况——那是测试而不是通话。
    if channel.member_ids.len() < 2 {
        return Err("频道里只有你一个人".to_string());
    }
    let record = CallRecord {
        id: mint("call"),
        workspace_id: channel.workspace_id.clone(),
        channel_id: channel.id.clone(),
        initiator_id: caller.id.clone(),
        kind: kind.to_string(),
        state: "ringing".to_string(),
        started_at: now_millis(),
        ended_at: None,
    };
    state.store.insert_call(&record).map_err(|e| e.to_string())?;
    with_participants(&record.id, |list| list.push(caller.id.clone()));
    broadcast_state(state, &record);
    Ok(record)
}

/// 应答通话。
pub fn accept(state: &AppState, member_id: &str, call_id: &str) -> Result<CallRecord, String> {
    let record = state
        .store
        .call(call_id)
        .ok_or_else(|| "通话不存在".to_string())?;
    if record.state == "ended" {
        return Err("通话已结束".to_string());
    }
    let channel = state
        .store
        .channel(&record.channel_id)
        .ok_or_else(|| "频道不存在".to_string())?;
    let member = state
        .store
        .member(member_id)
        .ok_or_else(|| "成员不存在".to_string())?;
    permissions::allow_read_channel(state, &member, &channel).map_err(|d| d.message)?;

    with_participants(call_id, |list| {
        if !list.iter().any(|m| m == member_id) {
            list.push(member_id.to_string());
        }
    });
    // 第二个人进来才算 active
    let now_active = participants_of(call_id).len() >= 2;
    if now_active && record.state == "ringing" {
        state.store.set_call_state(call_id, "active", None);
    }
    let fresh = state
        .store
        .call(call_id)
        .ok_or_else(|| "通话不存在".to_string())?;
    broadcast_state(state, &fresh);
    Ok(fresh)
}

/// 转发一条信令给频道内其他人。
///
/// 返回接收者数量，0 表示没人在线（调用方可以据此提示"对方不在"）。
pub fn relay(
    state: &AppState,
    from: &str,
    call_id: &str,
    payload: serde_json::Value,
) -> Result<usize, String> {
    let record = state
        .store
        .call(call_id)
        .ok_or_else(|| "通话不存在".to_string())?;
    if record.state == "ended" {
        return Err("通话已结束".to_string());
    }
    let members = state.store.channel_member_ids(&record.channel_id);
    let targets: Vec<String> = members.into_iter().filter(|m| m != from).collect();
    if targets.is_empty() {
        return Ok(0);
    }
    state.hub.send_to_members(
        &targets,
        &ServerFrame::CallSignal {
            call_id: call_id.to_string(),
            from: from.to_string(),
            payload,
        },
    );
    Ok(targets.len())
}

/// 结束通话（发起人或频道管理员可以结束；参与者离开时若人数归零也结束）。
pub fn end(state: &AppState, member_id: &str, call_id: &str) -> Result<CallRecord, String> {
    let record = state
        .store
        .call(call_id)
        .ok_or_else(|| "通话不存在".to_string())?;
    if record.state == "ended" {
        return Ok(record);
    }
    let member = state
        .store
        .member(member_id)
        .ok_or_else(|| "成员不存在".to_string())?;
    let channel = state
        .store
        .channel(&record.channel_id)
        .ok_or_else(|| "频道不存在".to_string())?;
    let is_member = channel.member_ids.iter().any(|m| m == member_id);
    let can_read_public = channel.kind == ChannelKind::Public;
    if !is_member && !can_read_public && record.initiator_id != member_id && !member.role.is_manager()
    {
        return Err("无权结束该通话".to_string());
    }

    // 从参与者里移除；还有人就不结束（"我挂了但别人继续聊"）
    let remaining = with_participants(call_id, |list| {
        list.retain(|m| m != member_id);
        list.clone()
    });
    if !remaining.is_empty() && record.initiator_id != member_id {
        let fresh = state.store.call(call_id).unwrap_or(record);
        broadcast_state(state, &fresh);
        return Ok(fresh);
    }
    state
        .store
        .set_call_state(call_id, "ended", Some(now_millis()));
    let fresh = state
        .store
        .call(call_id)
        .ok_or_else(|| "通话不存在".to_string())?;
    broadcast_state(state, &fresh);
    Ok(fresh)
}

/// 兜底：把响了太久的通话结束掉。
pub fn spawn_call_reaper(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(15));
        loop {
            ticker.tick().await;
            let now = now_millis();
            for ws in state.store.workspaces() {
                for channel in state.store.all_channels(&ws.id) {
                    if let Some(call) = state.store.active_call_of_channel(&channel.id) {
                        if call.state == "ringing" && now - call.started_at > RING_TIMEOUT_MS {
                            state
                                .store
                                .set_call_state(&call.id, "ended", Some(now));
                            if let Some(fresh) = state.store.call(&call.id) {
                                broadcast_state(&state, &fresh);
                            }
                            with_participants(&call.id, |list| list.clear());
                            tracing::info!(call = %call.id, "通话超时未接听，已结束");
                        }
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_unknown_kind() {
        for kind in ["screen", "", "Audio", "video "] {
            assert!(validate_kind(kind).is_err(), "{kind:?}");
        }
        for kind in ["audio", "video"] { assert_eq!(validate_kind(kind), Ok(())); }
    }

    #[test]
    fn participants_table_is_per_call() {
        with_participants("call_a", |l| l.push("u1".into()));
        with_participants("call_b", |l| l.push("u2".into()));
        assert_eq!(participants_of("call_a"), vec!["u1"]);
        assert_eq!(participants_of("call_b"), vec!["u2"]);
        with_participants("call_a", |l| l.clear());
        assert!(participants_of("call_a").is_empty());
    }
}
