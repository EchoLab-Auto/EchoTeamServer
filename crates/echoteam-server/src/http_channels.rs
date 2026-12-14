//! 频道与消息端点（含未读、搜索、编辑、撤回）。
//!
//! 这一组的每个 handler 都要过两道门：**工作区归属**（`ensure_workspace`）
//! 与**频道可见性**（`allow_read_channel` / `allow_post_channel`）。M0 曾只在
//! 列表接口过滤、单条接口漏判，导致知道 id 就能读到私有频道——这里把两道门
//! 收进 `channel_for_read` / `channel_for_post` 两个函数，不给漏判留位置。

use axum::extract::{Path, Query, State};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use echoteam_domain::model::{Block, Channel, ChannelKind, MemberKind, Message, MessageState};
use echoteam_domain::protocol::{
    ChannelGrantView, MessagesResponse, PostMessageRequest, ServerFrame,
};
use echoteam_domain::store::NewMessage;
use serde::{Deserialize, Serialize};

use crate::dispatch;
use crate::http::{
    channel_for_read, non_empty, path_param, require, unread_view, ApiFailure, Authed,
};
use crate::permissions::{self, Capability};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/channels", get(list_channels).post(create_channel))
        .route("/api/channels/{id}", patch(update_channel).delete(remove_channel))
        .route("/api/channels/{id}/members", post(add_channel_members))
        .route("/api/channels/{id}/sync-team", post(sync_team))
        .route(
            "/api/channels/{id}/grants",
            get(list_grants).post(add_grant).delete(remove_grant),
        )
        .route(
            "/api/channels/{id}/members/{member_id}",
            delete(remove_channel_member),
        )
        .route(
            "/api/channels/{id}/messages",
            get(list_messages).post(post_message),
        )
        .route("/api/channels/{id}/unread", get(channel_unread))
        .route("/api/unread", get(all_unread))
        .route("/api/messages/{id}", patch(edit_message).delete(recall_message))
        .route("/api/messages/{id}/replies", get(list_replies))
        .route("/api/search", get(search))
}

/// 取频道并校验发言权限。
fn channel_for_post(
    state: &AppState,
    member: &echoteam_domain::model::Member,
    channel_id: &str,
) -> Result<Channel, ApiFailure> {
    let channel = channel_for_read(state, member, channel_id)?;
    permissions::allow_post_channel(state, member, &channel)?;
    Ok(channel)
}

// ─────────────────────────── 频道 ───────────────────────────

async fn list_channels(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Json<Vec<Channel>> {
    Json(state.store.visible_channels(&member.workspace_id, &member.id))
}

#[derive(Deserialize)]
struct CreateChannelRequest {
    name: String,
    #[serde(default)]
    topic: String,
    #[serde(default = "default_kind")]
    kind: ChannelKind,
    #[serde(default)]
    member_ids: Vec<String>,
    /// 加密频道（M4）：创建者随后用客户端生成的频道密钥上传信封。
    #[serde(default)]
    encrypted: bool,
}

fn default_kind() -> ChannelKind {
    ChannelKind::Public
}

async fn create_channel(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<CreateChannelRequest>,
) -> Result<Json<Channel>, ApiFailure> {
    // 单聊不需要"建频道"权限（人人可私聊），其余需要 CreateChannel
    if req.kind != ChannelKind::Dm {
        require(&state, &member, Capability::CreateChannel)?;
    }

    let mut member_ids = req.member_ids.clone();
    if !member_ids.contains(&member.id) {
        member_ids.push(member.id.clone());
    }
    // 成员必须同属一个工作区
    for id in &member_ids {
        let Some(m) = state.store.member(&id) else {
            return Err(ApiFailure::bad_request(format!("成员 {id} 不存在")));
        };
        if m.workspace_id != member.workspace_id {
            return Err(ApiFailure::bad_request("不能邀请其他工作区的成员"));
        }
    }

    // 单聊去重
    if req.kind == ChannelKind::Dm {
        if member_ids.len() != 2 {
            return Err(ApiFailure::bad_request("单聊必须恰好两位成员"));
        }
        let other = member_ids
            .iter()
            .find(|id| **id != member.id)
            .cloned()
            .unwrap_or_default();
        if let Some(existing) = state.store.find_dm(&member.workspace_id, &member.id, &other) {
            return Ok(Json(existing));
        }
    }

    if req.encrypted {
        // Agent 不能进加密频道：它拿不到频道密钥
        for id in &member_ids {
            if let Some(m) = state.store.member(id) {
                if m.kind == MemberKind::Agent {
                    return Err(ApiFailure::bad_request(
                        "Agent 不能加入加密频道（服务端没有频道密钥，Agent 无法解读内容）",
                    ));
                }
            }
        }
        if req.kind == ChannelKind::Public {
            return Err(ApiFailure::bad_request(
                "加密频道必须是私有或单聊：公开频道的成员随时变化，密钥无法有效分发",
            ));
        }
    }

    let display_name = if req.kind == ChannelKind::Dm {
        let other = member_ids
            .iter()
            .find(|id| **id != member.id)
            .cloned()
            .unwrap_or_default();
        let name = state
            .store
            .member(&other)
            .map(|m| m.display_name)
            .unwrap_or_else(|| "单聊".to_string());
        format!("dm::{name}::{}", short_id(&other))
    } else {
        non_empty(&req.name, "频道名")?
    };

    let mut channel = state
        .store
        .create_channel(&member.workspace_id, &display_name, req.kind, member_ids)?;
    channel.topic = req.topic.trim().to_string();
    channel.encrypted = req.encrypted;
    state.store.update_channel(&channel)?;
    // 单聊的显示名对每个人不同（对方的名字），但存储只有一个名字；
    // 前端按 kind=dm + member_ids 自己渲染标题，name 只作为兜底。

    state
        .hub
        .broadcast(&ServerFrame::ChannelChanged {
            channel: channel.clone(),
        });
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::CHANNEL_CREATE,
        Some(("channel", &channel.id)),
        Some(serde_json::json!({
            "name": channel.name,
            "kind": format!("{:?}", channel.kind).to_lowercase(),
            "encrypted": channel.encrypted,
        })),
    );
    Ok(Json(channel))
}

fn short_id(id: &str) -> &str {
    id.rsplit('_').next().unwrap_or(id)
}

#[derive(Deserialize)]
struct UpdateChannelRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    topic: Option<String>,
    #[serde(default)]
    pinned: Option<bool>,
    #[serde(default)]
    archived: Option<bool>,
    /// 只读频道：成员能读不能发。缺键 = 不改。
    #[serde(default)]
    readonly: Option<bool>,
    /// 归属团队。缺键 = 不改；`null` = 取消归属；字符串 = 挂到该团队。
    ///
    /// 与 `PATCH /api/teams` 的 `parent_id` 同一个形状（`Option<Option<T>>`）：
    /// 否则"取消归属"这个动作在 JSON 上无法表达。
    #[serde(default, deserialize_with = "double_option")]
    team_id: Option<Option<String>>,
}

/// 区分"字段没出现"与"字段是 null"（见 `team_id` 的注释）。
fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

async fn update_channel(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<UpdateChannelRequest>,
) -> Result<Json<Channel>, ApiFailure> {
    let mut channel = channel_for_read(&state, &member, &path_param(Path(id), "频道 id")?)?;
    // 改名/归档需要管理权限；置顶是个人偏好，任何成员都能改（但不落库到全局，
    // 这里为了简单存到频道上——多租户置顶是 M5 的事）
    // 归属团队也是结构性改动（影响"这个频道属于哪条产线"的对外含义）
    let structural = req.name.is_some()
        || req.topic.is_some()
        || req.archived.is_some()
        || req.team_id.is_some()
        || req.readonly.is_some();
    if structural {
        // 判定交给 store：管理员**或**该频道上被授予 manage 的人。
        // 后者是"频道负责人不是管理员"这种常见情况的唯一出路。
        crate::permissions::allow_manage_channel(&state, &member, &channel)
            .map_err(|denied| ApiFailure::forbidden(denied.message))?;
    }
    if let Some(name) = req.name {
        channel.name = non_empty(&name, "频道名")?;
    }
    if let Some(topic) = req.topic {
        channel.topic = topic.trim().to_string();
    }
    if let Some(pinned) = req.pinned {
        channel.pinned = pinned;
    }
    if let Some(archived) = req.archived {
        channel.archived = archived;
    }
    if let Some(readonly) = req.readonly {
        channel.readonly = readonly;
    }
    if let Some(team_id) = req.team_id {
        match team_id {
            None => channel.team_id = None,
            Some(id) => {
                // 团队必须存在且同组织——否则一个手滑的 id 会让频道挂到别家的树上
                let team = state
                    .store
                    .team(&id)
                    .ok_or_else(|| ApiFailure::not_found("团队不存在"))?;
                if team.workspace_id != channel.workspace_id {
                    return Err(ApiFailure::bad_request("团队不属于本组织"));
                }
                channel.team_id = Some(id);
            }
        }
    }
    state.store.update_channel(&channel)?;
    state
        .hub
        .broadcast(&ServerFrame::ChannelChanged {
            channel: channel.clone(),
        });
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::CHANNEL_UPDATE,
        Some(("channel", &channel.id)),
        None,
    );
    Ok(Json(channel))
}

async fn remove_channel(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    let id = path_param(Path(id), "频道 id")?;
    let channel = channel_for_read(&state, &member, &id)?;
    require(&state, &member, Capability::ManageChannels)?;
    state.store.delete_channel(&channel.id)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::CHANNEL_DELETE,
        Some(("channel", &channel.id)),
        Some(serde_json::json!({"name": channel.name})),
    );
    Ok(Json(serde_json::json!({"ok": true})))
}

#[derive(Deserialize)]
struct ChannelMembersRequest {
    member_ids: Vec<String>,
}

// ─────────────────────────── 频道授权 ───────────────────────────

/// 把一条授权记录解析成可读的视图（主体名字 + 是否已失效）。
fn grant_view(state: &AppState, grant: &echoteam_domain::model::ChannelGrant) -> ChannelGrantView {
    use echoteam_domain::model::GrantSubject;
    let (name, missing) = match grant.subject {
        GrantSubject::Member => match state.store.member(&grant.subject_id) {
            Some(member) => (format!("{}（@{}）", member.display_name, member.username), false),
            None => (grant.subject_id.clone(), true),
        },
        GrantSubject::Team => match state.store.team(&grant.subject_id) {
            Some(team) => (team.name, false),
            None => (grant.subject_id.clone(), true),
        },
        GrantSubject::Group => match state.store.group(&grant.subject_id) {
            Some(group) => (group.name, false),
            None => (grant.subject_id.clone(), true),
        },
    };
    ChannelGrantView {
        subject: grant.subject,
        subject_id: grant.subject_id.clone(),
        subject_name: name,
        permission: grant.permission,
        granted_at: grant.granted_at,
        missing,
    }
}

async fn list_grants(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<Vec<ChannelGrantView>>, ApiFailure> {
    let channel = channel_for_read(&state, &member, &path_param(Path(id), "频道 id")?)?;
    // 谁能看授权名单：能管这个频道的人。普通成员看不到——名单本身就是信息
    // （谁知道有谁被允许），而且列表里会暴露不在频道里的人的名字。
    crate::permissions::allow_manage_channel(&state, &member, &channel)
        .map_err(|denied| ApiFailure::forbidden(denied.message))?;
    Ok(Json(
        state
            .store
            .channel_grants(&channel.id)
            .iter()
            .map(|grant| grant_view(&state, grant))
            .collect(),
    ))
}

#[derive(Debug, Deserialize)]
struct GrantRequest {
    subject: echoteam_domain::model::GrantSubject,
    subject_id: String,
    permission: echoteam_domain::model::ChannelPermission,
}

/// 加一条授权。**校验主体存在且同组织**——跨组织授权等于把两家公司的
/// 权限缝在一起，而外键只能保证 id 存在。
async fn add_grant(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<GrantRequest>,
) -> Result<Json<Vec<ChannelGrantView>>, ApiFailure> {
    use echoteam_domain::model::GrantSubject;
    let channel = channel_for_read(&state, &member, &path_param(Path(id), "频道 id")?)?;
    crate::permissions::allow_manage_channel(&state, &member, &channel)
        .map_err(|denied| ApiFailure::forbidden(denied.message))?;

    // 主体必须存在且属于本组织
    let workspace_id = match req.subject {
        GrantSubject::Member => state
            .store
            .member(&req.subject_id)
            .map(|m| m.workspace_id)
            .ok_or_else(|| ApiFailure::not_found("成员不存在"))?,
        GrantSubject::Team => state
            .store
            .team(&req.subject_id)
            .map(|t| t.workspace_id)
            .ok_or_else(|| ApiFailure::not_found("团队不存在"))?,
        GrantSubject::Group => state
            .store
            .group(&req.subject_id)
            .map(|g| g.workspace_id)
            .ok_or_else(|| ApiFailure::not_found("用户组不存在"))?,
    };
    if workspace_id != channel.workspace_id {
        return Err(ApiFailure::bad_request("授权对象不属于本组织"));
    }

    state
        .store
        .add_channel_grant(&channel.id, req.subject, &req.subject_id, req.permission)
        .map_err(|error| ApiFailure::bad_request(error.to_string()))?;

    Ok(Json(
        state
            .store
            .channel_grants(&channel.id)
            .iter()
            .map(|grant| grant_view(&state, grant))
            .collect(),
    ))
}

#[derive(Debug, Deserialize)]
struct RevokeRequest {
    subject: echoteam_domain::model::GrantSubject,
    subject_id: String,
    permission: echoteam_domain::model::ChannelPermission,
}

async fn remove_grant(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<RevokeRequest>,
) -> Result<Json<Vec<ChannelGrantView>>, ApiFailure> {
    let channel = channel_for_read(&state, &member, &path_param(Path(id), "频道 id")?)?;
    crate::permissions::allow_manage_channel(&state, &member, &channel)
        .map_err(|denied| ApiFailure::forbidden(denied.message))?;

    state
        .store
        .remove_channel_grant(&channel.id, req.subject, &req.subject_id, req.permission)
        .map_err(|error| ApiFailure::bad_request(error.to_string()))?;

    Ok(Json(
        state
            .store
            .channel_grants(&channel.id)
            .iter()
            .map(|grant| grant_view(&state, grant))
            .collect(),
    ))
}

/// 把频道的归属团队的成员**一次性**加进来。
///
/// 这不是同步机制：只在用户点的时候跑一次，之后两边各自演化。也没有反向操作
/// （按团队清理频道成员）——"顺手帮你删人"是权限事故的高发形式。
///
/// 只对私有频道有意义：公开频道本来就全员可见，加成员等于什么都不做。所以
/// 这种情况直接报错而不是静默成功——让调用方知道自己的动作没意义。
async fn sync_team(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    let id = path_param(Path(id), "频道 id")?;
    let channel = channel_for_read(&state, &member, &id)?;

    if !member.role.is_manager() && !channel.member_ids.contains(&member.id) {
        return Err(ApiFailure::forbidden("只有频道成员可以拉人"));
    }
    if channel.kind == ChannelKind::Public {
        return Err(ApiFailure::bad_request(
            "公开频道对全员可见，无需按团队同步成员",
        ));
    }
    let Some(team_id) = channel.team_id.clone() else {
        return Err(ApiFailure::bad_request(
            "这个频道还没有归属团队，先在频道设置里选一个",
        ));
    };
    if channel.encrypted {
        // 加密频道的成员加入要过 `allow_join_encrypted`（Agent 不得加入）。
        // 批量同步绕过了逐人校验，所以整条路直接拒掉，而不是"跳过不该加的"——
        // 后者会让用户以为全同步了。
        return Err(ApiFailure::bad_request(
            "加密频道不支持按团队批量同步成员（成员需要逐人确认）",
        ));
    }

    let added = state
        .store
        .sync_team_into_channel(&channel.id, &team_id)
        .map_err(|error| ApiFailure::bad_request(error.to_string()))?;

    let fresh = state
        .store
        .channel(&channel.id)
        .ok_or_else(|| ApiFailure::not_found("频道不存在"))?;
    // 广播频道变更，让成员列表在别人那儿也刷新
    state
        .hub
        .broadcast(&echoteam_domain::ServerFrame::ChannelChanged {
            channel: fresh,
        });

    Ok(Json(serde_json::json!({
        "added": added.len(),
        // 只有 id，没有档案：前端本来就有成员表，再带一份档案是重复
        "member_ids": added,
    })))
}

async fn add_channel_members(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<ChannelMembersRequest>,
) -> Result<Json<Channel>, ApiFailure> {
    let id = path_param(Path(id), "频道 id")?;
    let channel = channel_for_read(&state, &member, &id)?;
    // 公开频道人人已在其中；只有私有/DM 需要"拉人"权限
    if channel.kind == ChannelKind::Public {
        return Err(ApiFailure::bad_request("公开频道对全员可见，无需单独添加成员"));
    }
    if !member.role.is_manager() && !channel.member_ids.contains(&member.id) {
        return Err(ApiFailure::forbidden("只有频道成员可以邀请他人"));
    }
    for member_id in &req.member_ids {
        let Some(m) = state.store.member(member_id) else {
            return Err(ApiFailure::bad_request(format!("成员 {member_id} 不存在")));
        };
        if m.workspace_id != member.workspace_id {
            return Err(ApiFailure::bad_request("不能添加其他工作区的成员"));
        }
        if channel.encrypted {
            permissions::allow_join_encrypted(&m)?;
        }
    }
    state
        .store
        .add_channel_members(&channel.id, &req.member_ids)?;
    let fresh = state
        .store
        .channel(&channel.id)
        .ok_or_else(|| ApiFailure::not_found("频道不存在"))?;
    state.hub.broadcast(&ServerFrame::ChannelChanged {
        channel: fresh.clone(),
    });
    Ok(Json(fresh))
}

async fn remove_channel_member(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path((id, target)): Path<(String, String)>,
) -> Result<Json<Channel>, ApiFailure> {
    let id = path_param(Path(id), "频道 id")?;
    let channel = channel_for_read(&state, &member, &id)?;
    let is_self = target == member.id;
    if !is_self && !member.role.is_manager() {
        return Err(ApiFailure::forbidden("只有管理员可以移除他人"));
    }
    if channel.kind == ChannelKind::Public && !is_self {
        return Err(ApiFailure::bad_request("公开频道对全员可见，不能单独移除成员"));
    }
    state.store.remove_channel_member(&channel.id, &target)?;
    state.store.delete_channel_key(&channel.id, &target);
    let fresh = state
        .store
        .channel(&channel.id)
        .ok_or_else(|| ApiFailure::not_found("频道不存在"))?;
    state.hub.broadcast(&ServerFrame::ChannelChanged {
        channel: fresh.clone(),
    });
    Ok(Json(fresh))
}

// ─────────────────────────── 消息 ───────────────────────────

#[derive(Debug, Deserialize)]
struct MessagesQuery {
    #[serde(default)]
    before_seq: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn list_messages(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(channel_id): Path<String>,
    Query(q): Query<MessagesQuery>,
) -> Result<Json<MessagesResponse>, ApiFailure> {
    let channel = channel_for_read(&state, &member, &path_param(Path(channel_id), "频道 id")?)?;
    let (messages, has_more) = state
        .store
        .channel_messages(&channel.id, q.before_seq, q.limit.unwrap_or(50));
    // 进频道即视为已读到这里
    if let Some(last) = messages.last() {
        state.store.advance_read(&member.id, &channel.id, last.seq);
    }
    Ok(Json(MessagesResponse {
        channel_id: channel.id,
        messages,
        has_more,
    }))
}

async fn list_replies(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(message_id): Path<String>,
) -> Result<Json<Vec<Message>>, ApiFailure> {
    let id = path_param(Path(message_id), "消息 id")?;
    let message = state
        .store
        .message(&id)
        .ok_or_else(|| ApiFailure::not_found("消息不存在"))?;
    // 校验父消息所在频道的可见性——否则知道消息 id 就能读到私有频道的线程
    channel_for_read(&state, &member, &message.channel_id)?;
    Ok(Json(state.store.replies_to(&id)))
}

async fn post_message(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(channel_id): Path<String>,
    Json(req): Json<PostMessageRequest>,
) -> Result<Json<Message>, ApiFailure> {
    let channel = channel_for_post(
        &state,
        &member,
        &path_param(Path(channel_id), "频道 id")?,
    )?;
    let blocks = dispatch::blocks_from_input(req.blocks.clone(), req.text.clone());
    if blocks.is_empty() {
        return Err(ApiFailure::bad_request("消息内容为空"));
    }
    // 加密频道只接受密文块：服务端不该看到明文，也不该让明文混进去
    validate_encryption(&channel, &blocks)?;

    // 幂等：同一 client_msg_id 重发直接返回已有消息
    if let Some(cid) = &req.client_msg_id {
        if let Some(existing) = state.store.message_by_client_id(&channel.id, cid) {
            return Ok(Json(existing));
        }
    }

    let mentions = state.store.resolve_mentions(&member.workspace_id, &blocks);
    let meta = echoteam_domain::model::MessageMeta {
        client_msg_id: req.client_msg_id.clone(),
        mentions,
        agent_run: None,
    };
    // 深度：回复某条 Agent 消息时继承其深度 + 1
    let depth = match &req.reply_to {
        Some(parent) => state
            .store
            .message(parent)
            .map(|m| m.depth + 1)
            .unwrap_or(0),
        None => 0,
    };
    let message = state.store.insert_message(
        &member.workspace_id,
        &channel.id,
        &member.id,
        blocks.clone(),
        MessageState::Final,
        NewMessage {
            reply_to: req.reply_to.clone(),
            meta,
            depth,
        },
    )?;
    // 附件绑定
    let att_ids = dispatch::attachment_ids(&blocks);
    if !att_ids.is_empty() {
        state.store.bind_attachments(&message.id, &att_ids);
    }

    state.store.advance_read(&member.id, &channel.id, message.seq);
    dispatch::announce_message(&state, &message);
    dispatch::wake_agents(&state, &channel, &message);
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::MESSAGE_CREATE,
        Some(("message", &message.id)),
        Some(serde_json::json!({"channel": channel.id, "seq": message.seq})),
    );
    Ok(Json(message))
}

fn validate_encryption(channel: &Channel, blocks: &[Block]) -> Result<(), ApiFailure> {
    let has_plain = blocks
        .iter()
        .any(|b| matches!(b, Block::Text { text } if !text.trim().is_empty()));
    let has_cipher = blocks.iter().any(Block::is_encrypted);
    if channel.encrypted {
        if has_plain {
            return Err(ApiFailure::bad_request(
                "加密频道只接受密文块：请先在客户端用频道密钥加密",
            ));
        }
        if !has_cipher && !blocks.iter().any(|b| matches!(b, Block::Attachment { .. })) {
            return Err(ApiFailure::bad_request("加密频道至少需要一个密文块"));
        }
    } else if has_cipher {
        return Err(ApiFailure::bad_request(
            "非加密频道不接受密文块（接收方没有密钥）",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct EditMessageRequest {
    blocks: Vec<Block>,
}

async fn edit_message(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(message_id): Path<String>,
    Json(req): Json<EditMessageRequest>,
) -> Result<Json<Message>, ApiFailure> {
    let id = path_param(Path(message_id), "消息 id")?;
    let message = state
        .store
        .message(&id)
        .ok_or_else(|| ApiFailure::not_found("消息不存在"))?;
    let channel = channel_for_post(&state, &member, &message.channel_id)?;
    if message.sender_id != member.id {
        return Err(ApiFailure::forbidden("只能编辑自己的消息"));
    }
    if message.state != MessageState::Final {
        return Err(ApiFailure::bad_request("只能编辑已完成的消息"));
    }
    if req.blocks.is_empty() {
        return Err(ApiFailure::bad_request("消息内容为空"));
    }
    validate_encryption(&channel, &req.blocks)?;
    let mentions = state
        .store
        .resolve_mentions(&member.workspace_id, &req.blocks);
    let updated = state
        .store
        .replace_blocks(&message.id, req.blocks, mentions)?;
    dispatch::announce_update(&state, &updated);
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::MESSAGE_EDIT,
        Some(("message", &message.id)),
        None,
    );
    Ok(Json(updated))
}

async fn recall_message(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(message_id): Path<String>,
) -> Result<Json<Message>, ApiFailure> {
    let id = path_param(Path(message_id), "消息 id")?;
    let message = state
        .store
        .message(&id)
        .ok_or_else(|| ApiFailure::not_found("消息不存在"))?;
    let channel = channel_for_read(&state, &member, &message.channel_id)?;
    // 本人可撤回自己的；管理员可撤回任何人的（治理需要）
    if message.sender_id != member.id && !member.role.is_manager() {
        return Err(ApiFailure::forbidden("只能撤回自己的消息"));
    }
    if message.deleted_at.is_some() {
        return Err(ApiFailure::bad_request("消息已撤回"));
    }
    let recalled = state.store.recall_message(&message.id)?;
    dispatch::announce_update(&state, &recalled);
    dispatch::announce_state(
        &state,
        &channel.id,
        &message.id,
        MessageState::Deleted,
    );
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::MESSAGE_RECALL,
        Some(("message", &message.id)),
        Some(serde_json::json!({"by_admin": message.sender_id != member.id})),
    );
    Ok(Json(recalled))
}

// ─────────────────────────── 未读与搜索 ───────────────────────────

async fn channel_unread(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(channel_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    let channel = channel_for_read(&state, &member, &path_param(Path(channel_id), "频道 id")?)?;
    let (count, first) = state.store.unread(&member.id, &channel.id);
    Ok(Json(serde_json::json!({
        "channel_id": channel.id,
        "count": count,
        "first_seq": first,
        "read_seq": state.store.read_seq(&member.id, &channel.id),
    })))
}

async fn all_unread(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Json<Vec<echoteam_domain::protocol::UnreadCount>> {
    Json(unread_view(&state, &member))
}

#[derive(Deserialize)]
struct SearchQuery {
    q: String,
    #[serde(default)]
    limit: Option<usize>,
    /// 限定在某频道内搜索。
    #[serde(default)]
    channel_id: Option<String>,
}

#[derive(Serialize)]
struct SearchHit {
    message: Message,
    channel: Channel,
}

async fn search(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Query(q): Query<SearchQuery>,
) -> Result<Json<Vec<SearchHit>>, ApiFailure> {
    let query = q.q.trim();
    if query.chars().count() < 2 {
        return Err(ApiFailure::bad_request("搜索词至少 2 个字符"));
    }
    // 可见性由 store 的 visible_channels 决定，不让搜索绕过它
    let channels: Vec<Channel> = match &q.channel_id {
        Some(id) => vec![channel_for_read(&state, &member, id)?],
        None => state.store.visible_channels(&member.workspace_id, &member.id),
    };
    let ids: Vec<String> = channels.iter().map(|c| c.id.clone()).collect();
    let messages = state.store.search_messages(&ids, query, q.limit.unwrap_or(30));
    let by_id: std::collections::HashMap<&str, &Channel> =
        channels.iter().map(|c| (c.id.as_str(), c)).collect();
    let hits = messages
        .into_iter()
        .filter_map(|m| {
            by_id.get(m.channel_id.as_str()).map(|c| SearchHit {
                channel: (*c).clone(),
                message: m,
            })
        })
        .collect();
    Ok(Json(hits))
}

// ─────────────────────────── 测试 ───────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use echoteam_domain::model::{ChannelKind, Member, Role};

    #[test]
    fn encryption_validation_rejects_plaintext_in_encrypted_channel() {
        let mut ch = Channel::new("c", ChannelKind::Private, vec![]);
        ch.encrypted = true;
        assert!(validate_encryption(&ch, &[Block::text("明文")]).is_err());
        assert!(validate_encryption(&ch, &[Block::encrypted("c2lwaA", "bm9uY2U", 1)]).is_ok());
        // 非加密频道不能收密文
        let plain = Channel::new("p", ChannelKind::Public, vec![]);
        assert!(validate_encryption(&plain, &[Block::encrypted("x", "y", 1)]).is_err());
        assert!(validate_encryption(&plain, &[Block::text("hi")]).is_ok());
    }

    #[test]
    fn short_id_strips_prefix() {
        assert_eq!(short_id("usr_abc123"), "abc123");
        assert_eq!(short_id("noprefix"), "noprefix");
    }

    #[test]
    fn same_username_in_two_workspaces_is_two_identities() {
        let a = Member::new_human("x", "X").in_workspace("ws_a");
        let b = Member::new_human("x", "X").in_workspace("ws_b");
        assert_ne!(a.workspace_id, b.workspace_id);
        assert_ne!(a.id, b.id, "跨工作区必须是独立身份，否则权限会串");
        assert_eq!(a.role, Role::Member);
    }
}
