//! 管理面端点：成员、Agent、工具审批、审计日志、Webhook、推送订阅。
//!
//! 这一组几乎每个 handler 都要 `require(ManageXxx)`。唯一例外是"我自己"的
//! 操作（改自己资料、看自己的推送订阅），那些只校验身份。
//!
//! ## 一个反复出现的坑：不能把 owner 弄丢
//!
//! 成员管理的三条不变量，代码里逐条守：
//! 1. 工作区永远有且只有一个 `owner`（转移时先降旧主、再升新主，同一事务）；
//! 2. 任何人都不能改自己的角色（避免 admin 自封 owner）；
//! 3. 移除成员时如果他是 owner，必须先转移所有权。

use axum::extract::{Path, Query, State};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use echoteam_domain::id::{mint, now_millis};
use echoteam_domain::model::{
    AgentCapabilities, AgentProfile, AgentTool, ChannelKind, Member, MemberKind, Role,
};
use echoteam_domain::protocol::{ApprovalView, ServerFrame};
use echoteam_domain::store::{
    ApprovalRecord, ApprovalStatus, PushSubscriptionRecord, WebhookRecord,
};
use serde::{Deserialize, Serialize};

use crate::bootstrap::mint_agent_credential;
use crate::http::{non_empty, path_param, require, ApiFailure, Authed};
use crate::permissions::Capability;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/members", get(list_members).post(invite_member))
        .route("/api/members/{id}", patch(update_member).delete(remove_member))
        .route("/api/members/{id}/transfer", post(transfer_ownership))
        .route("/api/agents", get(list_agents).post(create_agent))
        .route("/api/agents/{id}/token", post(rotate_agent_token))
        .route("/api/agents/{id}", patch(update_agent))
        .route("/api/approvals", get(list_approvals))
        .route("/api/approvals/{id}", post(decide_approval))
        .route("/api/audit", get(list_audit))
        .route("/api/webhooks", get(list_webhooks).post(create_webhook))
        .route("/api/webhooks/{id}", delete(delete_webhook).patch(toggle_webhook))
        .route("/api/push/vapid", get(push_vapid).post(rotate_vapid))
        .route("/api/push/subscriptions", get(list_push).post(subscribe_push))
        .route("/api/push/subscriptions", delete(unsubscribe_push))
}

// ─────────────────────────── 成员 ───────────────────────────

async fn list_members(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Json<Vec<Member>> {
    Json(state.store.members_of(&member.workspace_id, true))
}

#[derive(Deserialize)]
struct InviteRequest {
    username: String,
    #[serde(default)]
    display_name: Option<String>,
    /// 初始角色（默认 member；不能直接邀请成 owner）。
    #[serde(default)]
    role: Option<Role>,
    /// 初始密码（缺省 = 随机生成并在响应里返回一次）。
    #[serde(default)]
    password: Option<String>,
}

#[derive(Serialize)]
struct InviteResponse {
    member: Member,
    /// 生成的初始密码，**只返回这一次**。
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<String>,
}

async fn invite_member(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<InviteRequest>,
) -> Result<Json<InviteResponse>, ApiFailure> {
    require(&state, &member, Capability::ManageMembers)?;
    let username = non_empty(&req.username, "用户名")?;
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiFailure::bad_request(
            "用户名只能包含字母、数字、下划线与连字符",
        ));
    }
    let role = req.role.unwrap_or(Role::Member);
    if role == Role::Owner {
        return Err(ApiFailure::bad_request(
            "不能直接邀请所有者，请使用转移所有权接口",
        ));
    }
    if role == Role::Admin && member.role != Role::Owner {
        return Err(ApiFailure::forbidden("只有所有者可以邀请管理员"));
    }
    if state
        .store
        .member_by_username(&member.workspace_id, &username)
        .is_some()
    {
        return Err(ApiFailure::conflict(format!("用户名 {username} 已存在")));
    }

    let (password, generated) = match req.password {
        Some(p) if !p.is_empty() => {
            if p.chars().count() < 8 {
                return Err(ApiFailure::bad_request("密码至少 8 个字符"));
            }
            (p, false)
        }
        _ => (mint("pwd").replace("pwd_", ""), true),
    };

    let display = req
        .display_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| username.clone());
    let new_member = Member::new_human(&username, &display)
        .in_workspace(&member.workspace_id)
        .with_role(role);
    state.store.add_member(&new_member)?;
    let (salt, hash, iterations) = echoteam_domain::auth::hash_password(&password);
    state
        .store
        .set_password(&new_member.id, &salt, &hash, iterations)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::MEMBER_INVITE,
        Some(("member", &new_member.id)),
        Some(serde_json::json!({"username": username, "role": role.as_str()})),
    );
    state.hub.broadcast(&ServerFrame::MemberChanged {
        member: new_member.clone(),
    });
    announce_public_channels(&state, &member.workspace_id);

    Ok(Json(InviteResponse {
        member: new_member,
        password: generated.then_some(password),
    }))
}

#[derive(Deserialize)]
struct UpdateMemberRequest {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    role: Option<Role>,
    #[serde(default)]
    disabled: Option<bool>,
}

async fn update_member(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<UpdateMemberRequest>,
) -> Result<Json<Member>, ApiFailure> {
    let id = path_param(Path(id), "成员 id")?;
    let is_self = id == member.id;
    let mut target = state
        .store
        .member(&id)
        .ok_or_else(|| ApiFailure::not_found("成员不存在"))?;
    if target.workspace_id != member.workspace_id {
        return Err(ApiFailure::not_found("成员不属于当前工作区"));
    }

    // 角色与禁用状态只有管理员能动；改自己的显示信息不需要
    let touches_authority = req.role.is_some() || req.disabled.is_some();
    if touches_authority {
        require(&state, &member, Capability::ManageMembers)?;
        if is_self {
            return Err(ApiFailure::forbidden(
                "不能修改自己的角色或启用状态（避免自封管理员）",
            ));
        }
        if target.role == Role::Owner {
            return Err(ApiFailure::forbidden(
                "不能修改所有者，请先转移所有权",
            ));
        }
    } else if !is_self {
        require(&state, &member, Capability::ManageMembers)?;
    }

    if let Some(name) = req.display_name {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 64 {
            return Err(ApiFailure::bad_request("显示名需为 1–64 个字符"));
        }
        target.display_name = trimmed.to_string();
    }
    if let Some(title) = req.title {
        target.title = if title.trim().is_empty() {
            None
        } else {
            Some(title.trim().to_string())
        };
    }
    if let Some(avatar) = req.avatar {
        target.avatar = if avatar.trim().is_empty() {
            None
        } else {
            Some(avatar)
        };
    }
    if let Some(role) = req.role {
        if role == Role::Owner {
            return Err(ApiFailure::bad_request(
                "转移所有权请使用 /api/members/{id}/transfer",
            ));
        }
        if role == Role::Admin && member.role != Role::Owner {
            return Err(ApiFailure::forbidden("只有所有者可以授予管理员"));
        }
        target.role = role;
    }
    if let Some(disabled) = req.disabled {
        target.disabled = disabled;
    }
    state.store.update_member(&target)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::MEMBER_UPDATE,
        Some(("member", &target.id)),
        Some(serde_json::json!({
            "role": target.role.as_str(),
            "disabled": target.disabled,
        })),
    );
    let fresh = state
        .store
        .member(&target.id)
        .ok_or_else(|| ApiFailure::not_found("成员不存在"))?;
    state.hub.broadcast(&ServerFrame::MemberChanged {
        member: fresh.clone(),
    });
    Ok(Json(fresh))
}

async fn remove_member(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    let id = path_param(Path(id), "成员 id")?;
    let target = state
        .store
        .member(&id)
        .ok_or_else(|| ApiFailure::not_found("成员不存在"))?;
    if target.workspace_id != member.workspace_id {
        return Err(ApiFailure::not_found("成员不属于当前工作区"));
    }
    // 自己退出：允许；移除他人：需要管理权限
    if id != member.id {
        require(&state, &member, Capability::ManageMembers)?;
    }
    if target.role == Role::Owner {
        return Err(ApiFailure::forbidden(
            "不能移除所有者，请先转移所有权",
        ));
    }
    if target.role == Role::Admin && member.role != Role::Owner {
        return Err(ApiFailure::forbidden("只有所有者可以移除管理员"));
    }
    state.store.delete_member(&id)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::MEMBER_REMOVE,
        Some(("member", &id)),
        Some(serde_json::json!({"self": id == member.id, "username": target.username})),
    );
    state.hub.broadcast(&ServerFrame::MemberRemoved {
        member_id: id.clone(),
    });
    Ok(Json(serde_json::json!({"ok": true})))
}

/// 转移所有权（只有 owner 能调用）。
async fn transfer_ownership(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(target_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    require(&state, &member, Capability::ManageWorkspace)?;
    let target = state
        .store
        .member(&non_empty(&target_id, "成员 id")?)
        .ok_or_else(|| ApiFailure::not_found("成员不存在"))?;
    if target.workspace_id != member.workspace_id {
        return Err(ApiFailure::not_found("成员不属于当前工作区"));
    }
    if target.kind == MemberKind::Agent {
        return Err(ApiFailure::bad_request("不能把工作区交给 Agent"));
    }
    state
        .store
        .transfer_ownership(&member.workspace_id, &target.id)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::OWNERSHIP_TRANSFER,
        Some(("member", &target.id)),
        Some(serde_json::json!({"from": member.id})),
    );
    if let Some(fresh) = state.store.member(&target.id) {
        state
            .hub
            .broadcast(&ServerFrame::MemberChanged { member: fresh });
    }
    Ok(Json(serde_json::json!({"ok": true})))
}

// ─────────────────────────── Agent ───────────────────────────

#[derive(Serialize)]
struct AgentSummary {
    member: Member,
    online: bool,
    active_tasks: u32,
}

async fn list_agents(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Json<Vec<AgentSummary>> {
    let list = state
        .store
        .members_of(&member.workspace_id, true)
        .into_iter()
        .filter(|m| m.kind == MemberKind::Agent)
        .map(|m| AgentSummary {
            online: state.hub.agent_online(&m.id),
            active_tasks: state.hub.agent_active_tasks(&m.id),
            member: m,
        })
        .collect();
    Json(list)
}

#[derive(Deserialize)]
struct CreateAgentRequest {
    username: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    capabilities: Option<AgentCapabilities>,
    #[serde(default)]
    tools: Option<Vec<AgentTool>>,
    #[serde(default)]
    subscriptions: Option<Vec<String>>,
}

#[derive(Serialize)]
struct CreateAgentResponse {
    me: Member,
    /// 明文令牌，只在创建时返回一次。
    token: String,
}

async fn create_agent(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<CreateAgentRequest>,
) -> Result<Json<CreateAgentResponse>, ApiFailure> {
    require(&state, &member, Capability::ManageAgents)?;
    let username = non_empty(&req.username, "用户名")?;
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiFailure::bad_request(
            "用户名只能包含字母、数字、下划线与连字符",
        ));
    }
    if state
        .store
        .member_by_username(&member.workspace_id, &username)
        .is_some()
    {
        return Err(ApiFailure::conflict(format!("用户名 {username} 已存在")));
    }
    let profile = AgentProfile {
        description: req.description,
        model: req.model,
        capabilities: req.capabilities.unwrap_or_default(),
        tools: req.tools.unwrap_or_default(),
        subscriptions: req.subscriptions.unwrap_or_default(),
    };
    let display = req.display_name.unwrap_or_else(|| username.clone());
    let agent = Member::new_agent(&username, &display, profile).in_workspace(&member.workspace_id);
    let agent_id = agent.id.clone();
    let (token, cred) = mint_agent_credential(&agent_id);
    state.store.add_member(&agent)?;
    state.store.set_agent_credential(&cred)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::AGENT_CREATE,
        Some(("member", &agent_id)),
        Some(serde_json::json!({"username": username})),
    );
    let created = state
        .store
        .member(&agent_id)
        .ok_or_else(|| ApiFailure::not_found("成员不存在"))?;
    state.hub.broadcast(&ServerFrame::MemberChanged {
        member: created.clone(),
    });
    announce_public_channels(&state, &member.workspace_id);
    tracing::info!(agent = %username, "创建 Agent");
    Ok(Json(CreateAgentResponse {
        me: created,
        token,
    }))
}

/// 新成员（邀请的成员 / 新建的 Agent）被 `Store::add_member` 自动纳入工作区的
/// **公开频道**，但客户端缓存的 `channel.member_ids` 不会自己变：不补一次
/// `channel_changed`，右侧成员面板（按 `member_ids` 过滤）和 @ 补全都看不到
/// 新成员，得刷新页面才出现。
fn announce_public_channels(state: &AppState, workspace_id: &str) {
    for channel in state.store.all_channels(workspace_id) {
        if channel.kind == ChannelKind::Public {
            crate::http_channels::notify_channel(state, &channel);
        }
    }
}

#[derive(Deserialize)]
struct UpdateAgentRequest {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    capabilities: Option<AgentCapabilities>,
    #[serde(default)]
    tools: Option<Vec<AgentTool>>,
    #[serde(default)]
    subscriptions: Option<Vec<String>>,
}

async fn update_agent(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<UpdateAgentRequest>,
) -> Result<Json<Member>, ApiFailure> {
    require(&state, &member, Capability::ManageAgents)?;
    let id = path_param(Path(id), "成员 id")?;
    let mut target = state
        .store
        .member(&id)
        .ok_or_else(|| ApiFailure::not_found("成员不存在"))?;
    if target.kind != MemberKind::Agent {
        return Err(ApiFailure::bad_request("目标不是 Agent"));
    }
    if target.workspace_id != member.workspace_id {
        return Err(ApiFailure::not_found("成员不属于当前工作区"));
    }
    let profile = target
        .agent
        .get_or_insert_with(|| AgentProfile::new(""));
    if let Some(desc) = req.description {
        profile.description = desc;
    }
    if let Some(model) = req.model {
        profile.model = if model.trim().is_empty() {
            None
        } else {
            Some(model)
        };
    }
    if let Some(caps) = req.capabilities {
        profile.capabilities = caps;
    }
    if let Some(tools) = req.tools {
        profile.tools = tools;
    }
    if let Some(subs) = req.subscriptions {
        profile.subscriptions = subs;
    }
    state.store.update_member(&target)?;
    let fresh = state
        .store
        .member(&id)
        .ok_or_else(|| ApiFailure::not_found("成员不存在"))?;
    state.hub.broadcast(&ServerFrame::MemberChanged {
        member: fresh.clone(),
    });
    Ok(Json(fresh))
}

#[derive(Serialize)]
struct RotateResponse {
    token: String,
}

async fn rotate_agent_token(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<RotateResponse>, ApiFailure> {
    require(&state, &member, Capability::ManageAgents)?;
    let id = path_param(Path(id), "成员 id")?;
    let target = state
        .store
        .member(&id)
        .ok_or_else(|| ApiFailure::not_found("成员不存在"))?;
    if target.kind != MemberKind::Agent {
        return Err(ApiFailure::bad_request("目标不是 Agent"));
    }
    if target.workspace_id != member.workspace_id {
        return Err(ApiFailure::not_found("成员不属于当前工作区"));
    }
    let _lifecycle = state.hub.lifecycle(&id);
    let (token, cred) = mint_agent_credential(&id);
    state.store.set_agent_credential(&cred)?;
    // 旧令牌立刻失效 = 断开旧连接（否则旧连接会一直收任务）
    state.hub.disconnect_agent(&id);
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::AGENT_TOKEN_ROTATE,
        Some(("member", &id)),
        None,
    );
    Ok(Json(RotateResponse { token }))
}

// ─────────────────────────── 审批 ───────────────────────────

fn approval_view(state: &AppState, record: &ApprovalRecord) -> ApprovalView {
    // 内部记录不含 reason，把它从最近的 notice 块里找不到——所以直接留空。
    // 需要理由的场景由 Agent 在 tool_input 里自带说明。
    let _ = state;
    ApprovalView {
        id: record.id.clone(),
        channel_id: record.channel_id.clone(),
        message_id: record.message_id.clone(),
        agent_id: record.agent_id.clone(),
        tool_name: record.tool_name.clone(),
        tool_input: record.tool_input.clone(),
        call_id: record.call_id.clone(),
        reason: record.note.clone(),
        status: record.status.as_str().to_string(),
        requested_at: record.requested_at,
        decided_at: record.decided_at,
        decided_by: record.decided_by.clone(),
        note: record.note.clone(),
    }
}

#[derive(Deserialize)]
struct ApprovalQuery {
    #[serde(default)]
    status: Option<String>,
}

/// 列出审批。
///
/// **管理员看全部，普通成员只看自己所在频道的**——与 `decide_approval` 的权限
/// 保持一致（那里允许"管理员 或 该频道成员"）。最早这里是"仅管理员"，
/// 结果被 @ 的普通成员收到 `approval_requested` 帧却拉不到列表（403），
/// 审批卡片永远显示不出来。
async fn list_approvals(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Query(q): Query<ApprovalQuery>,
) -> Result<Json<Vec<ApprovalView>>, ApiFailure> {
    let status = q.status.as_deref().and_then(|s| match s {
        "pending" => Some(ApprovalStatus::Pending),
        "approved" => Some(ApprovalStatus::Approved),
        "rejected" => Some(ApprovalStatus::Rejected),
        "expired" => Some(ApprovalStatus::Expired),
        _ => None,
    });
    let is_manager = member.role.is_manager();
    let list: Vec<ApprovalView> = state
        .store
        .approvals_of(&member.workspace_id, status)
        .iter()
        .filter(|record| {
            is_manager || state.store.is_channel_member(&record.channel_id, &member.id)
        })
        .map(|r| approval_view(&state, r))
        .collect();
    Ok(Json(list))
}

#[derive(Deserialize)]
struct DecideRequest {
    approved: bool,
    #[serde(default)]
    note: Option<String>,
}

async fn decide_approval(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<DecideRequest>,
) -> Result<Json<ApprovalView>, ApiFailure> {
    let id = path_param(Path(id), "审批 id")?;
    let record = state
        .store
        .approval(&id)
        .ok_or_else(|| ApiFailure::not_found("审批不存在"))?;
    if record.workspace_id != member.workspace_id {
        return Err(ApiFailure::not_found("审批不属于当前工作区"));
    }
    // 审批权限：频道管理员；或者该 Agent 的请求发生在你被 @ 的频道里（本人频道成员）
    if !member.role.is_manager() && !state.store.is_channel_member(&record.channel_id, &member.id) {
        return Err(ApiFailure::forbidden("无权审批该请求"));
    }
    let status = if req.approved {
        ApprovalStatus::Approved
    } else {
        ApprovalStatus::Rejected
    };
    let decided = state
        .store
        .decide_approval(&id, status, &member.id, req.note.as_deref())?;

    // 结果回给 Agent（它是阻塞等待的）
    state.hub.send_to_agent(
        &record.agent_id,
        &echoteam_domain::AgentOutbound::ApprovalDecision {
            task_id: record.task_id.clone(),
            // 必须用 Agent 自己的 call_id：用 tool_name 会让 SDK 侧
            // `request_approval(call_id)` 注册的等待者永远收不到结果
            call_id: record.call_id.clone(),
            approved: req.approved,
            note: req.note.clone(),
            decided_by: Some(member.display_name.clone()),
        },
    );

    let view = approval_view(&state, &decided);
    // 广播给频道，让所有端的审批卡片同步状态
    // 广播目标按可见性取（公开频道 = 全工作区）——与消息广播同一份口径。
    let members = crate::dispatch::channel_members(&state, &record.channel_id);
    state
        .hub
        .send_to_members(&members, &ServerFrame::ApprovalDecided {
            approval: view.clone(),
        });
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::APPROVAL_DECIDE,
        Some(("approval", &record.id)),
        Some(serde_json::json!({"approved": req.approved, "tool": record.tool_name})),
    );
    Ok(Json(view))
}

// ─────────────────────────── 审计 ───────────────────────────

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    actor_id: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    before_id: Option<i64>,
}

#[derive(Serialize)]
struct AuditView {
    id: i64,
    actor_id: Option<String>,
    actor_name: Option<String>,
    action: String,
    target_type: Option<String>,
    target_id: Option<String>,
    detail: Option<serde_json::Value>,
    created_at: i64,
}

async fn list_audit(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<AuditView>>, ApiFailure> {
    require(&state, &member, Capability::ViewAudit)?;
    let entries = state.store.audit_entries(
        &member.workspace_id,
        q.action.as_deref(),
        q.actor_id.as_deref(),
        q.limit.unwrap_or(100),
        q.before_id,
    );
    Ok(Json(
        entries
            .into_iter()
            .map(|e| AuditView {
                id: e.id,
                actor_name: e
                    .actor_id
                    .as_deref()
                    .and_then(|id| state.store.member(id))
                    .map(|m| m.display_name),
                actor_id: e.actor_id,
                action: e.action,
                target_type: e.target_type,
                target_id: e.target_id,
                detail: e
                    .detail
                    .as_deref()
                    .and_then(|raw| serde_json::from_str(raw).ok()),
                created_at: e.created_at,
            })
            .collect(),
    ))
}

// ─────────────────────────── Webhook ───────────────────────────

#[derive(Serialize)]
struct WebhookView {
    id: String,
    url: String,
    events: Vec<String>,
    enabled: bool,
    created_at: i64,
    /// 签名密钥：只在创建时返回，列表里打码。
    secret: String,
}

fn webhook_view(record: &WebhookRecord, reveal_secret: bool) -> WebhookView {
    WebhookView {
        id: record.id.clone(),
        url: record.url.clone(),
        events: record.events.clone(),
        enabled: record.enabled,
        created_at: record.created_at,
        secret: if reveal_secret {
            record.secret.clone()
        } else {
            "••••••••".to_string()
        },
    }
}

async fn list_webhooks(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Result<Json<Vec<WebhookView>>, ApiFailure> {
    require(&state, &member, Capability::ManageWebhooks)?;
    Ok(Json(
        state
            .store
            .webhooks_of(&member.workspace_id)
            .iter()
            .map(|r| webhook_view(r, false))
            .collect(),
    ))
}

#[derive(Deserialize)]
struct CreateWebhookRequest {
    url: String,
    #[serde(default)]
    events: Vec<String>,
}

async fn create_webhook(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<CreateWebhookRequest>,
) -> Result<Json<WebhookView>, ApiFailure> {
    require(&state, &member, Capability::ManageWebhooks)?;
    let url = non_empty(&req.url, "URL")?;
    // 只允许 http/https：file:// 之类会让服务端变成任意文件读取器
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(ApiFailure::bad_request("URL 必须以 http:// 或 https:// 开头"));
    }
    let events = if req.events.is_empty() {
        vec!["*".to_string()]
    } else {
        req.events
    };
    let record = WebhookRecord {
        id: mint("whk"),
        workspace_id: member.workspace_id.clone(),
        url,
        secret: mint("whs"),
        events,
        enabled: true,
        created_at: now_millis(),
        created_by: member.id.clone(),
    };
    state.store.insert_webhook(&record)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::WEBHOOK_CREATE,
        Some(("webhook", &record.id)),
        Some(serde_json::json!({"url": record.url, "events": record.events})),
    );
    Ok(Json(webhook_view(&record, true)))
}

async fn delete_webhook(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    require(&state, &member, Capability::ManageWebhooks)?;
    let id = path_param(Path(id), "Webhook id")?;
    let belongs = state
        .store
        .webhooks_of(&member.workspace_id)
        .iter()
        .any(|w| w.id == id);
    if !belongs {
        return Err(ApiFailure::not_found("Webhook 不存在"));
    }
    state.store.delete_webhook(&id);
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::WEBHOOK_DELETE,
        Some(("webhook", &id)),
        None,
    );
    Ok(Json(serde_json::json!({"ok": true})))
}

#[derive(Deserialize)]
struct ToggleWebhookRequest {
    enabled: bool,
}

async fn toggle_webhook(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<ToggleWebhookRequest>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    require(&state, &member, Capability::ManageWebhooks)?;
    let id = path_param(Path(id), "Webhook id")?;
    let belongs = state
        .store
        .webhooks_of(&member.workspace_id)
        .iter()
        .any(|w| w.id == id);
    if !belongs {
        return Err(ApiFailure::not_found("Webhook 不存在"));
    }
    state.store.set_webhook_enabled(&id, req.enabled);
    Ok(Json(serde_json::json!({"ok": true, "enabled": req.enabled})))
}

// ─────────────────────────── 推送 ───────────────────────────

#[derive(Serialize)]
struct VapidView {
    /// 是否配置了推送（前端据此决定是否请求通知权限）。
    enabled: bool,
    /// base64url 未压缩公钥（`applicationServerKey`）。
    public_key: String,
    subject: String,
    /// 当前成员已有的订阅数。
    subscriptions: usize,
}

async fn push_vapid(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Json<VapidView> {
    let subs = state.store.push_subscriptions_of(&member.id).len();
    match &state.vapid {
        Some(keys) => Json(VapidView {
            enabled: true,
            public_key: keys.public_key.clone(),
            subject: state.config.vapid_subject.clone(),
            subscriptions: subs,
        }),
        None => Json(VapidView {
            enabled: false,
            public_key: String::new(),
            subject: String::new(),
            subscriptions: subs,
        }),
    }
}

/// 轮换 VAPID 密钥：**会让所有现有订阅失效**（浏览器端要重新订阅）。
async fn rotate_vapid(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Result<Json<VapidView>, ApiFailure> {
    require(&state, &member, Capability::ManageWorkspace)?;
    Err(ApiFailure::new(
        axum::http::StatusCode::NOT_IMPLEMENTED,
        "rotate_unsupported",
        "VAPID 密钥在启动时从配置加载；轮换请修改配置文件并重启（避免运行期把已有订阅废掉）",
    ))
}

#[derive(Deserialize)]
struct SubscribeRequest {
    endpoint: String,
    p256dh: String,
    auth: String,
}

async fn subscribe_push(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<SubscribeRequest>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    let endpoint = non_empty(&req.endpoint, "endpoint")?;
    if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        return Err(ApiFailure::bad_request("endpoint 必须是 URL"));
    }
    let record = PushSubscriptionRecord {
        id: mint("psb"),
        workspace_id: member.workspace_id.clone(),
        member_id: member.id.clone(),
        endpoint,
        p256dh: req.p256dh,
        auth: req.auth,
        created_at: now_millis(),
    };
    state.store.upsert_push_subscription(&record)?;
    Ok(Json(serde_json::json!({"ok": true})))
}

#[derive(Deserialize)]
struct UnsubscribeQuery {
    endpoint: String,
}

async fn unsubscribe_push(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Query(q): Query<UnsubscribeQuery>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    let removed = state.store.delete_push_subscription(&member.id, &q.endpoint);
    Ok(Json(serde_json::json!({"ok": removed})))
}

async fn list_push(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Json<Vec<serde_json::Value>> {
    Json(
        state
            .store
            .push_subscriptions_of(&member.id)
            .into_iter()
            .map(|s| {
                serde_json::json!({
                    "id": s.id,
                    "endpoint": s.endpoint,
                    "created_at": s.created_at,
                })
            })
            .collect(),
    )
}

/// 供 `ws_agent` 在 Agent 请求审批时复用：把记录变成下行帧。
pub fn approval_frame(state: &AppState, record: &ApprovalRecord) -> ServerFrame {
    ServerFrame::ApprovalRequested {
        approval: approval_view(state, record),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_view_masks_secret_by_default() {
        let record = WebhookRecord {
            id: "w".into(),
            workspace_id: "ws".into(),
            url: "https://x".into(),
            secret: "supersecret".into(),
            events: vec!["*".into()],
            enabled: true,
            created_at: 0,
            created_by: "u".into(),
        };
        assert_eq!(webhook_view(&record, false).secret, "••••••••");
        assert_eq!(webhook_view(&record, true).secret, "supersecret");
    }

    #[test]
    fn token_hash_changes_with_token() {
        use crate::bootstrap::token_hash;
        assert_ne!(token_hash("a"), token_hash("b"));
        assert_eq!(token_hash("a").len(), 64);
    }

    /// 新建 Agent / 邀请成员**不再**自动进公开频道成员表（公开频道成员是显式名单：
    /// 创建者 / 被邀请 / 发过言的人）。广播仍要补一次 `channel_changed`——在线客户端
    /// 缓存的频道表要刷新（新的成员索引、可见频道列表）。
    #[tokio::test]
    async fn new_member_broadcasts_public_channels_without_joining_them() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            data_dir: dir.path().to_path_buf(),
            token_secret: "test-secret".into(),
            ..Default::default()
        };
        let store = echoteam_domain::Store::in_memory();
        let (ws, owner, general) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let auth =
            echoteam_domain::TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let state = AppState::new(store, crate::hub::Hub::new(), auth, config, None);
        let (_, _, mut rx) = state.hub.register_client(&owner.id);
        while rx.try_recv().is_ok() {}

        let agent = Member::new_agent("newbie", "Newbie", AgentProfile::new("d")).in_workspace(&ws.id);
        state.store.add_member(&agent).unwrap();
        announce_public_channels(&state, &ws.id);

        let mut saw = false;
        while let Ok(frame) = rx.try_recv() {
            if let ServerFrame::ChannelChanged { channel } = frame {
                if channel.id == general.id {
                    assert!(
                        !channel.member_ids.contains(&agent.id),
                        "新成员不该被自动塞进公开频道成员表：{:?}",
                        channel.member_ids
                    );
                    saw = true;
                }
            }
        }
        assert!(saw, "公开频道的变化必须广播给在线客户端");
    }
}
