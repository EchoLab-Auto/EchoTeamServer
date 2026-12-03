//! HTTP API：登录、引导数据、频道、消息、成员、Agent 管理。
//!
//! 约定：
//! - 除 `/api/health`、`/api/server`、`/api/auth/login` 外全部要 Bearer 令牌；
//! - 失败一律返回 `{"code": "...", "message": "..."}` + 合适的状态码，
//!   前端只需处理一种错误形状；
//! - 写操作成功返回**落库后**的实体（含服务端生成的 id/seq），前端不做本地
//!   猜测——乐观更新只用于显示，权威值以响应为准。

use axum::extract::{Path, Query, State};
use axum::http::{request::Parts, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use echoteam_domain::auth::verify_password;
use echoteam_domain::model::{
    AgentCapabilities, AgentProfile, AgentTool, Channel, ChannelKind, Id, Member, MemberKind,
    Message, MessageMeta, MessageState, Presence,
};
use echoteam_domain::protocol::{
    ApiError, BootstrapResponse, CreateChannelRequest, LoginRequest, LoginResponse,
    MessagesResponse, PostMessageRequest, ServerFrame,
};
use serde::{Deserialize, Serialize};

use crate::bootstrap::mint_agent_credential;
use crate::dispatch;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/server", get(server_info))
        .route("/api/auth/login", post(login))
        .route("/api/bootstrap", get(bootstrap))
        .route("/api/members", get(list_members))
        .route("/api/agents", get(list_agents).post(create_agent))
        .route("/api/channels", get(list_channels).post(create_channel))
        .route("/api/channels/{id}/messages", get(list_messages).post(post_message))
}

// ─────────────────────────── 错误形状 ───────────────────────────

pub struct ApiFailure {
    status: StatusCode,
    error: ApiError,
}

impl ApiFailure {
    pub fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            error: ApiError::new(code, message),
        }
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

}

impl IntoResponse for ApiFailure {
    fn into_response(self) -> Response {
        (self.status, Json(self.error)).into_response()
    }
}

impl From<echoteam_domain::StoreError> for ApiFailure {
    fn from(value: echoteam_domain::StoreError) -> Self {
        use echoteam_domain::StoreError;
        match value {
            StoreError::NotFound(what) => ApiFailure::not_found(format!("{what} 不存在")),
            StoreError::Rejected(why) => ApiFailure::bad_request(why),
            StoreError::Io(e) => ApiFailure::new(StatusCode::INTERNAL_SERVER_ERROR, "io", e),
            StoreError::Parse(e) => ApiFailure::new(StatusCode::INTERNAL_SERVER_ERROR, "parse", e),
        }
    }
}

// ─────────────────────────── 鉴权提取器 ───────────────────────────

/// 已鉴权成员。处理函数里拿它即可，不必自己解析头。
pub struct Authed {
    pub member_id: String,
}

impl axum::extract::FromRequestParts<AppState> for Authed {
    type Rejection = ApiFailure;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let token = header
            .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| ApiFailure::unauthorized("缺少 Authorization: Bearer 令牌"))?;
        let claims = state
            .auth
            .verify(token)
            .map_err(|e| ApiFailure::unauthorized(e.to_string()))?;
        // 成员必须仍然存在（被删号后旧令牌立即失效）
        let exists = state
            .store
            .read(|doc| doc.member(&claims.member_id).is_some());
        if !exists {
            return Err(ApiFailure::unauthorized("成员不存在或已被删除"));
        }
        Ok(Authed {
            member_id: claims.member_id,
        })
    }
}

// ─────────────────────────── 基础端点 ───────────────────────────

#[derive(Serialize)]
struct HealthResponse {
    ok: bool,
    clients: usize,
    agents: usize,
    tasks: usize,
    protocol_version: u32,
}

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    let stats = state.hub.stats();
    Json(HealthResponse {
        ok: true,
        clients: stats.clients,
        agents: stats.agents,
        tasks: stats.tasks,
        protocol_version: state.server.protocol_version,
    })
}

async fn server_info(State(state): State<AppState>) -> Json<echoteam_domain::protocol::ServerInfo> {
    Json((*state.server).clone())
}

// ─────────────────────────── 登录 ───────────────────────────

async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiFailure> {
    let found = state.store.read(|doc| {
        let member = doc.member_by_username(&req.username)?.clone();
        let cred = doc
            .credentials
            .iter()
            .find(|c| c.member_id == member.id)?
            .clone();
        Some((member, cred))
    });
    let Some((member, cred)) = found else {
        return Err(ApiFailure::unauthorized("用户名或密码错误"));
    };
    if !verify_password(&req.password, &cred.salt, &cred.hash, cred.iterations) {
        return Err(ApiFailure::unauthorized("用户名或密码错误"));
    }
    if member.is_agent() {
        return Err(ApiFailure::forbidden(
            "Agent 成员不能使用密码登录，请通过 Agent 网关连接",
        ));
    }
    let (token, expires_at) = state.auth.issue(&member.id);
    dispatch::mark_presence(&state, &member.id, Presence::Online);
    let me = state
        .store
        .read(|doc| doc.member(&member.id).cloned())
        .unwrap_or(member);
    tracing::info!(member = %me.username, "登录成功");
    Ok(Json(LoginResponse {
        token,
        expires_at,
        me,
    }))
}

// ─────────────────────────── 引导数据 ───────────────────────────

async fn bootstrap(
    State(state): State<AppState>,
    Authed { member_id }: Authed,
) -> Result<Json<BootstrapResponse>, ApiFailure> {
    let data = state.store.read(|doc| {
        let me = doc.member(&member_id).cloned();
        let workspace = doc.workspace.clone();
        (me, workspace)
    });
    let (Some(me), Some(workspace)) = data else {
        return Err(ApiFailure::not_found("工作区尚未初始化"));
    };
    let (channels, members) = state.store.read(|doc| {
        (
            doc.visible_channels(&member_id),
            doc.members.clone(),
        )
    });
    Ok(Json(BootstrapResponse {
        workspace,
        me,
        channels,
        members,
        server: (*state.server).clone(),
    }))
}

async fn list_members(
    State(state): State<AppState>,
    Authed { .. }: Authed,
) -> Json<Vec<Member>> {
    Json(state.store.read(|doc| doc.members.clone()))
}

async fn list_channels(
    State(state): State<AppState>,
    Authed { member_id }: Authed,
) -> Json<Vec<Channel>> {
    Json(state.store.read(|doc| doc.visible_channels(&member_id)))
}

// ─────────────────────────── 频道 ───────────────────────────

async fn create_channel(
    State(state): State<AppState>,
    Authed { member_id }: Authed,
    Json(req): Json<CreateChannelRequest>,
) -> Result<Json<Channel>, ApiFailure> {
    let name = req.name.trim().to_string();
    if name.is_empty() && req.kind != ChannelKind::Dm {
        return Err(ApiFailure::bad_request("频道名不能为空"));
    }
    let mut member_ids = req.member_ids.clone();
    if !member_ids.contains(&member_id) {
        member_ids.push(member_id.clone());
    }
    if req.kind == ChannelKind::Dm && member_ids.len() != 2 {
        return Err(ApiFailure::bad_request("单聊必须恰好两位成员"));
    }
    // 单聊去重：两人已有 DM 时直接返回旧频道
    if req.kind == ChannelKind::Dm {
        let existing = state.store.read(|doc| {
            doc.channels
                .iter()
                .find(|c| {
                    c.kind == ChannelKind::Dm
                        && member_ids.len() == 2
                        && member_ids.iter().all(|m| c.has_member(m))
                })
                .cloned()
        });
        if let Some(ch) = existing {
            return Ok(Json(ch));
        }
    }
    // 成员必须存在
    for id in &member_ids {
        if state.store.read(|doc| doc.member(id).is_none()) {
            return Err(ApiFailure::bad_request(format!("成员 {id} 不存在")));
        }
    }
    let display_name = if req.kind == ChannelKind::Dm && name.is_empty() {
        dm_name(&state, &member_id, &member_ids)
    } else {
        name
    };
    let channel = state
        .store
        .mutate(|doc| doc.create_channel(&display_name, req.kind, member_ids))?;
    if !req.topic.is_empty() {
        let mut ch = channel.clone();
        ch.topic = req.topic;
        state.store.mutate(|doc| {
            if let Some(slot) = doc.channel_mut(&ch.id) {
                *slot = ch.clone();
            }
            Ok(())
        })?;
        state
            .hub
            .broadcast(&ServerFrame::ChannelChanged { channel: ch.clone() });
        return Ok(Json(ch));
    }
    state
        .hub
        .broadcast(&ServerFrame::ChannelChanged { channel: channel.clone() });
    Ok(Json(channel))
}

fn dm_name(state: &AppState, me: &str, members: &[Id]) -> String {
    state.store.read(|doc| {
        let other = members.iter().find(|m| m.as_str() != me);
        match other.and_then(|id| doc.member(id)) {
            Some(m) => m.display_name.clone(),
            None => "单聊".to_string(),
        }
    })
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
    Authed { member_id }: Authed,
    Path(channel_id): Path<String>,
    Query(q): Query<MessagesQuery>,
) -> Result<Json<MessagesResponse>, ApiFailure> {
    let visible = state.store.read(|doc| {
        doc.visible_channels(&member_id)
            .iter()
            .any(|c| c.id == channel_id)
    });
    if !visible {
        return Err(ApiFailure::not_found("频道不存在或无权访问"));
    }
    let (messages, has_more) = state.store.read(|doc| {
        doc.channel_messages(&channel_id, q.before_seq, q.limit.unwrap_or(50))
    });
    Ok(Json(MessagesResponse {
        channel_id,
        messages,
        has_more,
    }))
}

async fn post_message(
    State(state): State<AppState>,
    Authed { member_id }: Authed,
    Path(channel_id): Path<String>,
    Json(req): Json<PostMessageRequest>,
) -> Result<Json<Message>, ApiFailure> {
    if !dispatch::can_post(&state, &member_id, &channel_id) {
        return Err(ApiFailure::forbidden("无权在该频道发言"));
    }
    let blocks = dispatch::blocks_from_input(req.blocks, req.text);
    if blocks.is_empty() {
        return Err(ApiFailure::bad_request("消息内容为空"));
    }
    let meta = MessageMeta {
        client_msg_id: req.client_msg_id,
        ..Default::default()
    };
    let message = state.store.mutate(|doc| {
        doc.push_message(
            &channel_id,
            &member_id,
            blocks,
            MessageState::Final,
            req.reply_to,
            meta,
        )
    })?;
    dispatch::announce_message(&state, &message);
    let channel = state.store.read(|doc| doc.channel(&channel_id).cloned());
    if let Some(ch) = channel {
        dispatch::wake_agents(&state, &ch, &message);
    }
    Ok(Json(message))
}

// ─────────────────────────── Agent 管理 ───────────────────────────

#[derive(Debug, Deserialize)]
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
}

#[derive(Debug, Serialize)]
struct CreateAgentResponse {
    me: Member,
    /// 明文令牌，只在创建时返回一次。
    token: String,
}

async fn create_agent(
    State(state): State<AppState>,
    Authed { member_id }: Authed,
    Json(req): Json<CreateAgentRequest>,
) -> Result<Json<CreateAgentResponse>, ApiFailure> {
    let is_owner = state.store.read(|doc| {
        doc.workspace
            .as_ref()
            .map(|w| w.owner_id == member_id)
            .unwrap_or(false)
    });
    if !is_owner {
        return Err(ApiFailure::forbidden("只有工作区所有者可以创建 Agent"));
    }
    let username = req.username.trim().to_string();
    if username.is_empty() || !username.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(ApiFailure::bad_request(
            "用户名只能包含字母、数字、下划线与连字符",
        ));
    }
    let profile = AgentProfile {
        description: req.description,
        model: req.model,
        capabilities: req.capabilities.unwrap_or_default(),
        tools: req.tools.unwrap_or_default(),
        subscriptions: Vec::new(),
    };
    let display = req.display_name.unwrap_or_else(|| username.clone());
    let agent = Member::new_agent(&username, &display, profile);
    let agent_id = agent.id.clone();
    let (token, cred) = mint_agent_credential(&agent_id);
    let created = state.store.mutate(|doc| {
        let created = doc.add_member(agent)?.clone();
        doc.agent_credentials.push(cred);
        Ok(created)
    })?;
    tracing::info!(agent = %created.username, "创建 Agent");
    Ok(Json(CreateAgentResponse {
        me: created,
        token,
    }))
}

#[derive(Debug, Serialize)]
struct AgentSummary {
    member: Member,
    online: bool,
    active_tasks: u32,
}

async fn list_agents(
    State(state): State<AppState>,
    Authed { .. }: Authed,
) -> Json<Vec<AgentSummary>> {
    let agents: Vec<Member> = state.store.read(|doc| {
        doc.members
            .iter()
            .filter(|m| m.kind == MemberKind::Agent)
            .cloned()
            .collect()
    });
    let list = agents
        .into_iter()
        .map(|member| AgentSummary {
            online: state.hub.agent_online(&member.id),
            active_tasks: state.hub.agent_active_tasks(&member.id),
            member,
        })
        .collect();
    Json(list)
}
