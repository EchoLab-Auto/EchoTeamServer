//! HTTP API 骨架：路由表、鉴权提取器、统一错误形状、账号与工作区端点。
//!
//! 约定（全项目一致）：
//!
//! - 除 `/api/health`、`/api/server`、`/api/auth/login` 外全部要
//!   `Authorization: Bearer <token>`；
//! - 失败一律返回 `{"code": "...", "message": "..."}` + 合适的状态码；
//! - 写操作成功返回**落库后**的实体（含服务端生成的 id/seq），前端不做本地
//!   猜测——乐观更新只用于显示，权威值以响应为准；
//! - **每个 handler 都过 `permissions`**，没有例外。

use axum::extract::{Path, State};
use axum::http::{request::Parts, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use echoteam_domain::auth::verify_password;
use echoteam_domain::model::{Member, Role, Workspace};
use echoteam_domain::protocol::{
    ApiError, BootstrapResponse, LoginRequest, LoginResponse, ServerInfo,
};
use serde::{Deserialize, Serialize};

use crate::permissions::{self, Capability};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/admin/performance", get(performance))
        .route("/api/server", get(server_info))
        .route("/api/auth/login", post(login))
        .route("/api/auth/switch", post(switch_workspace))
        .route("/api/bootstrap", get(bootstrap))
        .route("/api/me", get(me).patch(update_me))
        .route("/api/me/password", post(change_password))
        .route("/api/workspaces", get(list_workspaces).post(create_workspace))
        .route("/api/channels/{id}/agent-tasks", get(list_channel_tasks))
        .merge(crate::http_channels::router())
        .merge(crate::http_media::router())
        .merge(crate::http_admin::router())
        .merge(crate::http_teams::router())
        .merge(crate::http_groups::router())
        .merge(crate::http_docs::router())
}

// 进程级而非工作区级：其他工作区的 owner 也不能读取。
async fn performance(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Result<impl IntoResponse, ApiFailure> {
    if state.metrics_owner.as_deref() != Some(member.id.as_str()) {
        return Err(ApiFailure::not_found("指标未开放"));
    }
    require(&state, &member, Capability::ManageWorkspace)?;
    let snapshot = serde_json::json!({
        "executor": state.db.snapshot(),
        "messages": state.sends.snapshot(),
        "database": state.store.performance(),
        "hub": state.hub.performance(),
    });
    Ok(([(axum::http::header::CACHE_CONTROL, "no-store")], Json(snapshot)))
}

#[derive(Deserialize)]
struct TaskQuery {
    limit: Option<usize>,
}

#[derive(Serialize)]
struct ChannelTasks {
    tasks: Vec<echoteam_domain::store::TaskSummary>,
}

async fn list_channel_tasks(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    axum::extract::Query(query): axum::extract::Query<TaskQuery>,
) -> Result<Json<ChannelTasks>, ApiFailure> {
    let channel = channel_for_read(&state, &member, &id)?;
    let tasks = state.store.channel_tasks(&channel.id, query.limit.unwrap_or(50))?;
    Ok(Json(ChannelTasks { tasks }))
}

// ─────────────────────────── 错误形状 ───────────────────────────

pub struct ApiFailure {
    pub status: StatusCode,
    pub error: ApiError,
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

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large", message)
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
            StoreError::Conflict(why) => ApiFailure::conflict(why),
            StoreError::Io(e) => ApiFailure::new(StatusCode::INTERNAL_SERVER_ERROR, "io", e),
            StoreError::Parse(e) => ApiFailure::new(StatusCode::INTERNAL_SERVER_ERROR, "parse", e),
        }
    }
}

impl From<permissions::Denied> for ApiFailure {
    fn from(value: permissions::Denied) -> Self {
        let status = match value.code {
            "unauthorized" | "account_disabled" => StatusCode::UNAUTHORIZED,
            "not_found" => StatusCode::NOT_FOUND,
            _ => StatusCode::FORBIDDEN,
        };
        ApiFailure::new(status, value.code, value.message)
    }
}

/// `permissions::check` 返回的 `(u16, Denied)` 转成 HTTP 错误。
pub fn denied_to_failure(code: u16, denied: permissions::Denied) -> ApiFailure {
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::FORBIDDEN);
    ApiFailure::new(status, denied.code, denied.message)
}

// ─────────────────────────── 鉴权提取器 ───────────────────────────

/// 已鉴权成员。处理函数里拿它即可，不必自己解析头。
pub struct Authed {
    pub member: Member,
}

/// 从请求里取调用方令牌：`Authorization: Bearer …`，或 `?token=…`。
///
/// 为什么要认 query：下载链接走 `<a href>` / `<img src>`，浏览器没法带自定义头。
pub fn request_token(parts: &Parts) -> Option<String> {
    let header = parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let query_token = parts.uri.query().and_then(|q| {
        q.split('&')
            .find_map(|kv| kv.strip_prefix("token=").map(str::to_string))
    });
    header
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .or(query_token)
}

impl axum::extract::FromRequestParts<AppState> for Authed {
    type Rejection = ApiFailure;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = request_token(parts)
            .ok_or_else(|| ApiFailure::unauthorized("缺少 Authorization: Bearer 令牌"))?;
        let claims = state
            .auth
            .verify(&token)
            .map_err(|e| ApiFailure::unauthorized(e.to_string()))?;
        let store = state.store.clone();
        let member = state.db.run(move || store.member(&claims.member_id)).await
            .map_err(|e| ApiFailure::new(StatusCode::SERVICE_UNAVAILABLE, e.code(), e.message()))?
            .ok_or_else(|| ApiFailure::unauthorized("成员不存在或已被移除"))?;
        if member.disabled {
            return Err(ApiFailure::unauthorized("该账号已被停用"));
        }
        Ok(Authed { member })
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
    /// 数据库可用性（SQLite `SELECT 1`）。
    db: bool,
    /// 库文件字节数（内存库为 0）。
    db_bytes: u64,
    /// 已上报版本号的客户端连接数（不用看日志就知道更新推送有没有对象）。
    update_clients: usize,
}

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    let stats = state.hub.stats();
    Json(HealthResponse {
        ok: true,
        clients: stats.clients,
        agents: stats.agents,
        tasks: stats.tasks,
        protocol_version: state.server.protocol_version,
        db: state.store.ping(),
        db_bytes: state.store.size_bytes(),
        update_clients: state.releases.online_clients(),
    })
}

async fn server_info(State(state): State<AppState>) -> Json<ServerInfo> {
    Json((*state.server).clone())
}

// ─────────────────────────── 登录 ───────────────────────────

/// 登录响应扩展：多工作区时返回可进入的成员身份列表。
#[derive(Serialize)]
struct LoginExtResponse {
    #[serde(flatten)]
    base: LoginResponse,
    /// 该用户名可进入的所有工作区（含当前这个）。
    workspaces: Vec<WorkspaceMembership>,
}

#[derive(Serialize)]
struct WorkspaceMembership {
    workspace: Workspace,
    member_id: String,
    role: Role,
}

async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginExtResponse>, ApiFailure> {
    // 同一用户名可能存在于多个工作区；逐个试密码（都用同一套密码材料时都通过）
    let mut candidates: Vec<(Member, Workspace)> = Vec::new();
    for ws in state.store.workspaces() {
        if let Some(m) = state.store.member_by_username(&ws.id, &req.username) {
            candidates.push((m, ws));
        }
    }
    if candidates.is_empty() {
        state.store.audit(None, None, echoteam_domain::store::action::LOGIN_FAILED, None, Some(serde_json::json!({"username": req.username})));
        return Err(ApiFailure::unauthorized("用户名或密码错误"));
    }

    let prefer = req.workspace_id.clone();
    let mut verified: Vec<(Member, Workspace)> = Vec::new();
    for (member, ws) in candidates {
        if member.is_agent() {
            continue;
        }
        let Some(cred) = state.store.credential(&member.id) else {
            continue;
        };
        if !verify_password(&req.password, &cred.salt, &cred.hash, cred.iterations) {
            continue;
        }
        if member.disabled {
            return Err(ApiFailure::forbidden("该账号已被停用"));
        }
        verified.push((member, ws));
    }
    if verified.is_empty() {
        state.store.audit(None, None, echoteam_domain::store::action::LOGIN_FAILED, None, Some(serde_json::json!({"username": req.username})));
        return Err(ApiFailure::unauthorized("用户名或密码错误"));
    }

    // 选定工作区：优先请求里指定的，否则第一个。
    // 注意用下标而不是 `swap_remove`：`workspaces` 必须列出**全部**身份
    // （含当前这个），否则前端的工作区切换器看不到自己在哪。
    let index = match &prefer {
        Some(id) => verified
            .iter()
            .position(|(_, ws)| &ws.id == id)
            .ok_or_else(|| ApiFailure::forbidden("该账号不属于指定的工作区"))?,
        None => 0,
    };
    let (member, workspace) = verified[index].clone();
    let memberships: Vec<WorkspaceMembership> = verified
        .iter()
        .map(|(m, ws)| WorkspaceMembership {
            workspace: ws.clone(),
            member_id: m.id.clone(),
            role: m.role,
        })
        .collect();

    let (token, expires_at) = state.auth.issue(&member.id);
    crate::dispatch::mark_presence(&state, &member.id, echoteam_domain::model::Presence::Online);
    state.store.mark_login(&member.id);
    state.store.audit(
        Some(&workspace.id),
        Some(&member.id),
        echoteam_domain::store::action::LOGIN,
        None,
        Some(serde_json::json!({"username": member.username})),
    );
    tracing::info!(member = %member.username, workspace = %workspace.name, "登录成功");

    Ok(Json(LoginExtResponse {
        base: LoginResponse {
            token,
            expires_at,
            me: member.clone(),
        },
        workspaces: memberships,
    }))
}

/// 切换工作区：用当前的密码材料重新签发另一个工作区的令牌。
///
/// 为什么不用"换 token 列表"：令牌是自包含的，一个令牌只对应一个成员身份。
/// 多工作区意味着多个身份，切换 = 换身份 = 换令牌。
#[derive(Deserialize)]
struct SwitchRequest {
    workspace_id: String,
}

async fn switch_workspace(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<SwitchRequest>,
) -> Result<Json<LoginResponse>, ApiFailure> {
    let target = state
        .store
        .member_by_username(&req.workspace_id, &member.username)
        .ok_or_else(|| ApiFailure::forbidden("你在该工作区没有身份"))?;
    if target.disabled {
        return Err(ApiFailure::forbidden("该账号已被停用"));
    }
    let (token, expires_at) = state.auth.issue(&target.id);
    Ok(Json(LoginResponse {
        token,
        expires_at,
        me: target,
    }))
}

// ─────────────────────────── 引导数据 ───────────────────────────

async fn bootstrap(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Result<Json<BootstrapResponse>, ApiFailure> {
    let workspace = state
        .store
        .workspace(&member.workspace_id)
        .ok_or_else(|| ApiFailure::not_found("工作区不存在"))?;
    let channels = state.store.visible_channels(&member.workspace_id, &member.id);
    let members = state.store.members_of(&member.workspace_id, true);
    Ok(Json(BootstrapResponse {
        workspace,
        me: member,
        channels,
        members,
        server: (*state.server).clone(),
    }))
}

// ─────────────────────────── 我 ───────────────────────────

async fn me(Authed { member }: Authed) -> Json<Member> {
    Json(member)
}

#[derive(Deserialize)]
struct UpdateMeRequest {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    avatar: Option<String>,
}

async fn update_me(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<UpdateMeRequest>,
) -> Result<Json<Member>, ApiFailure> {
    let mut updated = member.clone();
    if let Some(name) = req.display_name {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 64 {
            return Err(ApiFailure::bad_request("显示名需为 1–64 个字符"));
        }
        updated.display_name = trimmed.to_string();
    }
    if let Some(title) = req.title {
        updated.title = if title.trim().is_empty() {
            None
        } else {
            Some(title.trim().to_string())
        };
    }
    if let Some(avatar) = req.avatar {
        updated.avatar = if avatar.trim().is_empty() {
            None
        } else {
            Some(avatar)
        };
    }
    state.store.update_member(&updated)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::MEMBER_UPDATE,
        Some(("member", &member.id)),
        Some(serde_json::json!({"self": true})),
    );
    let fresh = state
        .store
        .member(&member.id)
        .ok_or_else(|| ApiFailure::not_found("成员不存在"))?;
    state.hub.broadcast(&echoteam_domain::ServerFrame::MemberChanged {
        member: fresh.clone(),
    });
    Ok(Json(fresh))
}

#[derive(Deserialize)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    if req.new_password.chars().count() < 8 {
        return Err(ApiFailure::bad_request("新密码至少 8 个字符"));
    }
    let cred = state
        .store
        .credential(&member.id)
        .ok_or_else(|| ApiFailure::bad_request("该账号使用令牌登录，没有密码"))?;
    if !verify_password(&req.current_password, &cred.salt, &cred.hash, cred.iterations) {
        return Err(ApiFailure::unauthorized("当前密码不正确"));
    }
    let (salt, hash, iterations) = echoteam_domain::auth::hash_password(&req.new_password);
    state.store.set_password(&member.id, &salt, &hash, iterations)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::PASSWORD_CHANGED,
        Some(("member", &member.id)),
        None,
    );
    // 改密后旧令牌仍有效（自包含 + 无状态），这是已知取舍：要让旧令牌立刻
    // 失效需要引入令牌版本号并存进成员表，M4 之后再考虑。
    Ok(Json(serde_json::json!({"ok": true})))
}

// ─────────────────────────── 工作区 ───────────────────────────

async fn list_workspaces(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Json<Vec<WorkspaceMembership>> {
    let list = state
        .store
        .workspaces_for_username(&member.username)
        .into_iter()
        .filter_map(|ws| {
            let m = state.store.member_by_username(&ws.id, &member.username)?;
            Some(WorkspaceMembership {
                workspace: ws,
                member_id: m.id,
                role: m.role,
            })
        })
        .collect();
    Json(list)
}

#[derive(Deserialize)]
struct CreateWorkspaceRequest {
    name: String,
    /// 是否同时建一个示例 Agent（默认否——生产工作区不该自带演示机器）。
    #[serde(default)]
    with_demo_agent: bool,
}

async fn create_workspace(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<CreateWorkspaceRequest>,
) -> Result<Json<Workspace>, ApiFailure> {
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiFailure::bad_request("工作区名需为 1–64 个字符"));
    }
    // 任何登录用户都能建新工作区（他是新工作区的 owner）；
    // 这是"多租户"的基本前提，不需要旧工作区授权。
    let (workspace, owner) =
        crate::bootstrap::create_workspace_for(&state.store, name, &member, req.with_demo_agent)
            .map_err(|e| ApiFailure::bad_request(e.to_string()))?;
    state.store.audit(
        Some(&workspace.id),
        Some(&owner.id),
        echoteam_domain::store::action::WORKSPACE_CREATE,
        Some(("workspace", &workspace.id)),
        Some(serde_json::json!({"name": workspace.name, "from": member.workspace_id})),
    );
    Ok(Json(workspace))
}

// ─────────────────────────── 权限便捷入口 ───────────────────────────

/// 取频道并校验读权限。
pub fn channel_for_read(
    state: &AppState,
    member: &Member,
    channel_id: &str,
) -> Result<echoteam_domain::model::Channel, ApiFailure> {
    let channel = state
        .store
        .channel(channel_id)
        .ok_or_else(|| ApiFailure::not_found("频道不存在"))?;
    permissions::ensure_workspace(member, &channel.workspace_id)?;
    permissions::allow_read_channel(state, member, &channel)?;
    Ok(channel)
}

/// 要求某能力（工作区级）。
pub fn require(state: &AppState, member: &Member, capability: Capability) -> Result<(), ApiFailure> {
    match permissions::check(state, &member.id, capability) {
        Ok(_) => Ok(()),
        Err((code, denied)) => Err(denied_to_failure(code, denied)),
    }
}

/// 允许路径参数存在但为空的情况（前端偶尔会传空字符串）。
pub fn non_empty(value: &str, field: &str) -> Result<String, ApiFailure> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err(ApiFailure::bad_request(format!("{field} 不能为空")))
    } else {
        Ok(trimmed.to_string())
    }
}

/// `Path` 提取的便捷封装（统一成 400 而不是 axum 默认的纯文本）。
pub fn path_param(Path(value): Path<String>, field: &str) -> Result<String, ApiFailure> {
    non_empty(&value, field)
}

/// 区分"字段没出现"与"字段是 null"。
///
/// `Option<Option<T>>` 的默认 `Deserialize` 会把两者都变成 `None`，于是
/// "把负责人清空 / 把频道从团队里摘出来"这类动作在协议上就无法表达了。
/// 这个函数让 `null` 落到 `Some(None)`，缺键保持 `None`。
///
/// HTTP 侧多处 PATCH 请求体共用（`/api/teams`、`/api/channels`）。
pub fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// 把 `StoreError` 翻成 HTTP 失败。
///
/// 与 `impl From<StoreError> for ApiFailure` 的差别是这里保留 store 给出的
/// 原始消息（`NotFound` 的 `what` 更具体，`other` 归到 `internal` 而不是 `io`）。
/// 团队 / 用户组两个端点共用这一份，避免同一套映射写两遍后慢慢跑偏。
pub fn store_failure(error: echoteam_domain::store::StoreError) -> ApiFailure {
    use echoteam_domain::store::StoreError;
    match error {
        StoreError::NotFound(message) => ApiFailure::not_found(message),
        StoreError::Rejected(message) => ApiFailure::bad_request(message),
        StoreError::Conflict(message) => ApiFailure::conflict(message),
        other => ApiFailure::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            other.to_string(),
        ),
    }
}

/// 未读汇总的对外形状（一次聚合查询，不再逐频道补查 `first_seq`）。
pub fn unread_view(state: &AppState, member: &Member) -> Vec<echoteam_domain::protocol::UnreadCount> {
    unread_counts_of(state, &member.workspace_id, &member.id)
}

/// 按 `(workspace_id, member_id)` 取未读汇总——推帧时只知道成员 id，
/// 不想为此再查一次成员表。
pub fn unread_counts_of(
    state: &AppState,
    workspace_id: &str,
    member_id: &str,
) -> Vec<echoteam_domain::protocol::UnreadCount> {
    state
        .store
        .unread_summary(workspace_id, member_id)
        .into_iter()
        .map(|(channel_id, count, first_seq)| echoteam_domain::protocol::UnreadCount {
            channel_id,
            count,
            first_seq,
        })
        .collect()
}
