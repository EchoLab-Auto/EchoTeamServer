//! 用户组（跨部门的扁平集合）HTTP 端点。
//!
//! # 与 `/api/teams` 的关系
//!
//! **两套独立的 API，不合并。** 用户组没有层级、没有负责人、删除不级联，
//! 名称是全组织唯一而不是同级唯一——把两者塞进同一组端点会让每个 handler
//! 都要先判断"这是团队还是用户组"，而返回形状又不同（`TeamView` 有
//! `parent_id` / `lead`，`GroupView` 没有）。
//!
//! # 端点
//!
//! | 方法 | 路径 |
//! |---|---|
//! | GET / POST | `/api/groups` |
//! | PATCH / DELETE | `/api/groups/{id}` |
//! | GET / POST | `/api/groups/{id}/members` |
//! | DELETE | `/api/groups/{id}/members/{member_id}` |

use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use echoteam_domain::model::Member;
use echoteam_domain::protocol::GroupView;
use serde::Deserialize;

use crate::http::{require, ApiFailure, Authed};
use crate::permissions::Capability;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/groups", get(list_groups).post(create_group))
        .route(
            "/api/groups/{id}",
            axum::routing::patch(update_group).delete(delete_group),
        )
        .route("/api/groups/{id}/members", get(list_members).post(add_member))
        .route(
            "/api/groups/{id}/members/{member_id}",
            axum::routing::delete(remove_member),
        )
}

async fn list_groups(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Result<Json<Vec<GroupView>>, ApiFailure> {
    Ok(Json(views_of(&state, &member.workspace_id)))
}

#[derive(Debug, Deserialize)]
struct CreateGroupRequest {
    name: String,
    #[serde(default)]
    description: Option<String>,
}

async fn create_group(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<CreateGroupRequest>,
) -> Result<Json<GroupView>, ApiFailure> {
    require(&state, &member, Capability::ManageTeams)?;
    let group = state
        .store
        .create_group(&member.workspace_id, &req.name)
        .map_err(store_failure)?;
    let group = if let Some(description) = req.description {
        state
            .store
            .update_group(&group.id, None, Some(&description))
            .map_err(store_failure)?
    } else {
        group
    };
    Ok(Json(GroupView {
        id: group.id,
        name: group.name,
        description: group.description,
        member_count: 0,
        created_at: group.created_at,
    }))
}

#[derive(Debug, Deserialize)]
struct UpdateGroupRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

async fn update_group(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<UpdateGroupRequest>,
) -> Result<Json<GroupView>, ApiFailure> {
    require(&state, &member, Capability::ManageTeams)?;
    let group = load_group(&state, &member, &id)?;
    let updated = state
        .store
        .update_group(&group.id, req.name.as_deref(), req.description.as_deref())
        .map_err(store_failure)?;
    Ok(Json(view_of(
        &state,
        &updated,
        &counts_of(&state, &member.workspace_id),
    )))
}

async fn delete_group(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    require(&state, &member, Capability::ManageTeams)?;
    let group = load_group(&state, &member, &id)?;
    state.store.delete_group(&group.id).map_err(store_failure)?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

async fn list_members(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<Vec<Member>>, ApiFailure> {
    let group = load_group(&state, &member, &id)?;
    Ok(Json(members_of(&state, &group.id)))
}

#[derive(Debug, Deserialize)]
struct AddMemberRequest {
    member_id: String,
}

async fn add_member(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Json<Vec<Member>>, ApiFailure> {
    require(&state, &member, Capability::ManageTeams)?;
    let group = load_group(&state, &member, &id)?;
    state
        .store
        .add_group_member(&group.id, &req.member_id)
        .map_err(store_failure)?;
    Ok(Json(members_of(&state, &group.id)))
}

async fn remove_member(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path((id, member_id)): Path<(String, String)>,
) -> Result<Json<Vec<Member>>, ApiFailure> {
    require(&state, &member, Capability::ManageTeams)?;
    let group = load_group(&state, &member, &id)?;
    state
        .store
        .remove_group_member(&group.id, &member_id)
        .map_err(store_failure)?;
    Ok(Json(members_of(&state, &group.id)))
}

// ─────────────────────────── 内部 ───────────────────────────

fn load_group(
    state: &AppState,
    member: &Member,
    id: &str,
) -> Result<echoteam_domain::model::UserGroup, ApiFailure> {
    let group = state
        .store
        .group(id)
        .ok_or_else(|| ApiFailure::not_found("用户组不存在"))?;
    // 跨组织按"不存在"回 404：403 等于承认这个 id 存在
    if group.workspace_id != member.workspace_id {
        return Err(ApiFailure::not_found("用户组不存在"));
    }
    Ok(group)
}

fn members_of(state: &AppState, group_id: &str) -> Vec<Member> {
    state
        .store
        .group_member_ids(group_id)
        .into_iter()
        .filter_map(|member_id| state.store.member(&member_id))
        .collect()
}

fn counts_of(
    state: &AppState,
    workspace_id: &str,
) -> std::collections::HashMap<String, usize> {
    state
        .store
        .group_member_counts(workspace_id)
        .into_iter()
        .map(|count| (count.group_id, count.members))
        .collect()
}

fn views_of(state: &AppState, workspace_id: &str) -> Vec<GroupView> {
    let counts = counts_of(state, workspace_id);
    state
        .store
        .groups_of(workspace_id)
        .iter()
        .map(|group| view_of(state, group, &counts))
        .collect()
}

fn view_of(
    state: &AppState,
    group: &echoteam_domain::model::UserGroup,
    counts: &std::collections::HashMap<String, usize>,
) -> GroupView {
    let _ = state;
    GroupView {
        id: group.id.clone(),
        name: group.name.clone(),
        description: group.description.clone(),
        member_count: counts.get(&group.id).copied().unwrap_or(0),
        created_at: group.created_at,
    }
}

fn store_failure(error: echoteam_domain::store::StoreError) -> ApiFailure {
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
