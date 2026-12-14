//! 团队（组织的部门树）HTTP 端点。
//!
//! # 六个端点
//!
//! | 方法 | 路径 | 语义 |
//! |---|---|---|
//! | GET | `/api/teams` | 组织里全部团队（扁平，带成员数与负责人） |
//! | POST | `/api/teams` | 建团队（可带 `parent_id`） |
//! | PATCH | `/api/teams/{id}` | 改名 / 改描述 / 换负责人 / 移动 |
//! | DELETE | `/api/teams/{id}` | 删团队（级联子团队，成员不动） |
//! | GET | `/api/teams/{id}/members` | 该团队的直接成员 |
//! | POST/DELETE | `/api/teams/{id}/members` | 加 / 移成员 |
//!
//! # 为什么返回扁平列表而不是嵌套树
//!
//! 建树是纯展示逻辑，客户端本来就要按 `parent_id` 建索引（拖拽、折叠、按节点
//! 过滤都要那张表）。服务端再嵌一层等于把同样的工作做两遍，还让"只取某个子树"
//! 变成一次额外请求。扁平 + `parent_id` 是飞书开放平台同款做法。
//!
//! # 越权一律 403，且理由原样返回
//!
//! `permissions::require` 的拒绝消息直接给用户看（它是人话，不是错误码），
//! 前端不做文案改写——两端口径一旦分叉，排障时就得同时看两边。

use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use echoteam_domain::model::{Id, Member, Team};
use echoteam_domain::protocol::TeamView;
use echoteam_domain::store::TeamPatch;
use serde::Deserialize;

use crate::http::{ApiFailure, Authed};
use crate::permissions::Capability;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/teams", get(list_teams).post(create_team))
        .route(
            "/api/teams/{id}",
            axum::routing::patch(update_team).delete(delete_team),
        )
        .route("/api/teams/{id}/members", get(list_members).post(add_member))
        .route("/api/teams/{id}/members/{member_id}", axum::routing::delete(remove_member))
}

// ─────────────────────────── 读 ───────────────────────────

async fn list_teams(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Result<Json<Vec<TeamView>>, ApiFailure> {
    Ok(Json(views_of(&state, &member.workspace_id)))
}

async fn list_members(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<Vec<Member>>, ApiFailure> {
    let team = load_team(&state, &member, &id)?;
    let members: Vec<Member> = state
        .store
        .team_member_ids(&team.id)
        .into_iter()
        .filter_map(|member_id| state.store.member(&member_id))
        .collect();
    Ok(Json(members))
}

// ─────────────────────────── 写 ───────────────────────────

#[derive(Debug, Deserialize)]
struct CreateTeamRequest {
    name: String,
    #[serde(default)]
    parent_id: Option<Id>,
    #[serde(default)]
    description: Option<String>,
}

async fn create_team(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<CreateTeamRequest>,
) -> Result<Json<TeamView>, ApiFailure> {
    crate::http::require(&state, &member, Capability::ManageTeams)?;

    let team = state
        .store
        .create_team(
            &member.workspace_id,
            &req.name,
            req.parent_id.as_deref(),
        )
        .map_err(store_failure)?;

    // 描述单独走一次 patch，而不是让 `create_team` 多一个参数：
    // 建团队的必填项只有名字，描述是可选修饰，两个签名混在一起会让
    // "建"和"改"的字段集合产生第二份定义。
    let team = if let Some(description) = req.description {
        state
            .store
            .update_team(TeamPatch {
                description: Some(&description),
                ..TeamPatch::new(&team.id)
            })
            .map_err(store_failure)?
    } else {
        team
    };

    Ok(Json(view_of(&state, &team, &counts_of(&state, &member.workspace_id))))
}

#[derive(Debug, Deserialize)]
struct UpdateTeamRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    /// 换负责人。**没有**这个键 = 不改；`null` = 清空；字符串 = 设成它。
    ///
    /// 用 `Option<Option<String>>` 才能区分"没传"和"传了 null"——JSON 里
    /// 两者都是 `None` 时，换负责人这个动作就没法表达了。
    #[serde(default, deserialize_with = "double_option")]
    lead_id: Option<Option<String>>,
    /// 移动团队。语义同上：没传 = 不动；`null` = 提到顶层。
    #[serde(default, deserialize_with = "double_option")]
    parent_id: Option<Option<String>>,
}

async fn update_team(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<UpdateTeamRequest>,
) -> Result<Json<TeamView>, ApiFailure> {
    crate::http::require(&state, &member, Capability::ManageTeams)?;
    let team = load_team(&state, &member, &id)?;

    let updated = state
        .store
        .update_team(TeamPatch {
            name: req.name.as_deref(),
            description: req.description.as_deref(),
            lead: req.lead_id.as_ref().map(|value| value.as_deref()),
            parent: req.parent_id.as_ref().map(|value| value.as_deref()),
            ..TeamPatch::new(&team.id)
        })
        .map_err(store_failure)?;

    Ok(Json(view_of(
        &state,
        &updated,
        &counts_of(&state, &member.workspace_id),
    )))
}

async fn delete_team(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    crate::http::require(&state, &member, Capability::ManageTeams)?;
    let team = load_team(&state, &member, &id)?;

    let removed = state.store.delete_team(&team.id).map_err(store_failure)?;
    // 把"连带删了几个"如实告诉前端：删一个中间节点会带走整棵子树，
    // 用户需要知道刚刚发生了什么。
    Ok(Json(serde_json::json!({
        "deleted": removed,
        "removed_sub_teams": removed.saturating_sub(1),
    })))
}

#[derive(Debug, Deserialize)]
struct AddMemberRequest {
    member_id: Id,
}

async fn add_member(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Json<Vec<Member>>, ApiFailure> {
    crate::http::require(&state, &member, Capability::ManageTeams)?;
    let team = load_team(&state, &member, &id)?;

    state
        .store
        .add_team_member(&team.id, &req.member_id)
        .map_err(store_failure)?;

    // 返回最新成员列表而不是 204：客户端刚点完"加入"，下一步就要显示
    // 这个人，再发一次 GET 是多余往返。
    let members: Vec<Member> = state
        .store
        .team_member_ids(&team.id)
        .into_iter()
        .filter_map(|member_id| state.store.member(&member_id))
        .collect();
    Ok(Json(members))
}

async fn remove_member(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path((id, member_id)): Path<(String, String)>,
) -> Result<Json<Vec<Member>>, ApiFailure> {
    crate::http::require(&state, &member, Capability::ManageTeams)?;
    let team = load_team(&state, &member, &id)?;

    state
        .store
        .remove_team_member(&team.id, &member_id)
        .map_err(store_failure)?;

    Ok(Json(
        state
            .store
            .team_member_ids(&team.id)
            .into_iter()
            .filter_map(|member_id| state.store.member(&member_id))
            .collect(),
    ))
}

// ─────────────────────────── 内部 ───────────────────────────

/// 取团队并校验它属于调用方的组织。
///
/// 跨组织**一律按"不存在"回 404**，不回 403：403 等于承认"这个 id 存在，
/// 只是不给你看"，那就把别家公司的团队 id 变成可探测的资源。
fn load_team(state: &AppState, member: &Member, id: &str) -> Result<Team, ApiFailure> {
    let team = state
        .store
        .team(id)
        .ok_or_else(|| ApiFailure::not_found("团队不存在"))?;
    if team.workspace_id != member.workspace_id {
        return Err(ApiFailure::not_found("团队不存在"));
    }
    Ok(team)
}

fn counts_of(state: &AppState, workspace_id: &str) -> std::collections::HashMap<String, usize> {
    state
        .store
        .team_member_counts(workspace_id)
        .into_iter()
        .map(|count| (count.team_id, count.direct))
        .collect()
}

fn views_of(state: &AppState, workspace_id: &str) -> Vec<TeamView> {
    let counts = counts_of(state, workspace_id);
    state
        .store
        .teams_of(workspace_id)
        .iter()
        .map(|team| view_of(state, team, &counts))
        .collect()
}

fn view_of(
    state: &AppState,
    team: &Team,
    counts: &std::collections::HashMap<String, usize>,
) -> TeamView {
    TeamView {
        id: team.id.clone(),
        parent_id: team.parent_id.clone(),
        name: team.name.clone(),
        description: team.description.clone(),
        position: team.position,
        lead: team
            .lead_id
            .as_deref()
            .and_then(|lead_id| state.store.member(lead_id)),
        member_count: counts.get(&team.id).copied().unwrap_or(0),
        created_at: team.created_at,
    }
}

fn store_failure(error: echoteam_domain::store::StoreError) -> ApiFailure {
    use echoteam_domain::store::StoreError;
    match error {
        StoreError::NotFound(message) => ApiFailure::not_found(message),
        StoreError::Rejected(message) => ApiFailure::bad_request(message),
        StoreError::Conflict(message) => ApiFailure::conflict(message),
        other => ApiFailure::new(axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal", other.to_string()),
    }
}

/// 区分"字段没出现"与"字段是 null"。
///
/// `Option<Option<T>>` 的默认 `Deserialize` 会把两者都变成 `None`，于是
/// "把负责人清空"这个动作在协议上就无法表达了。这个函数让 `null` 落到
/// `Some(None)`，缺键保持 `None`。
fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct Probe {
        #[serde(default, deserialize_with = "double_option")]
        parent_id: Option<Option<String>>,
    }

    #[test]
    fn 缺键与_null_要能区分() {
        let absent: Probe = serde_json::from_str("{}").unwrap();
        assert!(absent.parent_id.is_none(), "没传 = 不改");

        let null: Probe = serde_json::from_str(r#"{"parent_id":null}"#).unwrap();
        assert_eq!(null.parent_id, Some(None), "null = 提到顶层");

        let value: Probe = serde_json::from_str(r#"{"parent_id":"tem_x"}"#).unwrap();
        assert_eq!(value.parent_id, Some(Some("tem_x".to_string())));
    }
}
