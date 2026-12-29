//! 组织文档（文档空间）的 HTTP 端点。
//!
//! # 五个端点
//!
//! | 方法 | 路径 | 语义 |
//! |---|---|---|
//! | GET | `/api/teams/{id}/docs` | 这个团队（组织 / 子组织）名下的文档摘要列表 |
//! | POST | `/api/teams/{id}/docs` | 在某个团队下新建文档 `{title, body?}` |
//! | GET | `/api/docs/{id}` | 读一份文档（含正文） |
//! | PATCH | `/api/docs/{id}` | 改标题 / 正文 `{title?, body?}` |
//! | DELETE | `/api/docs/{id}` | 删文档（创建者或管理员） |
//!
//! # 权限
//!
//! - 读：同工作区的成员都能读（团队树本身对全员可见，文档也一样）；
//! - 写（新建 / 编辑）：`Capability::EditDocs` —— 普通成员可以，访客只读；
//! - 删：创建者本人，或管理员 / 所有者。
//!
//! # 为什么挂在 `/api/teams/{id}/docs`
//!
//! 「组织 / 子组织有自己的文档空间」——文档的归属就是团队节点本身，不是
//! 另一套"空间"对象：顶层组织和子组织都是 `teams` 的一行，一条路由两种都覆盖。
//! 不存在的团队 / 别的组织的团队一律 404（不泄露"存在但不是你的"）。

use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use echoteam_domain::model::{Member, TeamDoc, TeamDocSummary};
use serde::Deserialize;

use crate::http::{non_empty, path_param, require, store_failure, ApiFailure, Authed};
use crate::permissions::Capability;
use crate::state::AppState;

/// 标题上限（字符数）：文档标题是列表里的一行字，给足但不至于把界面撑爆。
const MAX_TITLE_CHARS: usize = 120;
/// 正文上限（字节）：Markdown 原文，512 KiB 够写很长的文档了。
const MAX_BODY_BYTES: usize = 512 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/teams/{id}/docs", get(list_docs).post(create_doc))
        .route("/api/docs/{id}", get(get_doc).patch(update_doc).delete(delete_doc))
}

// ─────────────────────────── 公共校验 ───────────────────────────

/// 团队存在且属于我的工作区；否则 404。
fn load_team(state: &AppState, member: &Member, id: &str) -> Result<echoteam_domain::model::Team, ApiFailure> {
    let team = state
        .store
        .team(id)
        .ok_or_else(|| ApiFailure::not_found("团队不存在"))?;
    if team.workspace_id != member.workspace_id {
        return Err(ApiFailure::not_found("团队不存在"));
    }
    Ok(team)
}

/// 文档存在且属于我的工作区；否则 404。
fn load_doc(state: &AppState, member: &Member, id: &str) -> Result<TeamDoc, ApiFailure> {
    let doc = state
        .store
        .doc(id)
        .ok_or_else(|| ApiFailure::not_found("文档不存在"))?;
    if doc.workspace_id != member.workspace_id {
        return Err(ApiFailure::not_found("文档不存在"));
    }
    Ok(doc)
}

fn check_title(title: &str) -> Result<String, ApiFailure> {
    let trimmed = non_empty(title, "文档标题")?;
    if trimmed.chars().count() > MAX_TITLE_CHARS {
        return Err(ApiFailure::bad_request(format!(
            "文档标题太长（最多 {MAX_TITLE_CHARS} 个字）"
        )));
    }
    Ok(trimmed)
}

fn check_body(body: &str) -> Result<(), ApiFailure> {
    if body.len() > MAX_BODY_BYTES {
        return Err(ApiFailure::bad_request(format!(
            "文档正文太大（上限 {} KB）",
            MAX_BODY_BYTES / 1024
        )));
    }
    Ok(())
}

// ─────────────────────────── 读 ───────────────────────────

async fn list_docs(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<Vec<TeamDocSummary>>, ApiFailure> {
    let id = path_param(Path(id), "团队 id")?;
    let team = load_team(&state, &member, &id)?;
    Ok(Json(state.store.team_docs(&team.id)))
}

async fn get_doc(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<TeamDoc>, ApiFailure> {
    let id = path_param(Path(id), "文档 id")?;
    Ok(Json(load_doc(&state, &member, &id)?))
}

// ─────────────────────────── 写 ───────────────────────────

#[derive(Debug, Deserialize)]
struct CreateDocRequest {
    title: String,
    #[serde(default)]
    body: String,
}

async fn create_doc(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<CreateDocRequest>,
) -> Result<Json<TeamDoc>, ApiFailure> {
    require(&state, &member, Capability::EditDocs)?;
    let id = path_param(Path(id), "团队 id")?;
    let team = load_team(&state, &member, &id)?;
    let title = check_title(&req.title)?;
    check_body(&req.body)?;

    let doc = state
        .store
        .create_doc(&member.workspace_id, &team.id, &title, &req.body, &member.id)
        .map_err(store_failure)?;

    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::DOC_CREATE,
        Some(("doc", &doc.id)),
        Some(serde_json::json!({"team_id": team.id, "title": doc.title})),
    );
    Ok(Json(doc))
}

#[derive(Debug, Deserialize)]
struct UpdateDocRequest {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    body: Option<String>,
}

async fn update_doc(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<UpdateDocRequest>,
) -> Result<Json<TeamDoc>, ApiFailure> {
    require(&state, &member, Capability::EditDocs)?;
    let id = path_param(Path(id), "文档 id")?;
    let doc = load_doc(&state, &member, &id)?;

    let title = match req.title.as_deref() {
        Some(value) => Some(check_title(value)?),
        None => None,
    };
    if let Some(body) = req.body.as_deref() {
        check_body(body)?;
    }

    let updated = state
        .store
        .update_doc(&doc.id, title.as_deref(), req.body.as_deref(), &member.id)
        .map_err(store_failure)?;

    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::DOC_UPDATE,
        Some(("doc", &updated.id)),
        Some(serde_json::json!({"team_id": updated.team_id, "title": updated.title})),
    );
    Ok(Json(updated))
}

async fn delete_doc(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    let id = path_param(Path(id), "文档 id")?;
    let doc = load_doc(&state, &member, &id)?;
    // 删：创建者本人，或管理员 / 所有者（普通成员能编辑别人的文档，但不能删）
    if doc.created_by != member.id && !member.role.is_manager() {
        return Err(ApiFailure::forbidden("只有创建者或管理员可以删除文档"));
    }
    state.store.delete_doc(&doc.id).map_err(store_failure)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::DOC_DELETE,
        Some(("doc", &doc.id)),
        Some(serde_json::json!({"team_id": doc.team_id, "title": doc.title})),
    );
    Ok(Json(serde_json::json!({"ok": true})))
}

// ─────────────────────────── 测试 ───────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use echoteam_domain::model::Role;
    use echoteam_domain::{Store, TokenAuthority};
    use tower::ServiceExt;

    use crate::config::Config;
    use crate::hub::Hub;

    struct Harness {
        state: AppState,
        owner: Member,
        bob: Member,
        carol: Member,
        guest: Member,
        outsider: Member,
        team_id: String,
        _dir: tempfile::TempDir,
    }

    fn harness() -> Harness {
        let dir = tempfile::tempdir().expect("临时目录");
        let config = Config {
            data_dir: dir.path().to_path_buf(),
            token_secret: "test-secret".to_string(),
            ..Default::default()
        };
        let store = Store::in_memory();
        let (ws, owner, _general) = store.bootstrap_workspace("测试组织", "admin", "pw").unwrap();
        let bob = Member::new_human("bob", "Bob").in_workspace(&ws.id);
        let carol = Member::new_human("carol", "Carol").in_workspace(&ws.id);
        let guest = Member::new_human("guest", "Guest").with_role(Role::Guest).in_workspace(&ws.id);
        store.add_member(&bob).unwrap();
        store.add_member(&carol).unwrap();
        store.add_member(&guest).unwrap();

        let other_owner = Member::new_human("other", "Other").with_role(Role::Owner);
        let other_ws = store.create_workspace("别的组织", &other_owner.id).unwrap();
        let outsider = Member::new_human("outsider", "Outsider").in_workspace(&other_ws.id);
        store.add_member(&outsider).unwrap();

        let team = store.create_team(&ws.id, "研发中心", None).unwrap();
        let auth = TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let state = AppState::new(store, Hub::new(), auth, config, None);
        Harness { state, owner, bob, carol, guest, outsider, team_id: team.id, _dir: dir }
    }

    fn token_of(h: &Harness, member: &Member) -> String {
        h.state.auth.issue(&member.id).0
    }

    async fn call_json(
        h: &Harness,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"));
        let body = match body {
            Some(v) => {
                builder = builder.header("content-type", "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let response = crate::http::router()
            .with_state(h.state.clone())
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value = if bytes.is_empty() { serde_json::Value::Null } else { serde_json::from_slice(&bytes).unwrap() };
        (status, value)
    }

    #[tokio::test]
    async fn doc_lifecycle_create_list_get_update_delete() {
        let h = harness();
        let owner_token = token_of(&h, &h.owner);
        let bob_token = token_of(&h, &h.bob);

        // 建
        let (status, created) = call_json(
            &h,
            "POST",
            &format!("/api/teams/{}/docs", h.team_id),
            &bob_token,
            Some(serde_json::json!({"title": "  入职指南  ", "body": "# 你好\n\n欢迎"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{created}");
        let doc_id = created["id"].as_str().unwrap().to_string();
        assert_eq!(created["title"], "入职指南", "标题要 trim");
        assert_eq!(created["created_by"], h.bob.id);

        // 列表（摘要，不带 body）
        let (status, list) = call_json(&h, "GET", &format!("/api/teams/{}/docs", h.team_id), &owner_token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert!(list[0].get("body").is_none(), "列表不该带正文");
        assert_eq!(list[0]["id"], doc_id.as_str());

        // 读全文
        let (status, doc) = call_json(&h, "GET", &format!("/api/docs/{doc_id}"), &owner_token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(doc["body"], "# 你好\n\n欢迎");

        // 改（别人也能改——团队协作，不限创建者）
        let (status, updated) = call_json(
            &h,
            "PATCH",
            &format!("/api/docs/{doc_id}"),
            &owner_token,
            Some(serde_json::json!({"body": "改过的正文"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(updated["body"], "改过的正文");
        assert_eq!(updated["title"], "入职指南", "没传 title 不该动");
        assert_eq!(updated["updated_by"], h.owner.id);

        // 普通成员（非创建者）删 → 403
        let (status, _) = call_json(&h, "DELETE", &format!("/api/docs/{doc_id}"), &token_of(&h, &h.carol), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // 创建者自己删 → OK
        let (status, _) = call_json(&h, "DELETE", &format!("/api/docs/{doc_id}"), &bob_token, None).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call_json(&h, "GET", &format!("/api/docs/{doc_id}"), &owner_token, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn guest_is_read_only_and_other_workspace_gets_404() {
        let h = harness();
        let owner_token = token_of(&h, &h.owner);
        let (status, created) = call_json(
            &h,
            "POST",
            &format!("/api/teams/{}/docs", h.team_id),
            &owner_token,
            Some(serde_json::json!({"title": "公开文档"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let doc_id = created["id"].as_str().unwrap().to_string();

        // 访客能读、不能写
        let guest_token = token_of(&h, &h.guest);
        let (status, _) = call_json(&h, "GET", &format!("/api/docs/{doc_id}"), &guest_token, None).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call_json(
            &h,
            "POST",
            &format!("/api/teams/{}/docs", h.team_id),
            &guest_token,
            Some(serde_json::json!({"title": "访客写的"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call_json(
            &h,
            "PATCH",
            &format!("/api/docs/{doc_id}"),
            &guest_token,
            Some(serde_json::json!({"title": "访客改的"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // 别的工作区：读写都 404
        let out_token = token_of(&h, &h.outsider);
        let (status, _) = call_json(&h, "GET", &format!("/api/teams/{}/docs", h.team_id), &out_token, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call_json(&h, "GET", &format!("/api/docs/{doc_id}"), &out_token, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn empty_title_is_rejected_and_deleting_team_removes_its_docs() {
        let h = harness();
        let owner_token = token_of(&h, &h.owner);
        let (status, _) = call_json(
            &h,
            "POST",
            &format!("/api/teams/{}/docs", h.team_id),
            &owner_token,
            Some(serde_json::json!({"title": "   "})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, created) = call_json(
            &h,
            "POST",
            &format!("/api/teams/{}/docs", h.team_id),
            &owner_token,
            Some(serde_json::json!({"title": "会被级联删掉的"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let doc_id = created["id"].as_str().unwrap().to_string();

        // 删团队 → 文档跟着消失
        h.state.store.delete_team(&h.team_id).unwrap();
        assert!(h.state.store.doc(&doc_id).is_none());
    }
}
