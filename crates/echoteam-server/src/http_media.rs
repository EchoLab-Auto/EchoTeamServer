//! 附件上传/下载与 E2EE 密钥信箱。
//!
//! ## 附件
//!
//! 文件本体落磁盘（`<data_dir>/uploads/<sha 前两位>/<id>`），数据库只存元信息。
//! 上传走**两段式**：先 `POST /api/attachments`（multipart 或裸 body）拿到
//! `att_xxx` 与可访问 URL，再把它作为 `Block::Attachment` 放进消息里。
//!
//! 为什么要两段：一条消息可能带多个附件，而消息发送本身是原子的（要分配 seq）；
//! 把文件上传塞进发消息请求里，会让"发消息"变成一个不可重试的复合操作——
//! 中途失败既留下孤儿文件又拿不到 seq。
//!
//! ## E2EE
//!
//! 服务端是**密钥信箱**：存的是每个成员各自的封装结果，没有私钥解不开。
//! 详见 `echoteam_domain::store::e2ee` 的模块注释。

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use echoteam_domain::id::mint;
use echoteam_domain::model::Channel;
use echoteam_domain::store::AttachmentRecord;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::http::{channel_for_read, non_empty, path_param, ApiFailure, Authed};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/attachments", post(upload).get(list_my_uploads))
        .route("/api/attachments/{id}", get(download).delete(remove))
        .route("/api/attachments/{id}/{name}", get(download_named))
        .route("/api/storage", get(storage_usage))
        .route("/api/e2ee/identity", get(list_identities).put(put_identity))
        .route(
            "/api/e2ee/channels/{id}/keys",
            get(channel_keys).put(put_channel_keys),
        )
}

// ─────────────────────────── 上传 ───────────────────────────

#[derive(Debug, Deserialize)]
struct UploadQuery {
    /// 归属频道（用于配额与可见性判定）。
    channel_id: Option<String>,
    /// 原始文件名（浏览器在裸 body 上传时用 query 传，因为不带 multipart 头）。
    filename: Option<String>,
}

#[derive(Debug, Serialize)]
struct UploadResponse {
    attachment: AttachmentView,
    /// 可直接放进 `Block::Attachment.url`
    url: String,
}

#[derive(Debug, Serialize)]
struct AttachmentView {
    id: String,
    filename: String,
    mime: String,
    size: i64,
    sha256: String,
    created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    message_id: Option<String>,
}

impl From<AttachmentRecord> for AttachmentView {
    fn from(r: AttachmentRecord) -> Self {
        Self {
            id: r.id,
            filename: r.filename,
            mime: r.mime,
            size: r.size,
            sha256: r.sha256,
            created_at: r.created_at,
            message_id: r.message_id,
        }
    }
}

fn attachment_url(record: &AttachmentRecord) -> String {
    format!("/api/attachments/{}/{}", record.id, urlencoding(&record.filename))
}

/// 极简的路径段编码：只处理会破坏 URL 的字符。
fn urlencoding(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn upload(
    State(state): State<AppState>,
    AttachmentAuthed { member }: AttachmentAuthed,
    Query(q): Query<UploadQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<UploadResponse>, ApiFailure> {
    if body.is_empty() {
        return Err(ApiFailure::bad_request("上传内容为空"));
    }
    // 访客不能上传（Capability::UploadAttachment）——这条曾经漏过：
    // 上传路径不走 `channel_for_post`，所以必须显式校验一次。
    crate::http::require(&state, &member, crate::permissions::Capability::UploadAttachment)?;
    let max_bytes = state.config.max_upload_bytes;
    if body.len() as u64 > max_bytes {
        return Err(ApiFailure::payload_too_large(format!(
            "单个附件上限 {} MB",
            max_bytes / 1024 / 1024
        )));
    }
    // 配额
    let used = state.store.workspace_storage_used(&member.workspace_id);
    let quota = state.config.workspace_quota_bytes;
    if used + body.len() as i64 > quota {
        return Err(ApiFailure::payload_too_large(format!(
            "工作区存储已满（{} / {} MB）",
            used / 1024 / 1024,
            quota / 1024 / 1024
        )));
    }
    // 频道必须在工作区内且可见
    let channel: Option<Channel> = match &q.channel_id {
        Some(id) => Some(channel_for_read(&state, &member, id)?),
        None => None,
    };
    // Agent 令牌也能上传（发图片 / 文件给频道），但比人类收得更紧：
    // 必须指明归属频道，而且必须能在那个频道发言——不能给一个自己都不能
    // 说话（或私有、只读）的频道塞附件。
    if member.kind == echoteam_domain::model::MemberKind::Agent {
        let Some(channel) = channel.as_ref() else {
            return Err(ApiFailure::bad_request(
                "Agent 上传附件必须带 channel_id（归属频道）",
            ));
        };
        crate::permissions::allow_post_channel(&state, &member, channel)
            .map_err(|denied| crate::http::denied_to_failure(403, denied))?;
    }

    let filename = q
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("attachment")
        .to_string();
    if filename.chars().count() > 200 {
        return Err(ApiFailure::bad_request("文件名过长"));
    }
    let mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

    let mut hasher = Sha256::new();
    hasher.update(&body);
    let sha = hex::encode(hasher.finalize());

    let id = mint("att");
    // 两级目录：单目录塞几十万文件会让 ext4 的目录项查找退化
    let rel = format!("{}/{}", &sha[..2], id);
    let abs = state.uploads_dir.join(&rel);
    if let Some(parent) = abs.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiFailure::new(StatusCode::INTERNAL_SERVER_ERROR, "io", e.to_string()))?;
    }
    tokio::fs::write(&abs, &body)
        .await
        .map_err(|e| ApiFailure::new(StatusCode::INTERNAL_SERVER_ERROR, "io", e.to_string()))?;

    let record = AttachmentRecord::new(
        &member.workspace_id,
        channel.as_ref().map(|c| c.id.as_str()),
        &member.id,
        &filename,
        &mime,
        body.len() as i64,
        &sha,
        &rel,
    );
    let record = AttachmentRecord { id, ..record };
    state.store.insert_attachment(&record)?;
    state.store.audit(
        Some(&member.workspace_id),
        Some(&member.id),
        echoteam_domain::store::action::ATTACHMENT_UPLOAD,
        Some(("attachment", &record.id)),
        Some(serde_json::json!({"size": record.size, "mime": record.mime})),
    );

    Ok(Json(UploadResponse {
        url: attachment_url(&record),
        attachment: record.into(),
    }))
}

// ─────────────────────────── 下载 ───────────────────────────

/// 附件端点的鉴权：人类成员令牌（JWT）或 Agent 令牌（`atk_…`）。
///
/// 单独一个提取器而不是扩大 `Authed`：Agent 令牌只代表 Agent 自己，不该能调
/// 发消息、管理成员这些人类接口；附件是 Agent 需要读写的 HTTP 资源
/// （下载：图片交给视觉模型，文件落盘读内容；上传：把图片 / 文件发给频道）。
/// 权限仍走频道可见性 / `allow_post_channel` 的同一套检查——「这个 Agent 能读
/// 这个频道」才能下这个附件，「能在该频道发言」才能往里传。
pub struct AttachmentAuthed {
    pub member: echoteam_domain::model::Member,
}

impl axum::extract::FromRequestParts<AppState> for AttachmentAuthed {
    type Rejection = ApiFailure;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = crate::http::request_token(parts)
            .ok_or_else(|| ApiFailure::unauthorized("缺少 Authorization: Bearer 令牌"))?;
        let member = match state.auth.verify(&token) {
            Ok(claims) => state.store.member(&claims.member_id),
            Err(_) => {
                let hash = crate::bootstrap::token_hash(&token);
                state.store.member_by_agent_token(&hash)
            }
        }
        .ok_or_else(|| ApiFailure::unauthorized("令牌无效或成员不存在"))?;
        if member.disabled {
            return Err(ApiFailure::unauthorized("该账号已被停用"));
        }
        Ok(AttachmentAuthed { member })
    }
}

async fn download(
    State(state): State<AppState>,
    AttachmentAuthed { member }: AttachmentAuthed,
    Path(id): Path<String>,
) -> Result<Response, ApiFailure> {
    serve(&state, &member, &path_param(Path(id), "附件 id")?).await
}

async fn download_named(
    State(state): State<AppState>,
    AttachmentAuthed { member }: AttachmentAuthed,
    Path((id, _name)): Path<(String, String)>,
) -> Result<Response, ApiFailure> {
    serve(&state, &member, &path_param(Path(id), "附件 id")?).await
}

async fn serve(
    state: &AppState,
    member: &echoteam_domain::model::Member,
    id: &str,
) -> Result<Response, ApiFailure> {
    let record = state
        .store
        .attachment(id)
        .ok_or_else(|| ApiFailure::not_found("附件不存在"))?;
    if record.workspace_id != member.workspace_id {
        return Err(ApiFailure::forbidden("附件不属于当前工作区"));
    }
    // 归属频道的可见性：私有频道的附件不能靠 id 猜
    if let Some(channel_id) = &record.channel_id {
        channel_for_read(state, member, channel_id)?;
    }
    let abs = state.uploads_dir.join(&record.storage_path);
    let bytes = tokio::fs::read(&abs)
        .await
        .map_err(|_| ApiFailure::not_found("附件文件已丢失"))?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, record.mime.clone()),
            // 附件内容不可变（id 唯一、sha 校验），可以长期缓存
            (
                header::CACHE_CONTROL,
                "private, max-age=31536000, immutable".to_string(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!(
                    "inline; filename*=UTF-8''{}",
                    urlencoding(&record.filename)
                ),
            ),
        ],
        bytes,
    )
        .into_response())
}

async fn remove(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiFailure> {
    let id = path_param(Path(id), "附件 id")?;
    let record = state
        .store
        .attachment(&id)
        .ok_or_else(|| ApiFailure::not_found("附件不存在"))?;
    let is_owner = record.uploader_id == member.id;
    if !is_owner && !member.role.is_manager() {
        return Err(ApiFailure::forbidden("只能删除自己上传的附件"));
    }
    if record.message_id.is_some() {
        return Err(ApiFailure::bad_request("附件已随消息发送，请撤回消息"));
    }
    if let Some(found) = state.store.delete_attachment(&id) {
        let abs = state.uploads_dir.join(&found.storage_path);
        let _ = tokio::fs::remove_file(abs).await;
    }
    Ok(Json(serde_json::json!({"ok": true})))
}

async fn list_my_uploads(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Json<Vec<AttachmentView>> {
    // 已知取舍：没有分页。个人上传通常几十个，真正需要列表时应加分页。
    Json(
        state
            .store
            .messages_by_sender(&member.workspace_id, &member.id, 50)
            .into_iter()
            .flat_map(|m| state.store.attachments_of_message(&m.id))
            .map(AttachmentView::from)
            .collect(),
    )
}

async fn storage_usage(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Json<serde_json::Value> {
    let used = state.store.workspace_storage_used(&member.workspace_id);
    Json(serde_json::json!({
        "used_bytes": used,
        "quota_bytes": state.config.workspace_quota_bytes,
        "max_upload_bytes": state.config.max_upload_bytes,
    }))
}

// ─────────────────────────── E2EE 身份 ───────────────────────────

#[derive(Debug, Serialize)]
struct IdentityView {
    member_id: String,
    /// base64url 的 ECDH P-256 公钥（65 字节未压缩）。
    public_key: String,
    updated_at: i64,
}

/// E2EE 身份公钥存在成员表旁边的侧表里。
///
/// 为什么不塞进 `Member`：公钥是"加密能力"而不是"身份展示"，前端列表
/// 不该每次拉成员都带上几十字节的密钥材料。
const IDENTITY_TABLE: &str = "e2ee_identities";

async fn list_identities(
    State(state): State<AppState>,
    Authed { member }: Authed,
) -> Json<Vec<IdentityView>> {
    // 只返回本工作区成员的公钥（一次 JOIN 查完，不逐个成员问一遍）
    Json(
        state
            .store
            .e2ee_identities(&member.workspace_id)
            .into_iter()
            .map(|(member_id, public_key, updated_at)| IdentityView {
                member_id,
                public_key,
                updated_at,
            })
            .collect(),
    )
}

#[derive(Deserialize)]
struct PutIdentityRequest {
    public_key: String,
}

async fn put_identity(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<PutIdentityRequest>,
) -> Result<Json<IdentityView>, ApiFailure> {
    let key = non_empty(&req.public_key, "公钥")?;
    // 只做长度与字符集的基本检查：服务端不理解密钥内容，也不该校验语义
    if key.len() < 40 || key.len() > 200 {
        return Err(ApiFailure::bad_request("公钥长度不合法"));
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ApiFailure::bad_request("公钥必须是 base64url"));
    }
    let updated_at = state.store.put_e2ee_identity(&member.id, &key)?;
    Ok(Json(IdentityView {
        member_id: member.id,
        public_key: key,
        updated_at,
    }))
}

// ─────────────────────────── E2EE 频道密钥 ───────────────────────────

#[derive(Debug, Serialize)]
struct ChannelKeysResponse {
    channel_id: String,
    /// 全部成员的信封（前端挑自己那份解包）。
    keys: Vec<KeyEnvelope>,
    /// 还没有信封的成员（需要一名在线成员补发）。
    missing_members: Vec<String>,
}

#[derive(Debug, Serialize)]
struct KeyEnvelope {
    member_id: String,
    wrapped_key: String,
    created_at: i64,
}

async fn channel_keys(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
) -> Result<Json<ChannelKeysResponse>, ApiFailure> {
    let channel = channel_for_read(&state, &member, &path_param(Path(id), "频道 id")?)?;
    if !channel.encrypted {
        return Err(ApiFailure::bad_request("该频道未启用加密"));
    }
    Ok(Json(ChannelKeysResponse {
        channel_id: channel.id.clone(),
        keys: state
            .store
            .channel_keys_of(&channel.id)
            .into_iter()
            .map(|k| KeyEnvelope {
                member_id: k.member_id,
                wrapped_key: k.wrapped_key,
                created_at: k.created_at,
            })
            .collect(),
        missing_members: state.store.members_missing_keys(&channel.id),
    }))
}

#[derive(Deserialize)]
struct PutChannelKeysRequest {
    /// `[{member_id, wrapped_key}]` —— 一次可以补发给多人。
    keys: Vec<KeyPair>,
}

#[derive(Deserialize)]
struct KeyPair {
    member_id: String,
    wrapped_key: String,
}

async fn put_channel_keys(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path(id): Path<String>,
    Json(req): Json<PutChannelKeysRequest>,
) -> Result<Json<ChannelKeysResponse>, ApiFailure> {
    let channel = channel_for_read(&state, &member, &path_param(Path(id), "频道 id")?)?;
    if !channel.encrypted {
        return Err(ApiFailure::bad_request("该频道未启用加密"));
    }
    if !channel.member_ids.contains(&member.id) {
        return Err(ApiFailure::forbidden("只有频道成员可以分发密钥"));
    }
    // 目标必须是频道成员：否则等于把密钥发给外人
    for pair in &req.keys {
        if !channel.member_ids.contains(&pair.member_id) {
            return Err(ApiFailure::bad_request(format!(
                "{} 不是该频道成员，不能接收密钥",
                pair.member_id
            )));
        }
        if pair.wrapped_key.is_empty() || pair.wrapped_key.len() > 4096 {
            return Err(ApiFailure::bad_request("信封长度不合法"));
        }
    }
    let payload: Vec<(String, String)> = req
        .keys
        .iter()
        .map(|p| (p.member_id.clone(), p.wrapped_key.clone()))
        .collect();
    state.store.put_channel_keys(&channel.id, &payload)?;
    Ok(Json(ChannelKeysResponse {
        channel_id: channel.id.clone(),
        keys: state
            .store
            .channel_keys_of(&channel.id)
            .into_iter()
            .map(|k| KeyEnvelope {
                member_id: k.member_id,
                wrapped_key: k.wrapped_key,
                created_at: k.created_at,
            })
            .collect(),
        missing_members: state.store.members_missing_keys(&channel.id),
    }))
}

/// 供 main 初始化时建侧表（schema 里没有它的原因见 const 注释）。
pub fn ensure_identity_table(state: &AppState) {
    let _ = state.store.ensure_table(&format!(
        "CREATE TABLE IF NOT EXISTS {IDENTITY_TABLE} (
           member_id  TEXT PRIMARY KEY,
           public_key TEXT NOT NULL,
           updated_at INTEGER NOT NULL
         )"
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlencoding_keeps_safe_chars_and_escapes_rest() {
        assert_eq!(urlencoding("a-b_c.d~e"), "a-b_c.d~e");
        assert_eq!(urlencoding("设计 稿.png"), "%E8%AE%BE%E8%AE%A1%20%E7%A8%BF.png");
        assert_eq!(urlencoding("a/b"), "a%2Fb");
    }

    #[test]
    fn attachment_url_roundtrips_chinese_name() {
        let record = AttachmentRecord {
            id: "att_1".into(),
            workspace_id: "ws".into(),
            channel_id: None,
            message_id: None,
            uploader_id: "u".into(),
            filename: "设计稿.png".into(),
            mime: "image/png".into(),
            size: 1,
            sha256: "x".into(),
            storage_path: "aa/att_1".into(),
            created_at: 0,
        };
        let url = attachment_url(&record);
        assert!(url.starts_with("/api/attachments/att_1/"));
        assert!(!url.contains(' '), "URL 里不能有未编码空格");
    }

    /// Agent 令牌（`atk_…`）也能下载附件：只能下它能读的频道里的，
    /// 私有频道（它不是成员）里的附件仍然 403。
    #[tokio::test]
    async fn agent_token_downloads_only_attachments_of_channels_it_can_read() {
        use axum::body::Body;
        use axum::http::Request;
        use echoteam_domain::model::{AgentProfile, ChannelKind, Member};
        use echoteam_domain::{Store, TokenAuthority};
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            data_dir: dir.path().to_path_buf(),
            token_secret: "test-secret".into(),
            ..Default::default()
        };
        let store = Store::open(Some(config.document_path())).unwrap();
        let (ws, owner, general) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let agent = Member::new_agent("echo", "Echo", AgentProfile::new("d")).in_workspace(&ws.id);
        store.add_member(&agent).unwrap();
        let (token, cred) = crate::bootstrap::mint_agent_credential(&agent.id);
        store.set_agent_credential(&cred).unwrap();
        let secret = store
            .create_channel(&ws.id, "secret", ChannelKind::Private, vec![owner.id.clone()])
            .unwrap();
        let record = |id: &str, channel: &str| AttachmentRecord {
            id: id.into(),
            workspace_id: ws.id.clone(),
            channel_id: Some(channel.into()),
            message_id: None,
            uploader_id: owner.id.clone(),
            filename: "a.txt".into(),
            mime: "text/plain".into(),
            size: 5,
            sha256: "x".into(),
            storage_path: format!("aa/{id}"),
            created_at: 0,
        };
        let uploads = config.data_dir.join("uploads/aa");
        std::fs::create_dir_all(&uploads).unwrap();
        std::fs::write(uploads.join("att_a"), b"hello").unwrap();
        std::fs::write(uploads.join("att_b"), b"hello").unwrap();
        store.insert_attachment(&record("att_a", &general.id)).unwrap();
        store.insert_attachment(&record("att_b", &secret.id)).unwrap();
        let auth = TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let state = AppState::new(store, crate::hub::Hub::new(), auth, config, None);

        let get = |uri: &str| {
            Request::builder()
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };

        let ok = router()
            .with_state(state.clone())
            .oneshot(get("/api/attachments/att_a/a.txt"))
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(ok.into_body(), 1024).await.unwrap();
        assert_eq!(&bytes[..], b"hello");

        let denied = router()
            .with_state(state.clone())
            .oneshot(get("/api/attachments/att_b/a.txt"))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "不是成员的私有频道附件不能下");

        // 伪造令牌：一律 401
        let forged = Request::builder()
            .uri("/api/attachments/att_a/a.txt")
            .header("authorization", "Bearer atk_forged")
            .body(Body::empty())
            .unwrap();
        let res = router().with_state(state.clone()).oneshot(forged).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    /// Agent 令牌也能上传附件（发图片 / 文件），但必须指明归属频道且能在该
    /// 频道发言：不写 channel_id → 400；只读频道（可读不可发）→ 403；
    /// 公开可发言频道 → 200，附件归到 Agent 与那个频道名下。
    #[tokio::test]
    async fn agent_token_uploads_only_into_channels_it_can_post() {
        use axum::body::Body;
        use axum::http::Request;
        use echoteam_domain::model::{AgentProfile, ChannelKind, Member};
        use echoteam_domain::{Store, TokenAuthority};
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            data_dir: dir.path().to_path_buf(),
            token_secret: "test-secret".into(),
            ..Default::default()
        };
        let store = Store::open(Some(config.document_path())).unwrap();
        let (ws, owner, general) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let agent = Member::new_agent("echo", "Echo", AgentProfile::new("d")).in_workspace(&ws.id);
        store.add_member(&agent).unwrap();
        let (token, cred) = crate::bootstrap::mint_agent_credential(&agent.id);
        store.set_agent_credential(&cred).unwrap();
        // 公开可读、但只读（不能发言）：Agent 能看见，却不该往里传附件。
        let mut readonly = store
            .create_channel(&ws.id, "announce", ChannelKind::Public, vec![owner.id.clone()])
            .unwrap();
        readonly.readonly = true;
        store.update_channel(&readonly).unwrap();

        let auth = TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let state = AppState::new(store, crate::hub::Hub::new(), auth, config, None);

        let post = |uri: &str, body: &'static str| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "image/png")
                .body(Body::from(body))
                .unwrap()
        };

        let ok = router()
            .with_state(state.clone())
            .oneshot(post(
                &format!(
                    "/api/attachments?channel_id={}&filename={}",
                    general.id,
                    urlencoding("设计.png")
                ),
                "png-bytes",
            ))
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(ok.into_body(), 1 << 20).await.unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let url = payload["url"].as_str().unwrap();
        assert!(url.starts_with("/api/attachments/att_"), "{url}");
        assert_eq!(payload["attachment"]["filename"], "设计.png");
        assert_eq!(payload["attachment"]["mime"], "image/png");
        let id = payload["attachment"]["id"].as_str().unwrap();
        let record = state.store.attachment(id).unwrap();
        assert_eq!(record.uploader_id, agent.id);
        assert_eq!(record.channel_id.as_deref(), Some(general.id.as_str()));

        // 不写 channel_id：Agent 不能往"无归属"的位置传
        let no_channel = router()
            .with_state(state.clone())
            .oneshot(post("/api/attachments?filename=a.png", "png-bytes"))
            .await
            .unwrap();
        assert_eq!(no_channel.status(), StatusCode::BAD_REQUEST);

        // 可读但不能发言（只读频道）：403
        let readonly_res = router()
            .with_state(state.clone())
            .oneshot(post(
                &format!(
                    "/api/attachments?channel_id={}&filename=a.png",
                    readonly.id
                ),
                "png-bytes",
            ))
            .await
            .unwrap();
        assert_eq!(readonly_res.status(), StatusCode::FORBIDDEN);
    }
}
