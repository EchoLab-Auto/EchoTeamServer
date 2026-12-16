//! 客户端更新链路：检查、登记发行、下载安装包。
//!
//! ## 三个端点各管一件事
//!
//! | 端点 | 谁调 | 干什么 |
//! | --- | --- | --- |
//! | `GET /api/updates/check` | 客户端 | 我这个平台/版本该升到哪个 |
//! | `GET/POST/DELETE /api/updates/releases` | 管理员 | 看清单、登记新发行、撤下旧发行 |
//! | `GET /releases/{file}` | 客户端 | 下载安装包字节 |
//!
//! ## 为什么下载也要鉴权
//!
//! 安装包本身不敏感（每个用户都装着），但**版本号是情报**：谁能读清单就知道
//! 这套系统多久没更新、跑在什么平台。既然客户端本来就有 token，把下载也关在
//! 鉴权后面没有额外成本。
//!
//! ## 为什么先 `scp` 再「登记」，而不是 HTTP 上传
//!
//! 见 `releases.rs` 顶部。一句话：安装包是运维资产，`scp` 一次比实现一套
//! 流式上传 + 断点续传 + 配额统计便宜得多，而登记时服务端自己算 SHA-256，
//! 不会出现"运维手抄校验值抄错"这类事故。

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use echoteam_domain::id::now_millis;
use echoteam_domain::model::Member;
use echoteam_domain::protocol::ServerFrame;
use serde::{Deserialize, Serialize};

use crate::http::{require, ApiFailure, Authed};
use crate::permissions::Capability;
use crate::releases::ReleaseEntry;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/updates/check", get(check))
        .route(
            "/api/updates/releases",
            get(list_releases).post(publish_release),
        )
        .route(
            "/api/updates/releases/{version}/{platform}/{arch}",
            axum::routing::delete(remove_release),
        )
        .route("/releases/{file}", get(download))
}

// ─────────────────────────── 客户端：查更新 ───────────────────────────

#[derive(Deserialize)]
struct CheckQuery {
    /// 客户端自身版本；缺省视为 `0.0.0`（老客户端不上报，会拿到最新版）。
    #[serde(default)]
    version: String,
    /// `windows` | `macos` | `linux` | `web`
    platform: String,
    /// `x86_64` | `aarch64` | `armv7`
    arch: String,
}

/// 有更新返回 `200` + 发行信息，没有返回 `204`。
///
/// 不用 `404` 表示"没有更新"：404 在客户端看起来和"端点不存在/代理挂错"
/// 完全一样，排障时会把一个正常状态误判成部署故障。
async fn check(
    State(state): State<AppState>,
    Authed { member: _ }: Authed,
    Query(query): Query<CheckQuery>,
) -> Response {
    let current = if query.version.trim().is_empty() {
        "0.0.0"
    } else {
        query.version.trim()
    };
    match state
        .releases
        .check(query.platform.trim(), query.arch.trim(), current)
    {
        Some(release) => Json(release).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

// ─────────────────────────── 管理员：清单 ───────────────────────────

async fn list_releases(State(state): State<AppState>, Authed { member }: Authed) -> Response {
    if let Err(failure) = require(&state, &member, Capability::ManageWorkspace) {
        return failure.into_response();
    }
    Json(state.releases.entries()).into_response()
}

#[derive(Deserialize)]
struct PublishRequest {
    version: String,
    #[serde(default)]
    notes: String,
    /// `windows` | `macos` | `linux` | `web`
    platform: String,
    /// `x86_64` | `aarch64` | `any`
    #[serde(default = "default_arch")]
    arch: String,
    /// `nsis` | `app` | `appimage` | `deb` | `web`；缺省按平台推断。
    #[serde(default)]
    kind: Option<String>,
    /// `files/` 下的文件名。`web` 形态可省略。
    #[serde(default)]
    file: String,
}

fn default_arch() -> String {
    "any".to_string()
}

#[derive(Serialize)]
struct PublishResponse {
    release: ReleaseEntry,
    /// 这次登记后立刻收到的在线客户端数（版本落后的）。
    notified: usize,
}

/// 登记一条发行：服务端去 `files/` 里找文件、算 SHA-256 与字节数。
///
/// 请求体里**不接受**客户端传来的 size/sha256——那也是"两个地方算同一个值"
/// 的经典事故源。文件在哪、多大、哈希多少，全部由服务端自己看。
async fn publish_release(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Json(req): Json<PublishRequest>,
) -> Response {
    match publish_inner(&state, &member, req).await {
        Ok(response) => Json(response).into_response(),
        Err(failure) => failure.into_response(),
    }
}

async fn publish_inner(
    state: &AppState,
    member: &Member,
    req: PublishRequest,
) -> Result<PublishResponse, ApiFailure> {
    require(state, member, Capability::ManageWorkspace)?;

    let platform = req.platform.trim().to_lowercase();
    /*
     * android 在列，但它与桌面三端有一处**本质差别**，见 default_kind 的注释：
     * 桌面端能自己替换文件、自己重启；Android 只能把 APK 交给系统安装器。
     * 这一差别体现在 kind 上（apk），不体现在 platform 上——所以这里仍然
     * 让 android 走同一套"登记 → 推送 → 下载 → 校验"的主干。
     */
    if !matches!(
        platform.as_str(),
        "windows" | "macos" | "linux" | "android" | "web"
    ) {
        return Err(ApiFailure::bad_request(format!(
            "platform 只能是 windows / macos / linux / android / web，收到 {:?}",
            req.platform
        )));
    }
    let arch = req.arch.trim().to_lowercase();
    if !matches!(arch.as_str(), "x86_64" | "aarch64" | "armv7" | "any") {
        return Err(ApiFailure::bad_request(format!(
            "arch 只能是 x86_64 / aarch64 / armv7 / any，收到 {:?}",
            req.arch
        )));
    }
    let kind = req
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| default_kind(&platform).to_string());
    if !matches!(
        kind.as_str(),
        "nsis" | "app" | "appimage" | "deb" | "apk" | "web"
    ) {
        return Err(ApiFailure::bad_request(format!(
            "kind 只能是 nsis / app / appimage / deb / apk / web，收到 {:?}",
            kind
        )));
    }

    let file = req.file.trim().to_string();
    let (size, sha256) = if file.is_empty() {
        if kind != "web" {
            return Err(ApiFailure::bad_request(
                "非 web 形态必须给出 file（安装包在 data/releases/files/ 下的文件名）",
            ));
        }
        (0, String::new())
    } else {
        // 文件名只允许"平铺的文件名"：带 `/` 或 `..` 的输入一律拒绝，
        // 否则 `/releases/../../echoteam.config.json` 就是个读配置的洞。
        if file.contains('/') || file.contains('\\') || file.contains("..") {
            return Err(ApiFailure::bad_request(
                "file 只能是文件名，不能带路径分隔符或 ..",
            ));
        }
        let path = state.releases.files_dir().join(&file);
        if !path.is_file() {
            return Err(ApiFailure::bad_request(format!(
                "{} 不存在；请先把安装包放进服务端的 {}",
                file,
                state.releases.files_dir().display()
            )));
        }
        // 算哈希要读整个文件（几十 MB）：放阻塞线程池，不占 tokio worker。
        let path_for_hash = path.clone();
        let hashed = tokio::task::spawn_blocking(move || crate::releases::hash_file(&path_for_hash))
            .await
            .map_err(|e| ApiFailure::bad_request(format!("计算校验值失败: {e}")))?;
        match hashed {
            Ok((sha, size)) => (size, sha),
            Err(e) => {
                return Err(ApiFailure::bad_request(format!(
                    "读取 {} 失败: {e}",
                    path.display()
                )))
            }
        }
    };

    let entry = ReleaseEntry {
        version: req.version.trim().to_string(),
        notes: req.notes,
        pub_date: now_millis(),
        platform,
        arch,
        kind,
        file,
        size,
        sha256,
    };
    let stored = state.releases.publish(entry).map_err(ApiFailure::bad_request)?;

    // 立刻推向所有版本落后的在线客户端——管理员不用等下一次重连。
    let notified = broadcast_update(state);
    tracing::info!(
        version = %stored.version,
        platform = %stored.platform,
        arch = %stored.arch,
        notified,
        "登记客户端发行"
    );
    Ok(PublishResponse {
        release: stored,
        notified,
    })
}

/// 平台缺省安装形态。
///
/// `android` → `apk`：客户端拿到的字节是一个完整的 APK，交给系统安装器；
/// 与桌面的 `nsis` / `app` 不同，客户端**不替换自身**，只是把文件递出去。
fn default_kind(platform: &str) -> &'static str {
    match platform {
        "windows" => "nsis",
        "macos" => "app",
        "linux" => "appimage",
        "android" => "apk",
        _ => "web",
    }
}

async fn remove_release(
    State(state): State<AppState>,
    Authed { member }: Authed,
    Path((version, platform, arch)): Path<(String, String, String)>,
) -> Response {
    if let Err(failure) = require(&state, &member, Capability::ManageWorkspace) {
        return failure.into_response();
    }
    match state.releases.remove(&version, &platform, &arch) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => ApiFailure::not_found("没有这条发行记录").into_response(),
        Err(e) => ApiFailure::bad_request(e).into_response(),
    }
}

/// 把「有更新」推给所有落后客户端，返回推了几条连接。
pub fn broadcast_update(state: &AppState) -> usize {
    let stale = state.releases.stale();
    for (conn_id, release) in &stale {
        state
            .hub
            .send_to_conn(*conn_id, &ServerFrame::UpdateAvailable {
                release: release.clone(),
            });
    }
    stale.len()
}

/// 给单条连接推它的更新（收到 `ClientHello` 后调）。
pub fn notify_conn(state: &AppState, conn_id: u64) {
    if let Some(release) = state.releases.check_for_conn(conn_id) {
        state
            .hub
            .send_to_conn(conn_id, &ServerFrame::UpdateAvailable { release });
    }
}

// ─────────────────────────── 下载安装包 ───────────────────────────

/// 下载：流式返回，不把整个包读进内存。
///
/// 为什么不用 `tower_http::services::ServeDir`：它挂在 router 外面，拿不到
/// `Authed` 提取器，等于把安装包做成公开静态目录。这几十行换"下载也要令牌"。
async fn download(
    State(state): State<AppState>,
    Authed { member: _ }: Authed,
    Path(file): Path<String>,
) -> Response {
    if file.contains('/') || file.contains('\\') || file.contains("..") || file.is_empty() {
        return ApiFailure::bad_request("非法文件名").into_response();
    }
    let path = state.releases.files_dir().join(&file);
    let handle = match tokio::fs::File::open(&path).await {
        Ok(handle) => handle,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return ApiFailure::not_found("安装包不存在").into_response()
        }
        Err(e) => return ApiFailure::bad_request(format!("打开安装包失败: {e}")).into_response(),
    };
    let size = match handle.metadata().await {
        Ok(meta) => meta.len(),
        Err(e) => return ApiFailure::bad_request(format!("读安装包大小失败: {e}")).into_response(),
    };

    let reader = tokio::io::BufReader::with_capacity(64 * 1024, handle);
    let chunks = futures_util::stream::unfold(reader, |mut reader| async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 64 * 1024];
        match reader.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<Vec<u8>, std::io::Error>(buf), reader))
            }
            Err(e) => Some((Err(e), reader)),
        }
    });

    let mut response = Body::from_stream(chunks).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CONTENT_LENGTH, header::HeaderValue::from(size));
    // 安装包文件名带版本号，内容不会变；但客户端**必须**每次都拿到新登记的那个
    // 文件的真实字节，中间层缓存只会制造"下载到旧包、校验失败"的怪事。
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    // 断点续传用的 Content-Disposition：浏览器直接下、桌面端只看文件名
    if let Ok(value) = header::HeaderValue::from_str(&format!("attachment; filename=\"{file}\""))
    {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

/// 端点级测试：把 `Router` 当 `Service` 直接调用，不起监听端口。
///
/// 为什么值得单独测这一层：`releases::` 的单测已经保证了「谁的版本算旧」，
/// 但真正会出事的是**映射**——把 `None` 映射成 404（客户端排障时会误判成
/// 部署挂了）、把鉴权漏在下载端点上（安装包变公开目录）、路径穿越没拦住
/// （`/releases/../../echoteam.config.json` 直接读到令牌签名密钥）。
#[cfg(test)]
mod tests {
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use echoteam_domain::model::Role;
    use echoteam_domain::{Store, TokenAuthority};
    use tower::ServiceExt;

    use super::*;
    use crate::bootstrap;
    use crate::config::Config;
    use crate::hub::Hub;

    struct Harness {
        state: AppState,
        token: String,
        owner_id: String,
        _dir: tempfile::TempDir,
    }

    fn harness() -> Harness {
        let dir = tempfile::tempdir().expect("临时目录");
        // 每次测试自己起一份库：用默认的 `data/` 会写到工作目录，
        // 并行跑测试时互相踩。
        let config = Config {
            data_dir: dir.path().to_path_buf(),
            admin_password: "test-password".to_string(),
            demo_agent: false,
            ..Default::default()
        };

        let store = Store::open(Some(config.document_path())).expect("开库");
        bootstrap::bootstrap(&store, &config).expect("种子数据");
        let workspace = store.workspaces().pop().expect("该有工作区");
        let owner = store
            .members_of(&workspace.id, true)
            .into_iter()
            .find(|m| m.role == Role::Owner)
            .expect("该有 owner");

        let auth = TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let (token, _) = auth.issue(&owner.id);
        let state = AppState::new(store, Hub::new(), auth, config, None);
        Harness {
            state,
            token,
            owner_id: owner.id,
            _dir: dir,
        }
    }

    /// 放一个假的安装包到 `files/`，返回文件名。
    fn drop_fake_package(state: &AppState, name: &str, bytes: &[u8]) -> String {
        std::fs::create_dir_all(state.releases.files_dir()).unwrap();
        std::fs::write(state.releases.files_dir().join(name), bytes).unwrap();
        name.to_string()
    }

    async fn call(
        state: &AppState,
        request: Request<Body>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let response = router()
            .with_state(state.clone())
            .oneshot(request)
            .await
            .expect("路由不该 panic");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }

    fn get(uri: &str, token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().uri(uri).method("GET");
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn 没有登记发行时查更新返回_204() {
        let h = harness();
        let (status, _, body) = call(
            &h.state,
            get("/api/updates/check?platform=linux&arch=x86_64&version=0.1.0", Some(&h.token)),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "204 才是「没有更新」，不是 404");
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn 查更新必须带令牌() {
        let h = harness();
        let (status, _, _) = call(
            &h.state,
            get("/api/updates/check?platform=linux&arch=x86_64&version=0.1.0", None),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn 登记发行后查更新拿到完整信息() {
        let h = harness();
        let file = drop_fake_package(&h.state, "EchoTeam_0.2.0_amd64.AppImage", b"fake-appimage");
        // 服务端自己算校验值：请求体里不传 sha256/size
        h.state
            .releases
            .publish(ReleaseEntry {
                version: "0.2.0".into(),
                notes: "修了几个 bug".into(),
                pub_date: 1,
                platform: "linux".into(),
                arch: "x86_64".into(),
                kind: "appimage".into(),
                file,
                size: 12,
                sha256: "abc".into(),
            })
            .unwrap();

        let (status, _, body) = call(
            &h.state,
            get("/api/updates/check?platform=linux&arch=x86_64&version=0.1.0", Some(&h.token)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let release: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(release["version"], "0.2.0");
        assert_eq!(release["kind"], "appimage");
        assert_eq!(release["notes"], "修了几个 bug");
        assert_eq!(
            release["url"], "/releases/EchoTeam_0.2.0_amd64.AppImage",
            "url 必须指向可下载的站内路径"
        );

        // 已经在这个版本上：不再推
        let (status, _, _) = call(
            &h.state,
            get("/api/updates/check?platform=linux&arch=x86_64&version=0.2.0", Some(&h.token)),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn 登记时会算出真实的校验值和字节数() {
        let h = harness();
        let payload = b"hello-package";
        let file = drop_fake_package(&h.state, "pkg.bin", payload);
        let response = publisher(&h, &file, "0.2.0").await;
        let value: serde_json::Value = serde_json::from_slice(&response).unwrap();
        let release = &value["release"];
        assert_eq!(release["size"].as_u64().unwrap(), payload.len() as u64);
        assert_eq!(
            release["sha256"].as_str().unwrap(),
            crate::releases::hash_file(&h.state.releases.files_dir().join("pkg.bin"))
                .unwrap()
                .0,
            "请求体里不传校验值，服务端必须自己算"
        );
    }

    async fn publisher(h: &Harness, file: &str, version: &str) -> Vec<u8> {
        let body = serde_json::json!({
            "version": version,
            "notes": "",
            "platform": "linux",
            "arch": "x86_64",
            "kind": "appimage",
            "file": file,
        });
        let request = Request::builder()
            .uri("/api/updates/releases")
            .method("POST")
            .header("authorization", format!("Bearer {}", h.token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let (status, _, bytes) = call(&h.state, request).await;
        assert_eq!(status, StatusCode::OK, "登记应成功");
        bytes
    }

    #[tokio::test]
    async fn 登记不存在的文件会被拒绝并说明该放哪里() {
        let h = harness();
        let body = serde_json::json!({
            "version": "0.2.0",
            "platform": "linux",
            "arch": "x86_64",
            "kind": "appimage",
            "file": "没这个文件.AppImage",
        });
        let request = Request::builder()
            .uri("/api/updates/releases")
            .method("POST")
            .header("authorization", format!("Bearer {}", h.token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let (status, _, bytes) = call(&h.state, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            error["message"].as_str().unwrap().contains("files"),
            "错误信息要告诉运维把包放哪"
        );
    }

    #[tokio::test]
    async fn 下载能拿到原始字节并禁止被缓存() {
        let h = harness();
        let payload = b"binary-package-bytes";
        let file = drop_fake_package(&h.state, "pkg.bin", payload);
        let (status, headers, body) = call(
            &h.state,
            get(&format!("/releases/{file}"), Some(&h.token)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, payload, "下载到的字节必须和文件一致");
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(
            headers["content-length"],
            payload.len().to_string().as_str()
        );
    }

    #[tokio::test]
    async fn 下载也要令牌() {
        let h = harness();
        drop_fake_package(&h.state, "pkg.bin", b"x");
        let (status, _, _) = call(&h.state, get("/releases/pkg.bin", None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn 下载拒绝路径穿越() {
        let h = harness();
        // 令牌签名密钥就在 data 目录旁边；能读到它等于能伪造任何人的身份
        drop_fake_package(&h.state, "pkg.bin", b"x");
        let (status, _, _) = call(
            &h.state,
            get("/releases/..%2F..%2Fechoteam.config.json", Some(&h.token)),
        )
        .await;
        assert!(
            status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND,
            "路径穿越必须被挡住，实际 {status}"
        );
    }

    #[tokio::test]
    async fn 客户端上报落后版本后立刻收到推送() {
        let h = harness();
        h.state
            .releases
            .publish(ReleaseEntry {
                version: "0.2.0".into(),
                notes: String::new(),
                pub_date: 1,
                platform: "linux".into(),
                arch: "x86_64".into(),
                kind: "appimage".into(),
                file: "pkg.bin".into(),
                size: 1,
                sha256: "00".into(),
            })
            .unwrap();

        // 模拟一条连接：注册后拿到的接收端就是 WS 那条连接的下行队列
        let (conn_id, _tx, mut rx) = h.state.hub.register_client(&h.owner_id);
        h.state.releases.register_client(
            conn_id,
            crate::releases::ClientIdentity {
                version: "0.1.0".into(),
                platform: "linux".into(),
                arch: "x86_64".into(),
                flavor: "desktop".into(),
            },
        );
        notify_conn(&h.state, conn_id);

        let frame = rx.try_recv().expect("该收到一帧更新推送");
        match frame {
            ServerFrame::UpdateAvailable { release } => assert_eq!(release.version, "0.2.0"),
            other => panic!("收到的是 {other:?}"),
        }
    }

    #[tokio::test]
    async fn 已是最新的客户端不会被打扰() {
        let h = harness();
        h.state
            .releases
            .publish(ReleaseEntry {
                version: "0.2.0".into(),
                notes: String::new(),
                pub_date: 1,
                platform: "linux".into(),
                arch: "x86_64".into(),
                kind: "appimage".into(),
                file: "pkg.bin".into(),
                size: 1,
                sha256: "00".into(),
            })
            .unwrap();
        let (conn_id, _tx, mut rx) = h.state.hub.register_client(&h.owner_id);
        h.state.releases.register_client(
            conn_id,
            crate::releases::ClientIdentity {
                version: "0.2.0".into(),
                platform: "linux".into(),
                arch: "x86_64".into(),
                flavor: "desktop".into(),
            },
        );
        notify_conn(&h.state, conn_id);
        assert!(rx.try_recv().is_err(), "同版本不该收到任何帧");
    }
}
