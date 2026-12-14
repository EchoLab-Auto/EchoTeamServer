//! EchoTeam 服务端入口。
//!
//! 装配顺序（每一步失败都必须拦住启动，而不是带病运行）：
//! 配置 → 密钥持久化 → 打开存储 → 侧表 → 种子数据 → VAPID → 路由 → 后台任务 → 监听。
//!
//! 后台任务有三类，都在监听之前起：
//! - Webhook 投递 worker（失败重试，指数退避）
//! - 审批超时清扫（把 pending 转 expired，并通知 Agent 拒绝）
//! - 通话清理（超时的 ringing 转 ended，避免"永远响着"）

mod bootstrap;
mod config;
mod dispatch;
mod http;
mod http_admin;
mod http_channels;
mod http_groups;
mod http_media;
mod http_teams;
mod http_updates;
mod hub;
mod migrate;
mod permissions;
mod push;
mod releases;
mod rtc;
mod state;
mod webhook;
mod ws_agent;
mod ws_client;

use std::net::SocketAddr;

use axum::extract::Request;
use axum::http::{header, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use echoteam_domain::{Store, TokenAuthority};
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::hub::Hub;
use crate::state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();

    let config_path = std::env::var("ECHOTEAM_CONFIG")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("echoteam.config.json"));
    let mut config = Config::load()?;
    let mut need_persist = false;

    // 密钥只生成一次并回写，否则每次重启都会踢掉所有登录态
    if config.token_secret.trim().is_empty() {
        config.token_secret = TokenAuthority::random_secret();
        need_persist = true;
    }
    // VAPID 同理：轮换会让所有既有推送订阅失效。
    // 注意这里不只是"为空才生成"——还要**自验**：配置文件里可能存在上一版
    // 实现留下的、格式不同却非空的密钥（例如占位实现的假串），那种值会让
    // 每次启动都在 from_parts 处失败，而推送功能静默消失。
    let vapid_ok = !config.vapid_private_key.trim().is_empty()
        && !config.vapid_public_key.trim().is_empty()
        && push::VapidKeys::from_parts(
            &config.vapid_private_key,
            &config.vapid_public_key,
            &config.vapid_subject,
        )
        .is_ok();
    if !vapid_ok {
        match push::VapidKeys::generate(&config.vapid_subject) {
            Ok(keys) => {
                config.vapid_private_key = keys.private_key_b64();
                config.vapid_public_key = keys.public_key.clone();
                need_persist = true;
                tracing::info!("已生成（或替换无效的）VAPID 密钥对并写入配置");
            }
            Err(e) => tracing::warn!(error = %e, "无法生成 VAPID 密钥，离线推送不可用"),
        }
    }
    if need_persist {
        if let Err(e) = persist_config(&config, &config_path) {
            tracing::warn!(error = %e, path = %config_path.display(), "无法回写配置（密钥仅本次有效）");
        }
    }
    std::fs::create_dir_all(&config.data_dir)?;
    std::fs::create_dir_all(config.data_dir.join("uploads"))?;

    let store = Store::open(Some(config.document_path()))?;
    // 先尝试迁移 M0 的 JSON 文档；迁移成功时 bootstrap 只会补 Agent 而不会重建工作区
    match migrate::maybe_migrate(&store, &config) {
        Ok(0) => {}
        Ok(n) => tracing::info!(messages = n, "旧数据迁移完成"),
        Err(e) => tracing::error!(error = %e, "旧数据迁移失败；服务将以空库启动"),
    }
    let report = bootstrap::bootstrap(&store, &config)?;
    if report.created_admin {
        tracing::warn!(
            user = %config.admin_username,
            "已创建初始管理员（请尽快修改密码）"
        );
        if config.admin_password == "admin123" {
            tracing::warn!("初始密码是开发默认值 admin123，仅限本机调试使用");
        }
    }
    if let Some(token) = &report.demo_agent_token {
        let path = config.agent_token_path();
        tracing::info!(agent = bootstrap::DEMO_AGENT_USERNAME, token_file = %path.display(), "示例 Agent 令牌就绪");
        if report.demo_agent_created {
            tracing::info!(token = %token, "示例 Agent 首次生成令牌");
        }
    }

    let auth = TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
    let vapid = if config.vapid_private_key.trim().is_empty() {
        None
    } else {
        match push::VapidKeys::from_parts(
            &config.vapid_private_key,
            &config.vapid_public_key,
            &config.vapid_subject,
        ) {
            Ok(keys) => Some(keys),
            Err(e) => {
                tracing::error!(error = %e, "VAPID 密钥无法加载，离线推送不可用");
                None
            }
        }
    };
    let app_state = AppState::new(store, Hub::new(), auth, config.clone(), vapid);
    http_media::ensure_identity_table(&app_state);

    // 后台任务（失败只记日志，不拖垮主服务）
    webhook::spawn_worker(app_state.clone());
    spawn_approval_reaper(app_state.clone());
    rtc::spawn_call_reaper(app_state.clone());

    let cors = if config.allowed_origins.iter().any(|o| o == "*") {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_headers(Any)
            .allow_methods(Any)
    } else {
        let origins: Vec<axum::http::HeaderValue> = config
            .allowed_origins
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();
        CorsLayer::new()
            .allow_origin(origins)
            .allow_headers(Any)
            .allow_methods(Any)
    };

    let mut router = Router::new()
        .route("/ws", get(ws_client::handler))
        .route("/ws/agent", get(ws_agent::handler))
        .merge(http::router())
        .merge(http_updates::router())
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        // 附件上传走裸 body，放宽默认的 2MB 限制到配置值 + 余量
        .layer(axum::extract::DefaultBodyLimit::max(
            (config.max_upload_bytes as usize).saturating_add(1024 * 1024),
        ))
        .with_state(app_state.clone());

    let web_dist = config
        .web_dir
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("web/dist"));
    if web_dist.join("index.html").exists() {
        tracing::info!(dir = %web_dist.display(), "托管前端静态资源");
        router = router
            .fallback_service(
                ServeDir::new(&web_dist).fallback(ServeFile::new(web_dist.join("index.html"))),
            )
            // 缓存策略必须按文件区分，否则「网页自更新」这件事在浏览器形态下
            // 直接失效：index.html 被缓存住，用户永远拿不到指向新资源的那份
            // 入口文件，而它引用的旧 js/css 又都是带哈希的老文件。
            .layer(axum::middleware::from_fn(static_cache_policy));
    } else {
        tracing::info!(dir = %web_dist.display(), "未找到前端构建产物，仅提供 API");
    }

    let addr: SocketAddr = config
        .bind
        .parse()
        .map_err(|e| anyhow::anyhow!("监听地址 {} 非法: {e}", config.bind))?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(
        %addr,
        version = env!("CARGO_PKG_VERSION"),
        protocol = echoteam_domain::protocol::PROTOCOL_VERSION,
        "EchoTeam 服务端已启动"
    );
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

/// 静态资源的缓存策略：外壳入口禁缓存，带哈希的资源永久缓存。
///
/// - `/` 与 `*/index.html`：**不许缓存**。它是唯一「文件名不带内容哈希」的
///   文件；一旦被中间层或浏览器缓存住，服务端换了前端产物用户也拿不到——
///   `reload()` 只会重新读同一份旧 HTML。
/// - `/assets/*`：Vite 产物的文件名里带内容哈希，内容变了名字就变，可以放心
///   标成 `immutable`，省掉每次打开都重新下载。
/// - 其余（`/api`、`/ws`、`/releases` 等）：不碰。API 响应自己带语义，
///   安装包另有一套（下载端点自己声明 `no-store`）。
async fn static_cache_policy(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    let mut response = next.run(request).await;
    let value = if path == "/" || path.ends_with("/index.html") {
        HeaderValue::from_static("no-cache, must-revalidate")
    } else if path.starts_with("/assets/") {
        HeaderValue::from_static("public, max-age=31536000, immutable")
    } else {
        return response;
    };
    response.headers_mut().insert(header::CACHE_CONTROL, value);
    response
}

/// 审批超时清扫：pending 太久没人处理时自动拒绝，Agent 才不会被永久挂住。
fn spawn_approval_reaper(state: AppState) {
    let timeout_ms = state.config.approval_timeout_secs * 1000;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            ticker.tick().await;
            let expired = state.store.expire_approvals(timeout_ms);
            if expired == 0 {
                continue;
            }
            // 通知对应 Agent：被拒绝（超时等同拒绝）
            for ws in state.store.workspaces() {
                for record in state.store.approvals_of(&ws.id, None) {
                    if record.status != echoteam_domain::store::ApprovalStatus::Expired {
                        continue;
                    }
                    // 只在"刚过期"的窗口里重发一次（10 秒内），避免反复打扰
                    if let Some(decided) = record.decided_at {
                        if echoteam_domain::id::now_millis() - decided > 10_000 {
                            continue;
                        }
                        state.hub.send_to_agent(
                            &record.agent_id,
                            &echoteam_domain::AgentOutbound::ApprovalDecision {
                                task_id: record.task_id.clone(),
                                call_id: record.call_id.clone(),
                                approved: false,
                                note: Some("审批超时，视为拒绝".to_string()),
                                decided_by: None,
                            },
                        );
                    }
                }
            }
            tracing::info!(count = expired, "审批超时已置为过期");
        }
    });
}

fn persist_config(config: &Config, path: &std::path::Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, serde_json::to_vec_pretty(config)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 配置里有令牌密钥与 VAPID 私钥，必须只有属主可读
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("ECHOTEAM_LOG")
        .unwrap_or_else(|_| EnvFilter::new("echoteam_server=info,tower_http=warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("收到退出信号，正在关闭");
}
