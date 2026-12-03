//! EchoTeam 服务端入口。
//!
//! 装配顺序（每一步失败都必须拦住启动，而不是带病运行）：
//! 配置 → 密钥持久化 → 打开存储 → 种子数据 → 路由 → 监听。

mod bootstrap;
mod config;
mod dispatch;
mod hub;
mod http;
mod state;
mod ws_agent;
mod ws_client;

use std::net::SocketAddr;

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

    // 密钥只生成一次并回写，否则每次重启都会踢掉所有登录态
    if config.token_secret.trim().is_empty() {
        config.token_secret = TokenAuthority::random_secret();
        if let Err(e) = config.persist_if_missing(&config_path) {
            tracing::warn!(error = %e, path = %config_path.display(), "无法回写配置（密钥仅本次有效）");
        }
    }
    std::fs::create_dir_all(&config.data_dir)?;

    let store = Store::open(Some(config.document_path()))?;
    let report = bootstrap::bootstrap(&store, &config)?;
    if report.created_admin {
        tracing::warn!(
            user = %config.admin_username,
            "已创建初始管理员（请尽快修改密码；M1 提供改密接口）"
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
    let app_state = AppState::new(store, Hub::new(), auth, config.clone());

    let cors = if config.allowed_origins.iter().any(|o| o == "*") {
        CorsLayer::new().allow_origin(Any).allow_headers(Any).allow_methods(Any)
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
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        .with_state(app_state.clone());

    // 前端构建产物（可选）：`web_dir` 配置优先，否则试默认位置 `web/dist`。
    // 找不到就只提供 API——不要把"没有前端"当成错误，开发期本来就靠 vite 代理。
    let web_dist = config
        .web_dir
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("web/dist"));
    if web_dist.join("index.html").exists() {
        tracing::info!(dir = %web_dist.display(), "托管前端静态资源");
        router = router.fallback_service(
            ServeDir::new(&web_dist).fallback(ServeFile::new(web_dist.join("index.html"))),
        );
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
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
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
