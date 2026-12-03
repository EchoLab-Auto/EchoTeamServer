//! 进程内共享状态。

use std::sync::Arc;

use echoteam_domain::protocol::ServerInfo;
use echoteam_domain::{Store, TokenAuthority};

use crate::config::Config;
use crate::hub::Hub;

/// 每个 handler 都拿这一份 `Clone`（内部全是 `Arc`）。
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub hub: Arc<Hub>,
    pub auth: Arc<TokenAuthority>,
    /// 保留给后续（上传大小限制、静态目录等读配置的 handler）。
    #[allow(dead_code)]
    pub config: Arc<Config>,
    pub server: Arc<ServerInfo>,
}

impl AppState {
    pub fn new(store: Store, hub: Hub, auth: TokenAuthority, config: Config) -> Self {
        let server = ServerInfo {
            name: "EchoTeam".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: echoteam_domain::protocol::PROTOCOL_VERSION,
        };
        Self {
            store: Arc::new(store),
            hub: Arc::new(hub),
            auth: Arc::new(auth),
            config: Arc::new(config),
            server: Arc::new(server),
        }
    }
}
