//! 进程内共享状态。

use std::path::PathBuf;
use std::sync::Arc;

use echoteam_domain::protocol::ServerInfo;
use echoteam_domain::{Store, TokenAuthority};

use crate::config::Config;
use crate::hub::Hub;

/// 每个 handler 都拿这一份 `Clone`（内部全是 `Arc` / 廉价复制）。
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub hub: Arc<Hub>,
    pub auth: Arc<TokenAuthority>,
    pub config: Arc<Config>,
    pub server: Arc<ServerInfo>,
    /// 附件落盘根目录（`<data_dir>/uploads`）。
    pub uploads_dir: Arc<PathBuf>,
    /// VAPID 密钥；未配置推送时为 `None`（`/api/push/vapid` 会如实汇报）。
    pub vapid: Option<Arc<crate::push::VapidKeys>>,
}

impl AppState {
    pub fn new(
        store: Store,
        hub: Hub,
        auth: TokenAuthority,
        config: Config,
        vapid: Option<crate::push::VapidKeys>,
    ) -> Self {
        let server = ServerInfo {
            name: "EchoTeam".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: echoteam_domain::protocol::PROTOCOL_VERSION,
        };
        let uploads_dir = config.data_dir.join("uploads");
        Self {
            store: Arc::new(store),
            hub: Arc::new(hub),
            auth: Arc::new(auth),
            config: Arc::new(config),
            server: Arc::new(server),
            uploads_dir: Arc::new(uploads_dir),
            vapid: vapid.map(Arc::new),
        }
    }
}
