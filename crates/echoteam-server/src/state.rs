//! 进程内共享状态。

use std::path::PathBuf;
use std::sync::Arc;

use echoteam_domain::protocol::ServerInfo;
use echoteam_domain::{Store, TokenAuthority};

use crate::config::Config;
use crate::hub::Hub;
use crate::releases::ReleaseStore;

/// 每个 handler 都拿这一份 `Clone`（内部全是 `Arc` / 廉价复制）。
#[derive(Clone)]
pub struct AppState {
    pub db: Arc<crate::db_executor::Executor>,
    pub sends: Arc<crate::message_service::SendMetrics>,
    pub metrics_owner: Option<String>,
    pub store: Arc<Store>,
    pub hub: Arc<Hub>,
    pub auth: Arc<TokenAuthority>,
    pub config: Arc<Config>,
    pub server: Arc<ServerInfo>,
    /// 附件落盘根目录（`<data_dir>/uploads`）。
    pub uploads_dir: Arc<PathBuf>,
    /// VAPID 密钥；未配置推送时为 `None`（`/api/push/vapid` 会如实汇报）。
    pub vapid: Option<Arc<crate::push::VapidKeys>>,
    /// 客户端发行清单 + 在线客户端版本登记。`AppState::new` 里按
    /// `config.releases_path()` 打开，不需要调用方关心。
    pub releases: Arc<ReleaseStore>,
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
        let releases = ReleaseStore::open(config.releases_path());
        Self {
            db: Arc::new(crate::db_executor::Executor::new(
                std::env::var("ECHOTEAM_DB_OFFLOAD").as_deref() != Ok("0"),
            )),
            sends: Arc::default(),
            metrics_owner: std::env::var("ECHOTEAM_METRICS_OWNER_ID").ok().filter(|id| !id.is_empty()),
            store: Arc::new(store),
            hub: Arc::new(hub),
            auth: Arc::new(auth),
            config: Arc::new(config),
            server: Arc::new(server),
            uploads_dir: Arc::new(uploads_dir),
            vapid: vapid.map(Arc::new),
            releases: Arc::new(releases),
        }
    }
}
