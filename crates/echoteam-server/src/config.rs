//! 服务端配置：JSON 文件 + 环境变量覆盖。
//!
//! 优先级：环境变量 > 配置文件 > 内置默认值。默认值可以直接跑起来给本地
//! 开发用（绑 `127.0.0.1:8787`、`data/` 目录、admin/admin123），但启动日志
//! 会明确警告"这是开发默认密码"。

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// 监听地址。
    pub bind: String,
    /// 数据目录（`echoteam.json` 与生成的 agent 令牌都放这里）。
    pub data_dir: PathBuf,
    /// 工作区名称（首次初始化时写入）。
    pub workspace_name: String,
    /// 令牌签名密钥。留空表示首次启动自动生成并回写到配置文件。
    pub token_secret: String,
    /// 令牌有效期（秒）。
    pub token_ttl_secs: i64,
    /// 首次启动创建的初始管理员。
    pub admin_username: String,
    pub admin_password: String,
    /// 首次启动是否创建一个示例 Agent（`echo`）。
    pub demo_agent: bool,
    /// 允许跨域的前端来源（开发期 vite 默认端口）。
    pub allowed_origins: Vec<String>,
    /// 前端构建产物目录（含 `index.html`）。`None` = 试默认位置 `web/dist`，
    /// 不存在就只提供 API。开发期用 vite 代理时不需要它。
    #[serde(default)]
    pub web_dir: Option<PathBuf>,
    /// 客户端发行包目录（`index.json` + `files/`）。`None` = `<data_dir>/releases`。
    ///
    /// 独立成字段的理由：安装包和聊天数据是两种东西——前者几百 MB、备份策略
    /// 完全不同（数据库要天天备份，安装包丢了重新打包即可），放在同一个目录
    /// 里迟早有人对误操作。
    #[serde(default)]
    pub releases_dir: Option<PathBuf>,
    /// 单个附件上限（字节）。默认 25 MB——与多数 IM 的图片/文档上限同量级。
    pub max_upload_bytes: u64,
    /// 工作区附件总配额（字节）。默认 2 GB。
    pub workspace_quota_bytes: i64,
    /// 工具审批的超时（秒）：超时的 pending 审批转 expired，Agent 会收到拒绝。
    pub approval_timeout_secs: i64,
    /// Webhook 投递 worker 的轮询间隔（秒）。
    pub webhook_poll_secs: u64,
    /// VAPID 私钥（base64url）；留空则自动生成一对并回写配置。
    #[serde(default)]
    pub vapid_private_key: String,
    /// VAPID 公钥（base64url）。
    #[serde(default)]
    pub vapid_public_key: String,
    /// VAPID subject（`mailto:` 或 URL）。
    #[serde(default)]
    pub vapid_subject: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8787".to_string(),
            data_dir: PathBuf::from("data"),
            workspace_name: "EchoTeam".to_string(),
            token_secret: String::new(),
            token_ttl_secs: 7 * 24 * 3600,
            admin_username: "admin".to_string(),
            admin_password: "admin123".to_string(),
            demo_agent: true,
            // 两类来源：vite 开发服务器（端口 5173），以及桌面/手机壳。
            // 壳里的页面来自自定义协议而不是 http origin，浏览器照样会带
            // `Origin: tauri://localhost`（Linux/macOS）或
            // `Origin: http://tauri.localhost`（Android/Windows），
            // 不放行的话壳内所有 fetch 都会被 CORS 挡在门外。
            allowed_origins: vec![
                "http://localhost:5173".to_string(),
                "http://127.0.0.1:5173".to_string(),
                "tauri://localhost".to_string(),
                "http://tauri.localhost".to_string(),
                "https://tauri.localhost".to_string(),
                // 自定义协议页面的 Origin 在某些 WebKit 版本里被序列化成
                // 字面量 "null"（不透明来源的标准表示）。不放行的话，前端
                // 拿到的永远是 "Load failed"，而服务端看不到任何请求痕迹。
                // 代价可接受：鉴权仍靠 Bearer 令牌，CORS 只决定"能不能读响应"。
                "null".to_string(),
            ],
            web_dir: None,
            releases_dir: None,
            max_upload_bytes: 25 * 1024 * 1024,
            workspace_quota_bytes: 2 * 1024 * 1024 * 1024,
            approval_timeout_secs: 600,
            webhook_poll_secs: 5,
            vapid_private_key: String::new(),
            vapid_public_key: String::new(),
            vapid_subject: "mailto:admin@example.com".to_string(),
        }
    }
}

impl Config {
    /// 载入：`ECHOTEAM_CONFIG` 指定的 JSON（缺省 `echoteam.config.json`，不存在则忽略）。
    pub fn load() -> anyhow::Result<Self> {
        let path = std::env::var("ECHOTEAM_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("echoteam.config.json"));
        let mut cfg = if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            serde_json::from_str(&raw)
                .map_err(|e| anyhow::anyhow!("配置文件 {} 解析失败: {e}", path.display()))?
        } else {
            Self::default()
        };
        cfg.apply_env();
        // 空 subject 会让 VAPID 的 JWT `sub` 缺失（推送服务直接 403），
        // 而"配置文件里写了个空串"是最容易发生的形态。
        if cfg.vapid_subject.trim().is_empty() {
            cfg.vapid_subject = "mailto:admin@example.com".to_string();
        }
        Ok(cfg)
    }

    fn apply_env(&mut self) {
        fn env<T: std::str::FromStr>(key: &str) -> Option<T> {
            std::env::var(key).ok().and_then(|v| v.parse().ok())
        }
        if let Ok(v) = std::env::var("ECHOTEAM_BIND") {
            self.bind = v;
        }
        if let Ok(v) = std::env::var("ECHOTEAM_DATA_DIR") {
            self.data_dir = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("ECHOTEAM_TOKEN_SECRET") {
            self.token_secret = v;
        }
        if let Ok(v) = std::env::var("ECHOTEAM_ADMIN_USER") {
            self.admin_username = v;
        }
        if let Ok(v) = std::env::var("ECHOTEAM_ADMIN_PASSWORD") {
            self.admin_password = v;
        }
        if let Some(v) = env::<bool>("ECHOTEAM_DEMO_AGENT") {
            self.demo_agent = v;
        }
        if let Some(v) = env::<i64>("ECHOTEAM_TOKEN_TTL_SECS") {
            self.token_ttl_secs = v;
        }
        if let Some(v) = env::<u64>("ECHOTEAM_MAX_UPLOAD_MB") {
            self.max_upload_bytes = v * 1024 * 1024;
        }
        if let Some(v) = env::<i64>("ECHOTEAM_QUOTA_MB") {
            self.workspace_quota_bytes = v * 1024 * 1024;
        }
        if let Some(v) = env::<i64>("ECHOTEAM_APPROVAL_TIMEOUT_SECS") {
            self.approval_timeout_secs = v;
        }
        if let Ok(v) = std::env::var("ECHOTEAM_VAPID_SUBJECT") {
            if !v.trim().is_empty() {
                self.vapid_subject = v;
            }
        }
        if let Ok(v) = std::env::var("ECHOTEAM_WEB_DIR") {
            self.web_dir = if v.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(v))
            };
        }
        if let Ok(v) = std::env::var("ECHOTEAM_RELEASES_DIR") {
            self.releases_dir = if v.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(v))
            };
        }
    }

    /// 发行包根目录：`releases_dir` 优先，否则 `<data_dir>/releases`。
    pub fn releases_path(&self) -> PathBuf {
        self.releases_dir
            .clone()
            .unwrap_or_else(|| self.data_dir.join("releases"))
    }

    /// SQLite 库路径。
    pub fn document_path(&self) -> PathBuf {
        self.data_dir.join("echoteam.db")
    }

    /// M0 时代的 JSON 文档路径（仅迁移时读）。
    pub fn legacy_json_path(&self) -> PathBuf {
        self.data_dir.join("echoteam.json")
    }

    pub fn agent_token_path(&self) -> PathBuf {
        self.data_dir.join("agent-token.txt")
    }

}
