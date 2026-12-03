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
            allowed_origins: vec![
                "http://localhost:5173".to_string(),
                "http://127.0.0.1:5173".to_string(),
            ],
            web_dir: None,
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
        if let Ok(v) = std::env::var("ECHOTEAM_WEB_DIR") {
            self.web_dir = if v.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(v))
            };
        }
    }

    pub fn document_path(&self) -> PathBuf {
        self.data_dir.join("echoteam.json")
    }

    pub fn agent_token_path(&self) -> PathBuf {
        self.data_dir.join("agent-token.txt")
    }

    /// 首次运行时把配置写回磁盘（密钥持久化，重启后令牌仍然有效）。
    pub fn persist_if_missing(&self, path: &std::path::Path) -> anyhow::Result<()> {
        if path.exists() {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}
