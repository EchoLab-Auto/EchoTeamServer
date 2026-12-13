//! 运行参数：从命令行 + 环境变量读取，**不从 `modules.toml` 读**。
//!
//! # 为什么 token 不进模块配置
//!
//! 框架侧 `modules.example.toml` 里明确写了这条：模块配置会进模块清单接口
//! 与日志排查面，凭证放那里等于主动泄漏。所以这里只认两种来源——环境变量
//! （宿主进程透传给子进程）和 0600 的令牌文件。
//!
//! # 为什么默认端口是 8788
//!
//! Team 服务端的缺省监听是 `0.0.0.0:8788`（见 `deploy/echoteam.config.example.json`）。
//! 早先 SDK 文档里的 `8787` 是旧值，写死 8787 会让新部署默认连错端口。

use std::path::PathBuf;

/// 服务端地址的缺省值。
pub const DEFAULT_URL: &str = "ws://127.0.0.1:8788/ws/agent";

/// 令牌文件的缺省位置（`$XDG_CONFIG_HOME/echoteam/agent-token`）。
pub const TOKEN_FILE: &str = "echoteam/agent-token";

/// 启动参数。
#[derive(Debug, Clone)]
pub struct Config {
    /// Agent 网关地址（`ws://host:port/ws/agent`）。
    pub url: String,
    /// Agent 令牌（`atk_…`）。
    pub token: String,
    /// 单次 `QueryHistory` 的等待上限。
    pub query_timeout_secs: u64,
    /// `team_wait_events` 的缺省等待秒数。
    pub default_wait_secs: u64,
    /// `team_wait_events` 允许的最长等待秒数。
    pub max_wait_secs: u64,
}

impl Config {
    /// 按 环境变量 → 令牌文件 的顺序解析；缺 token 直接报错。
    ///
    /// 缺 token 是**硬错误**：没有它这个进程什么也做不了，静默降级成
    /// "工具都在但一调就失败"只会让人以为是服务端的问题。
    pub fn from_env() -> anyhow::Result<Self> {
        let url = std::env::var("ECHOTEAM_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_URL.to_string());

        let token = match std::env::var("ECHOTEAM_AGENT_TOKEN")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        {
            Some(token) => token,
            None => read_token_file().ok_or_else(|| {
                anyhow::anyhow!(
                    "缺少 Agent 令牌：设置 ECHOTEAM_AGENT_TOKEN，或把令牌写进 {}（权限建议 0600）",
                    token_file_path().display()
                )
            })?,
        };

        Ok(Self {
            url,
            token,
            query_timeout_secs: env_u64("ECHOTEAM_QUERY_TIMEOUT_SECS", 20),
            default_wait_secs: env_u64("ECHOTEAM_WAIT_SECS", 30),
            max_wait_secs: env_u64("ECHOTEAM_MAX_WAIT_SECS", 120),
        })
    }
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

/// `$XDG_CONFIG_HOME/echoteam/agent-token`，回退 `~/.config/…`。
pub fn token_file_path() -> PathBuf {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var("HOME").ok().map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(TOKEN_FILE)
}

fn read_token_file() -> Option<String> {
    let text = std::fs::read_to_string(token_file_path()).ok()?;
    let token = text.trim().to_string();
    (!token.is_empty()).then_some(token)
}
