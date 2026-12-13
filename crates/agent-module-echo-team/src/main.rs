//! `agent-module-echo-team`：把 EchoTeam 的频道读写暴露成 MCP 工具。
//!
//! # 它解决什么
//!
//! echo-agent 只会拉起**本地进程**形态的 MCP server（框架 `agent-module-mcp`
//! 只开了 `client` + `transport-child-process`）。所以"让 agent 用 Team 的
//! Agent 账号干活"不能靠给 Team 加一个 HTTP MCP 端点，只能在这里放一个
//! 进程：一侧说 MCP（stdio），另一侧长连 Team 的 `/ws/agent`。
//!
//! ```text
//! echo-agent ──stdio(MCP)──> agent-module-echo-team ──ws──> Team /ws/agent ──> 频道
//! ```
//!
//! # 配置（环境变量，不是 modules.toml）
//!
//! | 变量 | 缺省 | 作用 |
//! |---|---|---|
//! | `ECHOTEAM_URL` | `ws://127.0.0.1:8788/ws/agent` | Agent 网关地址 |
//! | `ECHOTEAM_AGENT_TOKEN` | 读令牌文件 | Agent 令牌 |
//! | `ECHOTEAM_QUERY_TIMEOUT_SECS` | 20 | 单次查询等待上限 |
//! | `ECHOTEAM_WAIT_SECS` | 30 | `team_wait_events` 缺省等待 |
//! | `ECHOTEAM_MAX_WAIT_SECS` | 120 | `team_wait_events` 最长等待 |
//!
//! 令牌不进 `modules.toml`：那份配置会进模块清单接口与日志排查面，放凭证
//! 等于主动泄漏（框架 `modules.example.toml` 里也写了这条）。
//!
//! # 日志
//!
//! 帧只走 stdout（MCP 的传输），日志一律走 stderr。往 stdout 写一个字符都会
//! 破坏帧格式。

mod client;
mod config;
mod server;
mod tools;

use anyhow::Context;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 日志走 stderr：stdout 是 MCP 的帧通道，混进一行日志就会让客户端解析失败
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_env("ECHOTEAM_LOG").unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    let config = config::Config::from_env().context("读取运行参数失败")?;
    tracing::info!(url = %config.url, "agent-module-echo-team 启动");

    let client = client::Client::new(&config);
    // 连接放后台常驻：服务端没起时进程照样活着，工具返回「正在连接」而不是崩溃
    client.spawn();

    let handler = server::TeamServer::new(client, config);
    let service = rmcp::ServiceExt::serve(handler, rmcp::transport::stdio())
        .await
        .context("MCP 握手失败")?;
    service.waiting().await.context("MCP 会话异常结束")?;
    Ok(())
}
