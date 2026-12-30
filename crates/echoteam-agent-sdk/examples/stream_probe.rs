use echoteam_agent_sdk::run_agent;
use std::env;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = env::var("PROBE_URL")?;
    let port = url
        .strip_prefix("ws://127.0.0.1:")
        .and_then(|s| s.strip_suffix("/ws/agent"))
        .and_then(|s| s.parse::<u16>().ok());
    anyhow::ensure!(
        url == "ws://127.0.0.1/ws/agent" || port.is_some_and(|p| p != 0),
        "PROBE_URL must be ws://127.0.0.1[:port]/ws/agent"
    );
    let token = env::var("PROBE_TOKEN")?;
    run_agent(url, token, |ctx| async move {
        ctx.begin_text()?;
        for _ in 0..256 {
            ctx.delta(0, "xxxxxxxxxxxxxxxx")?;
        }
        ctx.finish()
    })
    .await
}
