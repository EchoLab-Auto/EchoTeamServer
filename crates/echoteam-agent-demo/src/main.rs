//! 示例 Agent：用 [`echoteam_agent_sdk`] 写一个完整的接入方。
//!
//! 它演示"完备接入"需要的四件事，也是协议的可执行文档：
//!
//! 1. **流式**：`begin_text` 建消息，`stream` 逐字追加；
//! 2. **推理**：`push_block` 插入 reasoning 块再往里写；
//! 3. **工具调用**：`tool_start` 插入 `running` 状态的 tool 块，`tool_finish`
//!    替换成 `succeeded`（保留入参，前端可回看）；
//! 4. **取消**：`stream` 内部检查 `cancelled()`，用户点停止就立即收手。
//!
//! 令牌来源：`ECHOTEAM_AGENT_TOKEN` 或 `<data_dir>/agent-token.txt`。

use std::time::Duration;

use echoteam_agent_sdk::{run_agent, TaskContext};
use echoteam_domain::model::Block;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let token = load_token()?;
    let url = std::env::var("ECHOTEAM_AGENT_URL")
        .unwrap_or_else(|_| "ws://127.0.0.1:8787/ws/agent".to_string());
    run_agent(url, token, handle_task).await
}

/// 一次任务的处理逻辑。
///
/// 这是**唯一**需要业务关心的部分：SDK 负责连接、注册、重连与帧时序，
/// 这里只决定"输出什么"。
async fn handle_task(ctx: TaskContext) -> anyhow::Result<()> {
    let text = ctx.trigger_text();
    let ask_time = text.contains("时间") || text.contains("几点") || text.to_lowercase().contains("time");
    // 需要审批的路径：消息里提到"清理"/"cleanup" 时走一次人工审批
    let needs_approval = text.contains("清理") || text.to_lowercase().contains("cleanup");
    tracing::info!(chars = text.chars().count(), ask_time, needs_approval, turn = ctx.task().turn_index, "开始处理");

    // 0 号块：正文（先建空壳，稍后流式填充）
    ctx.begin_text()?;

    // 1 号块：推理
    tokio::time::sleep(Duration::from_millis(120)).await;
    let reasoning = if ask_time {
        "用户问的是时间，这需要一次工具调用而不是凭空回答。"
    } else {
        "这条消息要求复述，不需要外部工具；直接流式回显即可。"
    };
    let idx_reasoning = ctx.push_block(Block::Reasoning {
        text: String::new(),
    })?;
    ctx.stream(idx_reasoning, reasoning, 1, Duration::from_millis(18))
        .await?;

    // 需要审批：工具块先标 running，再请求人工确认，等结果决定成功还是拒绝
    if needs_approval {
        let idx = ctx.tool_start("call-approve", "cleanup", "清理 /tmp 下 30 天前的临时文件")?;
        let outcome = ctx
            .request_approval(
                "call-approve",
                "cleanup",
                "清理 /tmp 下 30 天前的临时文件",
                Some("会删除文件".to_string()),
            )
            .await?;
        if outcome.approved {
            let who = outcome.decided_by.unwrap_or_else(|| "管理员".to_string());
            ctx.tool_finish(idx, "call-approve", "cleanup", "清理 /tmp 下 30 天前的临时文件", &format!("已批准并发起清理（审批人：{who}）"))?;
            ctx.stream(0, &format!("清理任务已获 {who} 批准，正在执行。"), 3, Duration::from_millis(20))
                .await?;
        } else {
            let why = outcome.note.unwrap_or_else(|| "未说明原因".to_string());
            ctx.tool_fail(idx, "call-approve", "cleanup", "清理 /tmp 下 30 天前的临时文件", &format!("被拒绝：{why}"))?;
            ctx.stream(0, &format!("清理被拒绝（{why}），我没有执行任何删除操作。"), 3, Duration::from_millis(20))
                .await?;
        }
        ctx.finish()?;
        return Ok(());
    }

    // 2 号块：工具调用（running → succeeded）
    let (tool_name, tool_input) = if ask_time {
        ("clock", "format=unix".to_string())
    } else {
        ("echo", text.clone())
    };
    let idx_tool = ctx.tool_start("call-1", tool_name, tool_input.clone())?;
    tokio::time::sleep(Duration::from_millis(450)).await;
    if ctx.cancelled() {
        return Ok(());
    }
    let tool_output = if ask_time {
        format!(
            "{} (unix 秒)",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        )
    } else {
        format!("原样返回 {} 个字符", text.chars().count())
    };
    ctx.tool_finish(idx_tool, "call-1", tool_name, tool_input, &tool_output)?;

    // 正文回填 0 号块
    let answer = if ask_time {
        format!("现在是 {tool_output}。")
    } else {
        format!(
            "收到你的消息：\n\n> {}\n\n共 {} 个字符。这是示例 Agent 的流式回复。",
            text.replace('\n', "\n> "),
            text.chars().count()
        )
    };
    ctx.stream(0, &answer, 3, Duration::from_millis(24)).await?;
    ctx.finish()?;
    Ok(())
}

fn load_token() -> anyhow::Result<String> {
    if let Ok(t) = std::env::var("ECHOTEAM_AGENT_TOKEN") {
        if !t.trim().is_empty() {
            return Ok(t.trim().to_string());
        }
    }
    let data_dir = std::env::var("ECHOTEAM_DATA_DIR").unwrap_or_else(|_| "data".to_string());
    let candidates = [
        std::path::PathBuf::from(&data_dir).join("agent-token.txt"),
        std::path::PathBuf::from("data/agent-token.txt"),
        std::path::PathBuf::from("../data/agent-token.txt"),
    ];
    for path in candidates {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let t = raw.trim().to_string();
            if !t.is_empty() {
                tracing::info!(file = %path.display(), "从文件读取 Agent 令牌");
                return Ok(t);
            }
        }
    }
    anyhow::bail!(
        "找不到 Agent 令牌：设置 ECHOTEAM_AGENT_TOKEN，或在服务端 data/agent-token.txt 可读位置运行"
    )
}
