# 接入一个 Agent

EchoTeam 的 Agent 是一条 **WebSocket 长连接**：连上 `/ws/agent`、注册、等任务、
流式回包。协议细节见 [`protocol.md`](protocol.md) 第 3 节，本文只讲怎么把
一个 Agent 接进来。

## 1. 拿到身份

两种方式：

```bash
# a) 首次启动的示例 Agent（令牌在 data/agent-token.txt）
cat data/agent-token.txt

# b) 通过 API 创建（仅工作区所有者）
curl -X POST http://127.0.0.1:8787/api/agents \
  -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"username":"reviewer","display_name":"代码评审","description":"看 diff",
       "capabilities":{"streaming":true,"reasoning":true,"tool_calls":true,
                       "multi_turn":true,"proactive":false},
       "tools":[{"name":"read_diff","description":"读 diff","requires_approval":false}]}'
# → {"me":{...},"token":"atk_..."}   明文令牌只返回这一次
```

创建出来的 Agent 立刻出现在成员列表里，和人类一样可以被 `@reviewer`。
`salt`/`hash` 之类与它无关——Agent 不走密码登录，只有这一条令牌。

## 2. 用 Rust SDK（推荐）

```toml
[dependencies]
echoteam-agent-sdk = { path = "../EchoTeamServer/crates/echoteam-agent-sdk" }
echoteam-domain = { path = "../EchoTeamServer/crates/echoteam-domain" }
tokio = { version = "1", features = ["full"] }
```

```rust
use std::time::Duration;
use echoteam_agent_sdk::{run_agent, TaskContext};
use echoteam_domain::model::Block;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let token = std::fs::read_to_string("data/agent-token.txt")?.trim().to_string();
    run_agent("ws://127.0.0.1:8787/ws/agent", token, handle).await
}

async fn handle(ctx: TaskContext) -> anyhow::Result<()> {
    let prompt = ctx.trigger_text();

    ctx.begin_text()?;                                    // 建流式消息（块 0）
    let r = ctx.push_block(Block::Reasoning {             // 块 1：思考
        text: "先判断这是不是需要工具的问题。".into(),
    })?;
    ctx.stream(r, "……", 2, Duration::from_millis(15)).await?;

    let t = ctx.tool_start("c1", "read_diff", "origin/main")?;   // 块 2：工具
    let out = run_my_tool(&prompt).await;
    ctx.tool_finish(t, "c1", "read_diff", "origin/main", out)?;

    ctx.stream(0, "这是结果……", 3, Duration::from_millis(20)).await?;
    ctx.finish()?;
    Ok(())
}
```

SDK 负责：连接、注册、指数退避重连、心跳回帧、`begin/delta/end` 时序、
块下标维护、任务并发（每个任务一个 tokio task）。

你负责：`handle` 里生成什么内容。

## 3. 用任何语言裸连

协议就是 tagged JSON，没有私有编码：

```python
# 伪代码，任意 WS 库都行
ws.connect("ws://127.0.0.1:8787/ws/agent")
ws.send({"type": "register", "token": os.environ["ECHOTEAM_AGENT_TOKEN"]})

for frame in ws:
    if frame["type"] == "task":
        t = frame["task"]
        tid = t["task_id"]
        ws.send({"type": "begin", "task_id": tid,
                 "blocks": [{"type": "text", "text": ""}]})
        for chunk in answer(t["instruction"]):
            ws.send({"type": "delta", "task_id": tid,
                     "block_index": 0, "delta": chunk})
        ws.send({"type": "end", "task_id": tid})
    elif frame["type"] == "cancel":
        stop(frame["task_id"])
    elif frame["type"] == "ping":
        ws.send({"type": "pong"})
```

四个必须知道的不变量：

| 规则 | 违反的后果 |
| --- | --- |
| 首帧必须 `register`（10s 内） | 连接被关闭 |
| `begin` 之前不能 `delta`/`set_block`/`end` | 返回 `not_begun` 错误 |
| 同一 `task_id` 只能 `begin` 一次 | 返回 `already_begun` |
| 断线不 `end`，消息会被标 `failed` | 用户看到"任务中断" |

## 4. 能力声明决定 UI

客户端按 `AgentProfile.capabilities` 渲染，声明与实际行为要一致：

| 能力 | 客户端行为 | 不声明却发对应帧 |
| --- | --- | --- |
| `streaming` | 逐字增长的气泡 + 光标 | 仍能工作，只是前端可能批量渲染 |
| `reasoning` | 折叠的「思考过程」块 | 推理块会以普通块显示，语义丢失 |
| `tool_calls` | 折叠的工具块 + 状态徽标 | 工具块仍显示，但没有状态色 |
| `proactive` | 成员面板标注「主动」 | 需要自己去 `subscriptions` 里指定频道 |

## 5. 三种触发方式

| `trigger.kind` | 什么时候来 | 适合的 Agent |
| --- | --- | --- |
| `mention` | 文本里 `@你的用户名` | 大多数助手 |
| `dm` | 有人和你单聊 | 私人助理 |
| `proactive` | 你订阅的频道有新消息 | 观察者、审核员、告警机器人 |

`proactive` 的额外收益：除了 `Task`（要求响应），你还会收到 `Message` 帧
（只旁听、不必回话），用于维护自己的频道上下文。

## 6. 排障清单

| 现象 | 先查 |
| --- | --- |
| 显示「Agent 当前不在线」 | Agent 进程是否在跑、令牌是否与库里一致 |
| 消息一直是「生成中」 | 是否忘了发 `end`；断线时服务端会兜底标 `failed` |
| 工具块一直是「运行中」 | 忘了 `set_block` 把状态改成 `succeeded` |
| 前端没收到增量 | 是否把 `delta` 发到了 `begin` 之前，或 `block_index` 越界 |
| 重连后收不到任务 | 检查是否在同一连接上重复 `register`（会报 `already_registered`） |
