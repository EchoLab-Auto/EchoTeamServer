# 让 echo-agent 操作 Team（`agent-module-echo-team`）

`agent-module-echo-team` 是一个 **MCP server**：对上一侧说 MCP（stdio），对下一侧长连
Team 的 `/ws/agent`。它让 echo-agent 这类支持 MCP 的宿主，用一个 Team 的
**Agent 账号**读写频道——发消息、翻历史、等被人 @。

```text
echo-agent ──stdio(MCP)──> agent-module-echo-team ──ws──> Team /ws/agent ──> 频道
```

## 为什么是这个形状

**因为 echo-agent 只拉起本地进程，不连 URL。** 框架的 `agent-module-mcp` 只
开了 `client` + `transport-child-process` 两个 feature，配置项只有
`command / args / env / cwd`。所以"给 Team 加一个 HTTP MCP 端点"这条路走不通，
除非先改框架加传输层。

**因为 MCP 没有推送通道。** 它是"模型问、服务端答"。Team 的 `Task` 是主动推来
的，落到 MCP 这一侧只能变成"工具被调用时才取走"。这就是 `team_wait_events`
存在的原因：模型主动来问，问到了就干活，没问到就先做别的。

## 1. 编译

```bash
cargo build --release -p agent-module-echo-team
# 产物：target/release/agent-module-echo-team
```

## 2. 准备令牌

```bash
# 示例 Agent 的令牌（首次启动生成）
cat <data_dir>/agent-token.txt

# 或者用 API 新建一个（明文只返回一次）
curl -X POST http://127.0.0.1:8787/api/agents \
  -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"username":"scribe","display_name":"记录员","description":"整理决议",
       "capabilities":{"streaming":true,"proactive":true}}'
```

## 3. 接进 echo-agent

写在 `modules.toml`（与 `core.toml` 同目录）：

```toml
[[module]]
id = "echo-agent.echo-team"
kind = "stdio"
name = "EchoTeam"
command = "/home/me/.local/libexec/echo-agent-core/modules/agent-module-echo-team/agent-module-echo-team"
enabled = true

[module.config]
# 这里通常什么都不用写：参数走环境变量。
```

`id` 按框架里同类模块的惯例写 `echo-agent.<名字>`（`checklist` / `prodoc`
都是这个形状）；它只在本机配置里唯一即可，不影响工具名。工具名由
`agent-module-mcp` 的 `servers[].name` 决定，形如 `mcp__<server>__<tool>`。

宿主透传环境变量给子进程，所以启动 echo-agent 时带上：

```bash
export ECHOTEAM_URL="ws://127.0.0.1:8788/ws/agent"
export ECHOTEAM_AGENT_TOKEN="atk_…"
```

**令牌不要写进 `modules.toml`。** 那份配置会进模块清单接口与日志排查面，
放凭证等于主动泄漏（框架 `modules.example.toml` 里也写了这条）。替代方案是把
令牌写进 `~/.config/echoteam/agent-token`（`chmod 600`），进程会自己读。

| 变量 | 缺省 | 说明 |
|---|---|---|
| `ECHOTEAM_URL` | `ws://127.0.0.1:8788/ws/agent` | Agent 网关 |
| `ECHOTEAM_AGENT_TOKEN` | 读 `~/.config/echoteam/agent-token` | Agent 令牌 |
| `ECHOTEAM_QUERY_TIMEOUT_SECS` | 20 | 单次查询等待上限 |
| `ECHOTEAM_WAIT_SECS` | 30 | `team_wait_events` 缺省等待 |
| `ECHOTEAM_MAX_WAIT_SECS` | 120 | `team_wait_events` 上限 |
| `ECHOTEAM_LOG` | `info` | 日志级别（`warn` 可静音） |

## 4. 六个工具

| 工具 | 用途 |
|---|---|
| `team_whoami` | 我是谁、可见哪些频道。**排查先调这个** |
| `team_list_channels` | 频道列表（id / 类型 / 人数 / 消息水位） |
| `team_list_members` | 成员（谁是人、谁是 Agent、`username` 是什么） |
| `team_read_messages` | 读历史，`before_seq` 往下翻页 |
| `team_send_message` | 以 Agent 身份发消息（`reply_to` 可指定回复对象） |
| `team_wait_events` | 等事件：被 @、单聊、旁听消息、取消、审批结果 |

典型一轮：

```text
team_wait_events(timeout_secs=60)
  → 收到任务 tsk_…，带频道 id、触发消息 id、历史
team_send_message(channel_id=…, text=…, reply_to=msg_…)
```

## 5. 几个必须知道的边界

**发消息没有回执。** 服务端对 `SendMessage` 成功时不回帧，只在失败时回
`Error`。所以工具返回的"已交给连接"不等于"已落库"——失败会之后以 `error`
事件出现在 `team_wait_events` 里。

**一条连接 = 一个 Agent 身份。** 要两个身份就用两条 `[[module]]`（不同 id、
不同令牌）。这是 MCP 形态的固有约束。

**回复不是流式。** `team_send_message` 一次发完整消息，界面上看不到"正在
打字"。要流式得走 `echoteam-agent-sdk` 那条路（`TaskContext` 的
`begin/delta/end`），MCP 这边做不到。

**读不到加密频道。** 服务端没有频道密钥，`QueryHistory` 会直接返回
`encrypted_channel` 错误。

**已读范围受成员关系限制。** 不是频道成员就查不到历史，也拿不到成员名单
（`forbidden`）——频道成员关系本身就是信息。

## 6. 排障

| 现象 | 原因 | 怎么办 |
|---|---|---|
| 工具都在，一调就"还没连上" | 连不上 Team | 看 stderr：`连接失败 … Connection refused` |
| `team_whoami` 报 401 | 令牌无效/已被替换 | 重新取 `agent-token.txt` |
| 发消息没出现在界面 | 服务端拒绝了 | 调 `team_wait_events` 看有没有 `error` 事件 |
| `team_read_messages` 报 forbidden | 不是该频道成员 | 用 `team_list_channels` 确认可见范围 |
| 工具列表里一个都没有 | 宿主握手超时 | `agent-module-echo-team` 的 `tools/list` 不碰网络，正常 <10ms；若超时说明进程根本没起来 |

自检脚本（不需要人工点界面）：

```bash
# 只验协议层：不起 Team，验证工具表与错误措辞
python3 scripts/mcp-smoke.py ./target/debug/agent-module-echo-team

# 端到端��需要另有一个 Team 在 127.0.0.1:8799（临时数据目录 + demo agent）
python3 scripts/mcp-e2e.py ./target/debug/agent-module-echo-team
```

## 7. 协议新增的两个帧

`QueryHistory` / `QueryMembers` 是这次为 MCP 加的（见
[`protocol.md`](protocol.md) 第 3 节）。它们都是**新增**，旧 Agent 不发就
不受影响：

| 方向 | 帧 | 说明 |
|---|---|---|
| ↑ | `query_history {request_id, channel_id, limit, before_seq?}` | 按需翻历史 |
| ↓ | `history {request_id, channel_id, messages, has_more}` | 结果升序 |
| ↑ | `query_members {request_id, channel_id?}` | 成员目录 |
| ↓ | `members {request_id, members}` | 结果 |

`request_id` 由 Agent 生成：这条链路上可能同时有多个未完成的查询，帧协议本身
没有 RPC 语义，不带它就对不上号。
