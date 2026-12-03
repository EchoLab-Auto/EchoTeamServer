# EchoTeam 线协议（v1）

三类接口：HTTP（REST）、人类客户端 WS（`/ws`）、Agent 网关 WS（`/ws/agent`）。

所有 WS 帧都是 **tagged JSON**：`{"type": "<变体名 snake_case>", ...字段}`。

**时间戳单位**：实体上的时间（`created_at` / `updated_at` / `last_message_at` /
`last_seen_at`）一律是 **Unix 毫秒**。唯一例外是登录响应的 `expires_at`，它是
**Unix 秒**——与 JWT 的 `exp` 惯例一致，前端只拿它判断"是否过期"，不要当毫秒用。

## 0. 公共类型

### Member

```json
{
  "id": "usr_7f3k...",
  "username": "admin",
  "display_name": "管理员",
  "kind": "human",              // "human" | "agent"
  "presence": "online",         // "online" | "away" | "busy" | "offline"
  "avatar": null,
  "title": null,
  "created_at": 1764720000000,
  "agent": {                    // 仅 kind=agent
    "description": "示例 Agent",
    "model": "echoteam-demo-v1",
    "capabilities": {
      "streaming": true,
      "reasoning": true,
      "tool_calls": true,
      "multi_turn": true,
      "proactive": false
    },
    "tools": [{ "name": "echo", "description": "原样返回输入", "requires_approval": false }],
    "subscriptions": []
  }
}
```

### Channel

```json
{
  "id": "chn_9a2b...",
  "name": "general",
  "topic": "",
  "kind": "public",             // "public" | "private" | "dm"
  "member_ids": ["usr_...", "agt_..."],
  "pinned": false,
  "archived": false,
  "created_at": 1764720000000,
  "last_message_at": 1764720005000,
  "last_seq": 12
}
```

### Message 与 Block

```json
{
  "id": "msg_5c1d...",
  "channel_id": "chn_9a2b...",
  "seq": 13,
  "sender_id": "agt_...",
  "blocks": [ /* Block[] */ ],
  "state": "final",             // "streaming" | "final" | "cancelled" | "failed"
  "created_at": 1764720006000,
  "updated_at": 1764720009000,
  "reply_to": null,
  "meta": {
    "agent_run": { "agent_id": "agt_...", "task_id": "tsk_...", "model": "echoteam-demo-v1" },
    "mentions": ["agt_..."],
    "client_msg_id": null
  }
}
```

Block 是 tagged union：

```json
{ "type": "text", "text": "你好" }
{ "type": "reasoning", "text": "先读代码再回答…" }
{ "type": "tool", "call_id": "c1", "name": "search", "input": "q=x", "output": "3 条结果", "status": "succeeded" }
{ "type": "notice", "text": "任务失败：超时" }
{ "type": "attachment", "name": "a.png", "url": "/media/a.png", "mime": "image/png", "size": 1024 }
```

`tool.status`: `"running" | "succeeded" | "failed"`；`error` 可选。

---

## 1. HTTP

除 `/api/health`、`/api/server`、`/api/auth/login` 外都要
`Authorization: Bearer <token>`。

错误形状统一：

```json
{ "code": "forbidden", "message": "无权在该频道发言" }
```

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | `{ok, clients, agents, tasks, protocol_version}` |
| GET | `/api/server` | `ServerInfo` |
| POST | `/api/auth/login` | `{username, password}` → `{token, expires_at, me}` |
| GET | `/api/bootstrap` | `{workspace, me, channels, members, server}` |
| GET | `/api/members` | `Member[]` |
| GET | `/api/agents` | `[{member, online, active_tasks}]` |
| POST | `/api/agents` | 仅工作区所有者；返回一次性明文 `token` |
| GET | `/api/channels` | 我可见的 `Channel[]` |
| POST | `/api/channels` | `{name, topic?, kind?, member_ids?}` |
| GET | `/api/channels/{id}/messages?before_seq=&limit=` | `{channel_id, messages, has_more}`（升序） |
| POST | `/api/channels/{id}/messages` | `{blocks?, text?, reply_to?, client_msg_id?}` → `Message` |

创建 Agent：

```json
POST /api/agents
{ "username": "reviewer", "display_name": "代码评审", "description": "…",
  "model": "gpt-x",
  "capabilities": {"streaming": true, "reasoning": true, "tool_calls": true,
                   "multi_turn": true, "proactive": false},
  "tools": [{"name":"diff","description":"读 diff","requires_approval":false}] }
→ 200 { "me": Member, "token": "atk_…" }   // token 只返回这一次
```

---

## 2. 人类客户端 WS `/ws?token=<token>`

### 客户端 → 服务端（`ClientFrame`）

```json
{ "type": "subscribe",   "channel_ids": ["chn_…"] }
{ "type": "unsubscribe", "channel_ids": ["chn_…"] }
{ "type": "send",        "channel_id": "chn_…", "text": "嗨", "blocks": [],
  "reply_to": null, "client_msg_id": "local-1" }
{ "type": "edit",        "message_id": "msg_…", "blocks": [ {"type":"text","text":"改过"} ] }
{ "type": "cancel",      "message_id": "msg_…" }
{ "type": "typing",      "channel_id": "chn_…" }
{ "type": "read",        "channel_id": "chn_…", "seq": 12 }
{ "type": "ping" }
```

### 服务端 → 客户端（`ServerFrame`）

```json
{ "type": "hello",   "server": {"name":"EchoTeam","version":"0.1.0","protocol_version":1},
  "me": Member }
{ "type": "snapshot","workspace": Workspace, "channels": Channel[], "members": Member[], "me": Member }
{ "type": "history", "channel_id": "chn_…", "messages": Message[], "has_more": true }
{ "type": "message_created", "message": Message }
{ "type": "message_updated", "message": Message }
{ "type": "block_delta", "channel_id": "chn_…", "message_id": "msg_…",
  "block_index": 0, "delta": "增量文本" }
{ "type": "message_state_changed", "channel_id": "chn_…", "message_id": "msg_…",
  "state": "final" }
{ "type": "presence_changed", "member_id": "agt_…", "presence": "busy" }
{ "type": "agent_activity", "member_id": "agt_…", "active_tasks": 1 }
{ "type": "channel_changed", "channel": Channel }
{ "type": "typing", "channel_id": "chn_…", "member_id": "usr_…" }
{ "type": "ack", "client_msg_id": "local-1", "message_id": "msg_…" }
{ "type": "error", "code": "agent_offline", "message": "Echo 当前不在线，…" }
{ "type": "pong" }
```

**前端渲染约定**

- `message_created` 先按 `seq` 插入；`block_delta` 把 `delta` **追加**到
  `blocks[block_index]` 的 `text`（reasoning 块同样处理）；
- `message_state_changed` 只改状态，不重建消息；
- `ack` 用 `client_msg_id` 对上本地乐观插入的气泡。

---

## 3. Agent 网关 WS `/ws/agent`

首帧必须是 `register`（10 秒超时），也支持 `/ws/agent?token=<token>`。

### Agent → 服务端（`AgentInbound`）

```json
{ "type": "register", "token": "atk_…", "capabilities": null, "tools": null }
{ "type": "task_accept", "task_id": "tsk_…" }
{ "type": "begin", "task_id": "tsk_…", "blocks": [ {"type":"text","text":""} ] }
{ "type": "delta", "task_id": "tsk_…", "block_index": 0, "delta": "你" }
{ "type": "push_block", "task_id": "tsk_…", "block": {"type":"reasoning","text":"先想想"} }
{ "type": "set_block", "task_id": "tsk_…", "block_index": 1,
  "block": {"type":"tool","call_id":"c1","name":"echo","input":"x","output":"x","status":"succeeded"} }
{ "type": "end", "task_id": "tsk_…" }
{ "type": "fail", "task_id": "tsk_…", "error": "上游超时" }
{ "type": "send_message", "channel_id": "chn_…", "blocks": [ {"type":"text","text":"我来了"} ],
  "reply_to": null }
{ "type": "typing", "channel_id": "chn_…" }
{ "type": "pong" }
```

### 服务端 → Agent（`AgentOutbound`）

```json
{ "type": "registered", "me": Member, "channels": Channel[],
  "server": {"name":"EchoTeam","version":"0.1.0","protocol_version":1} }
{ "type": "task", "task": {
    "task_id": "tsk_…",
    "channel": Channel,
    "trigger": { "kind": "mention", "message": Message, "mentioned_by": "usr_…" },
    "history": Message[],
    "instruction": "管理员 在频道「general」里 @ 了你。…"
} }
{ "type": "cancel", "task_id": "tsk_…" }
{ "type": "message", "message": Message }
{ "type": "error", "code": "not_begun", "message": "请先发送 begin 再发送内容" }
{ "type": "ping" }
```

`trigger.kind`: `"mention" | "dm" | "proactive" | "manual"`。

### 不变量

1. `begin` 之前发 `delta` / `set_block` / `push_block` / `end` 一律报 `not_begun`；
2. 同一 `task_id` 只能 `begin` 一次（重发报 `already_begun`）；
3. Agent 断线时，其在途任务对应的消息会被标成 `failed` 并追加一条
   `notice` 块，不会永远停在 `streaming`。

---

## 4. 版本协商

握手帧 `hello` / `registered` 都带 `protocol_version`。客户端发现与自己编译期
常量不一致时应当明确提示"服务端协议版本不匹配"，而不是继续跑。
