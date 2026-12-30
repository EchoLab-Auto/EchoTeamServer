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
    "tools": [{ "name": "echo", "description": "原样返回输入", "requires_approval": false }]
  }
}
```

### Channel

```json
{
  "id": "chn_9a2b...",
  "workspace_id": "wsp_...",
  "encrypted": false,           // M4：加密频道（服务端只存密文，Agent 不得加入）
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
  "state": "final",             // streaming | final | cancelled | failed | deleted（撤回）
  "created_at": 1764720006000,
  "updated_at": 1764720009000,
  "reply_to": null,
  "meta": {
    "agent_run": { "agent_id": "agt_...", "task_id": "tsk_...", "model": "echoteam-demo-v1" },
    "mentions": ["agt_..."],
    "client_msg_id": null
  },
  "depth": 0,                   // M2：Agent 触发链深度（服务端上限 3）
  "edited_at": null,            // 最后一次编辑时间（毫秒）
  "deleted_at": null            // 撤回时间；撤回后 blocks 只剩一条 notice
}
```

Block 是 tagged union：

```json
{ "type": "text", "text": "你好" }
{ "type": "reasoning", "text": "先读代码再回答…" }
{ "type": "tool", "call_id": "c1", "name": "search", "input": "q=x", "output": "3 条结果", "status": "succeeded" }
```

> `reasoning` 与 `tool` 是 Agent 的内部过程块：协议仍接受（旧 Agent 不会报错），
> 但服务端收下后直接丢弃——不落库、不广播、不进历史。
> EchoTeam 是像 QQ 一样的输入 / 输出口，消息只承载聊天内容。

```json
{ "type": "notice", "text": "任务失败：超时" }
{ "type": "attachment", "name": "a.png", "url": "/api/attachments/att_.../a.png", "mime": "image/png", "size": 1024 }
// 附件块会写进给 Agent 的指令正文（名称 / MIME / 大小 / URL），Agent 用
// 自己的令牌 GET 该 URL 即可下载（权限同「这个 Agent 能读这个频道」）。
// 反向也一样：Agent 用自己的令牌 POST /api/attachments?channel_id=… 上传，
// 拿到 url 后把 attachment 块放进 send_message 的 blocks 发出（见 §3）。
// M4 E2EE：加密频道里的正文块。服务端只搬运，不解密也不校验内容。
{ "type": "encrypted", "ciphertext": "base64url", "nonce": "base64url", "key_version": 1 }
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
| POST | `/api/channels` | `{name, topic?, kind?, member_ids?, team_id?}`（`team_id` 建的时候就带上归属子组织，一次校验落库） |
| GET | `/api/channels/{id}/messages?before_seq=&limit=` | `{channel_id, messages, has_more}`（升序；拉取即标记已读） |
| GET | `/api/channels/{id}/agent-tasks?limit=50` | `{tasks:[{task_id,trigger_message_id,agent_id,status,created_at,updated_at}]}`；频道读权限，按触发消息 seq 倒序，同消息按 agent_id 升序。默认 50，范围 1–100。时间为毫秒，不返回已撤回触发消息的任务，不推进已读。 |
| POST | `/api/channels/{id}/messages` | `{blocks?, text?, reply_to?, client_msg_id?}` → `Message` |
| PATCH | `/api/channels/{id}` | `{name?, topic?, pinned?, archived?}`（改名/归档需管理员） |
| DELETE | `/api/channels/{id}` | 需管理员 |
| POST | `/api/channels/{id}/members` | `{member_ids}`（私聊不能加；公开 / 私有均可） |
| DELETE | `/api/channels/{id}/members/{member_id}` | 移除成员（自己可退；管理员可移除他人） |
| GET | `/api/teams/{id}/docs` | 这个团队（组织 / 子组织）的文档摘要列表 `TeamDocSummary[]`（不带正文，按 `updated_at` 倒序） |
| POST | `/api/teams/{id}/docs` | `{title, body?}` → `TeamDoc`（成员可写，访客只读；标题 ≤120 字，正文 ≤512KB） |
| GET | `/api/docs/{id}` | `TeamDoc`（含 Markdown 正文） |
| PATCH | `/api/docs/{id}` | `{title?, body?}` → `TeamDoc`（成员可写） |
| DELETE | `/api/docs/{id}` | `{ok: true}`（创建者本人或管理员） |
| GET | `/api/channels/{id}/unread` | `{channel_id, count, first_seq, read_seq}` |
| GET | `/api/unread` | `UnreadCount[]`（可见频道的未读汇总） |
| GET | `/api/search?q=&limit=&channel_id=` | `[{message, channel}]`（带 `channel_id` 只搜该频道；缺省搜我可见的全部频道。`q` 至少 2 字符） |
| PATCH | `/api/messages/{id}` | `{blocks}` → `Message`（只能编辑自己的、已完成的消息） |
| DELETE | `/api/messages/{id}` | 撤回（软删：正文清空、`seq` 保留、`state=deleted`） |
| GET | `/api/messages/{id}/replies` | `Message[]`（线程回复） |
| GET/PATCH | `/api/me` | 读/改自己的资料（`display_name` / `title` / `avatar`） |
| POST | `/api/me/password` | `{current_password, new_password}`（新密码 ≥ 8 字符） |
| GET/POST | `/api/workspaces` | 列出我的身份 / 新建工作区 `{name, with_demo_agent?}` |
| POST | `/api/auth/switch` | `{workspace_id}` → 换身份的新令牌 |
| POST | `/api/members` | 邀请成员 `{username, display_name?, role?, password?}` → `{member, password?}`（密码只回一次） |
| PATCH/DELETE | `/api/members/{id}` | 改资料/角色/停用；移除成员 |
| POST | `/api/members/{id}/transfer` | 转移所有权（仅 owner） |
| POST | `/api/agents` | 创建 Agent → `{me, token}`（token 只回一次） |
| PATCH | `/api/agents/{id}` | 改档案/能力/工具 |
| POST | `/api/agents/{id}/token` | 轮换令牌（旧令牌立即失效并断开旧连接） |
| GET | `/api/approvals?status=` | `ApprovalView[]` |
| POST | `/api/approvals/{id}` | `{approved, note?}` → `ApprovalView`（只能决定 pending 的） |
| GET | `/api/audit?action=&actor_id=&limit=&before_id=` | `AuditEntry[]`（需管理员） |
| GET/POST | `/api/webhooks` | 列/建 Webhook（`{url, events[]}`，创建时返回 secret） |
| DELETE/PATCH | `/api/webhooks/{id}` | 删除 / 启停 |
| POST | `/api/attachments?filename=&channel_id=` | 裸 body 上传 → `{attachment, url}`；成员令牌或 Agent 令牌（`atk_…`）。Agent 上传必须带 `channel_id`，且必须能在这个频道发言（`allow_post_channel`） |
| GET | `/api/attachments/{id}/{name}` | 下载（成员令牌或 Agent 令牌 `atk_…`，也可用 `?token=`）；Agent 只能下它能读的频道里的附件 |
| DELETE | `/api/attachments/{id}` | 删除未随消息发送的附件 |
| GET | `/api/storage` | `{used_bytes, quota_bytes, max_upload_bytes}` |
| GET | `/api/push/vapid` | `{enabled, public_key, subject, subscriptions}` |
| POST/DELETE | `/api/push/subscriptions` | 注册 / 取消 Web Push 订阅 |
| GET/PUT | `/api/e2ee/identity` | 列出成员公钥 / 上传自己的公钥 |
| GET/PUT | `/api/e2ee/channels/{id}/keys` | 取/存频道密钥信封（`{keys: [{member_id, wrapped_key}]}`） |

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
{ "type": "recall",      "message_id": "msg_…" }          // M1：撤回
{ "type": "load_more",   "channel_id": "chn_…", "before_seq": 42, "limit": 40 }
{ "type": "call_start",  "channel_id": "chn_…", "kind": "audio" }   // M4
{ "type": "call_accept", "call_id": "call_…" }
{ "type": "call_signal", "call_id": "call_…", "payload": { "kind": "offer", "sdp": "…" } }
{ "type": "call_end",    "call_id": "call_…" }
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
{ "type": "member_changed", "member": Member }
{ "type": "member_removed", "member_id": "usr_…" }
{ "type": "approval_requested", "approval": ApprovalView }   // M2
{ "type": "approval_decided",   "approval": ApprovalView }
{ "type": "unread_summary", "counts": [{ "channel_id": "chn_…", "count": 3, "first_seq": 12 }] }
{ "type": "call_state",  "call": CallView }                   // M4
{ "type": "call_signal", "call_id": "call_…", "from": "usr_…", "payload": { … } }
{ "type": "error", "code": "agent_offline", "message": "Echo 当前不在线，…" }
{ "type": "pong" }
```

**前端渲染约定**

- `message_created` 先按 `seq` 插入；`block_delta` 把 `delta` **追加**到
  `blocks[block_index]` 的 `text`（下发的消息里只有正文等可见块）；
- `message_state_changed` 只改状态，不重建消息；
- `ack` 只确认消息 ID；客户端按 `message_created` 或历史消息中的正式 `seq` 排序。HTTP 和 WS 重试同一次发送须复用 `client_msg_id`，去重范围为频道和发送者，首次写入为准。参见[可靠通信与恢复边界](reliability.md)。

---

## 3. Agent 网关 WS `/ws/agent`

首帧必须是 `register`（10 秒超时），也支持 `/ws/agent?token=<token>`。

仅当 `registered.message_ack` 为 true 时，主动发送可带非空 `client_msg_id`（最多 256 字节）。同一 Agent 在同一频道重试复用原 ID，首次落库为准；回执 `message_ack` 只确认消息记录，非附件、任务执行或用户阅读。`message_rejected` 表示本次请求未成功；超时或断线视为结果未知。旧端不带 ID 仍走原路径，无确认也不防重。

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
  "reply_to": null, "client_msg_id": "agent-request-1" }
// 附件同理：blocks 里放 {"type":"attachment", ...}（url 来自上面 POST /api/attachments）
// 即可发图片 / 文件；消息落库时会把对应附件记录绑定到消息上。
{ "type": "query_history", "request_id": "hq-1", "channel_id": "chn_…",
  "limit": 30, "before_seq": 42 }
{ "type": "query_members", "request_id": "mq-1", "channel_id": "chn_…" }
{ "type": "typing", "channel_id": "chn_…" }
{ "type": "pong" }
```

> `begin` / `push_block` / `set_block` 里的 `reasoning`、`tool` 块会被服务端丢弃
> （不落库、不广播、不进历史），但 Agent 侧的块下标仍按发出顺序计数：
> 服务端会把后续 `delta` / `set_block` 的下标映射到真正落库的块，落在丢弃块上的
> 增量与状态更新静默忽略。

### 服务端 → Agent（`AgentOutbound`）

```json
{ "type": "registered", "me": Member, "channels": Channel[],
  "message_ack":true, "server": {"name":"EchoTeam","version":"0.1.0","protocol_version":1} }
{ "type":"message_ack", "channel_id":"chn_…", "client_msg_id":"agent-request-1", "message_id":"msg_…", "seq":42 }
{ "type":"message_rejected", "channel_id":"chn_…", "client_msg_id":"agent-request-2", "code":"empty", "message":"消息内容为空" }
{ "type": "task", "task": {
    "task_id": "tsk_…",
    "channel": Channel,
    "trigger": { "kind": "mention", "message": Message, "mentioned_by": "usr_…" },
    "history": Message[],
    "instruction": "管理员 在频道「general」里 @ 了你。…"
} }
{ "type": "cancel", "task_id": "tsk_…" }
{ "type": "message", "message": Message }
{ "type": "history", "request_id": "hq-1", "channel_id": "chn_…",
  "messages": Message[], "has_more": true }
{ "type": "members", "request_id": "mq-1", "members": Member[] }
{ "type": "error", "code": "not_begun", "message": "请先发送 begin 再发送内容" }
{ "type": "ping" }
```

`trigger.kind`: `"mention" | "dm" | "proactive" | "manual"`。

### 不变量

1. `begin` 之前发 `delta` / `set_block` / `push_block` / `end` 一律报 `not_begun`；
2. 同一 `task_id` 只能 `begin` 一次（重发报 `already_begun`）；
3. Agent 断线时，其在途任务对应的消息会被标成 `failed` 并追加一条
   `notice` 块，不会永远停在 `streaming`；
4. `query_history` / `query_members` 的响应带 `request_id`，由 Agent 生成并负责
   配对——帧协议没有 RPC 语义，并发查询靠它区分。提出这两个帧的消费方是
   `agent-module-echo-team`（独立仓，MCP 形态的 Agent 客户端）；
5. 查询同样受成员关系约束：不是频道成员 → `forbidden`，加密频道则
   `query_history` 返回 `encrypted_channel`。

---

## 4. 版本协商

握手帧 `hello` / `registered` 都带 `protocol_version`。客户端发现与自己编译期
常量不一致时应当明确提示"服务端协议版本不匹配"，而不是继续跑。

---

## 5. 审批视图（M2）

```json
{
  "id": "apr_...",
  "channel_id": "chn_...",
  "message_id": "msg_...",
  "agent_id": "agt_...",
  "tool_name": "cleanup",
  "tool_input": "清理 /tmp 下 30 天前的临时文件",
  "call_id": "call-approve",
  "reason": "会删除文件",
  "status": "pending",
  "requested_at": 1796279490932,
  "decided_at": null,
  "decided_by": null,
  "note": null
}
```

`call_id` 是 **Agent 侧**的工具调用 id，与消息里 `ToolBlock.call_id` 对应。
服务端回传审批结果时必须用它（用 `tool_name` 会在同一工具被调用两次时串号）。

状态机：`pending → approved | rejected | expired`。只有 `pending` 能被决定；
超时（默认 600s）与 Agent 断线都会转 `expired` 并通知 Agent 视为拒绝。

## 6. 未读（M1）

未读 = 该频道 `seq > 我的读游标` 且**不是我自己发的**且未撤回的消息数。

读游标只前移不回退，来源有两处：
- 拉历史（`GET /messages`）或 `subscribe` 补发时自动推进到最新一条；
- 客户端显式 `{type:'read', channel_id, seq}`。

服务端在四个时机推 `unread_summary`：

1. 连接建立（`hello` + `snapshot` 之后）；
2. 处理 `subscribe`；
3. 处理 `read` 帧；
4. **频道内出现新消息**（对每个在线频道成员分别计算后各推一份）。

第 4 条是必须的：未读数取决于每个人的读游标，客户端算不出"别人读没读"，
只能靠服务端推。推送只发给**在线**成员（`client_count_of > 0`），离线成员
下次连上时拿全量。

一次聚合查询同时返回 `count` 与 `first_seq`（`MIN(seq)`），所以"每条新消息 ×
每个在线成员"是一次 SQL，不是一次汇总 + N 次补查。

## 7. E2EE 加密频道（M4）

服务端是**密钥信箱**，全程不接触明文：

```
① 每个成员生成 ECDH P-256 密钥对，公钥上传 PUT /api/e2ee/identity
② 建频道时 encrypted=true（必须是 private 或 dm；Agent 不能加入）
③ 创建者生成 32 字节 channelKey，对每个成员：
     ECDH(我的私钥, 成员公钥) → HKDF → AES-GCM 包住 channelKey
     PUT /api/e2ee/channels/{id}/keys  [{member_id, wrapped_key}]
④ 发消息：AES-GCM(channelKey, 明文, 随机 IV) → {type:'encrypted', ciphertext, nonce, key_version}
⑤ 收消息：拉 keys → 找自己那份 → 用自己私钥解包 → 得到 channelKey → 解密
```

服务端只做三件校验：频道确实加密、目标必须是频道成员、信封长度合理。
它**不解析**信封内容——解析会诱导它去理解密钥格式，那是把加密逻辑泄漏到服务端。

代价（协议层无法回避）：
1. Agent 不能参与加密频道（服务端没有私钥，给不出明文上下文）；
2. 新成员加入需要一名在线成员补发信封，否则该成员读不到历史；
3. 私钥在浏览器本地，换设备 = 历史不可读（除非做密钥备份）。

`missing_members` 字段列出还没有信封的成员，前端据此提示"需要一名在线成员补发密钥"。

## 8. Webhook（M3）

投递是**排队 + 后台 worker**（默认 5 秒轮询），不在发消息的请求路径上。

```http
POST <你的 url>
content-type: application/json
x-echoteam-timestamp: 1796279490932
x-echoteam-signature: sha256=<hex hmac_sha256(secret, "<timestamp>.<body>")>
user-agent: EchoTeam-Webhook/1

{"event":"message.create","workspace_id":"wsp_...","delivered_at":1796279490932,"data":{...}}
```

验签要点：
1. 用 `timestamp + "." + body` 做 HMAC（不是只签 body——否则旧请求可被重放）；
2. 时间戳与当前时间差超过 5 分钟视为无效；
3. 比较用常量时间。

**不跟随重定向**：订阅方返回 302 到内网地址时，跟随会让服务端变成 SSRF 跳板。

失败重试：10s → 20s → 40s → 80s，5 次后放弃（`status` 记最后一次的 HTTP 码或 -1）。
2xx 视为成功。

## 9. 离线推送（M4）

VAPID（ES256 JWT）+ RFC 8291 `aes128gcm` 加密，载荷：

```json
{"title":"张三 · general","body":"消息前 80 字…","url":"/c/chn_...","tag":"chn_..."}
```

- 服务端只在**该成员没有在线连接**时推送（在线的人 WS 已经收到）；
- 加密频道的推送正文是"（加密消息，请在应用内查看）"——服务端读不到明文；
- 4xx 响应视为订阅失效，服务端自动删除该订阅；
- VAPID 私钥落配置文件（0600），轮换会让所有既有订阅失效，所以运行期不提供轮换接口。

## 10. 通话信令（M4）

服务端只做三件事：记录"某频道有一通电话"、原样转发 SDP/ICE、超时清理。

```json
// 客户端 → 服务端
{"type":"call_start","channel_id":"chn_...","kind":"audio"}
{"type":"call_accept","call_id":"call_..."}
{"type":"call_signal","call_id":"call_...","payload":{"kind":"offer","sdp":"v=0..."}}
{"type":"call_end","call_id":"call_..."}

// 服务端 → 频道成员
{"type":"call_state","call":{"id":"call_...","state":"ringing","participants":["usr_..."]}}
{"type":"call_signal","call_id":"call_...","from":"usr_...","payload":{...}}
```

- 同一频道同时只允许一通（`ringing` 或 `active`）；
- 第二个人 `call_accept` 后转 `active`；
- `ringing` 超过 60 秒自动 `ended`（避免"永远响着"）；
- `payload` 服务端**不解析**——它是 WebRTC 的不透明数据，掺和进去只会让协议跟着 WebRTC 版本走；
- 媒体是 P2P：同机/同局域网直连，跨 NAT 需要部署 TURN（客户端配置，服务端不管）。
