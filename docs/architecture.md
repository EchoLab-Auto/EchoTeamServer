# EchoTeam 架构

> 一个定位类似飞书的即时通讯系统，**把 Agent 当作一等成员**而不是外挂机器人。

## 1. 组成

| 仓库 | 角色 | 技术 |
| --- | --- | --- |
| `EchoTeamServer` | 服务端：HTTP API + 人类客户端 WS + Agent 网关 WS | Rust / axum / tokio |
| `EchoTeamClient` | 客户端：Web 前端 | Vue 3 + Vite + `@echolab-auto/ui-frame` |
| `ui-frame` | UI 组件库（新拟态），`chat` 子模块提供聊天原子 | 外部依赖，不在本项目管理 |

服务端是一个 Cargo workspace：

```text
crates/
├── echoteam-domain/      领域模型 + 线协议 + 存储 + 鉴权（零网络依赖）
├── echoteam-server/      axum 装配：路由、两个 WS 端点、派发
└── echoteam-agent-demo/  示例 Agent（演示流式 / 推理 / 工具调用）
```

## 2. 核心立场：Agent 是一等成员

大多数 IM 的"机器人"是外部 webhook：它们没有身份、不在成员列表、无法被 @、
产出只能是纯文本。EchoTeam 的模型里：

- Agent 就是 `Member`，`kind = agent`，有人类成员完全一样的成员关系、
  在频道成员列表里出现、能被 `@username` 提及、有自己的在线状态；
- 区别只有三点：多一个 `AgentProfile`（能力声明 / 工具清单 / 订阅频道）、
  用独立的 Agent 令牌鉴权、走专门的 `/ws/agent` 网关；
- 消息里可以直接承载**推理过程**与**工具调用**（`Block` 枚举），前端把工具
  调用折叠成可展开块，而不是把它压成一段文本。

### 唤醒规则

| 触发 | 条件 |
| --- | --- |
| `mention` | 文本里 `@username` 命中该 Agent |
| `dm` | 单聊频道的对方是 Agent |
| `proactive` | Agent 声明了 `capabilities.proactive` 且（未限定订阅 / 订阅了该频道） |

离线 Agent 不会静默吞消息：服务端给触发者回 `error` 帧（`agent_offline`）。

## 3. 数据模型

```text
Workspace ──* Member        (kind: human | agent)
          ──* Channel        (kind: public | private | dm)
                ──* Message  (blocks: text | reasoning | tool | notice | attachment)
```

- **Message 的内容是 `Block[]`**：一条消息可以由"一段思考 + 一次工具调用 +
  一段回答"组成。这让流式输出、工具状态流转、可折叠渲染都成为一等能力。
- **seq 是频道内单调递增水位**：客户端据此排序、补拉、计算未读。
- **持久化是整份 JSON 文档**（`data/echoteam.json`，原子写）。`Store` 把
  持久化关在 `RwLock + tmp→fsync→rename` 的壳里，领域操作是 `Document`
  上的纯方法，M2 换 SQLite 时不影响协议层。

## 4. 两条连接

```text
人类客户端 ──WS /ws?token=…──►  Hub ──► 按频道成员广播
Agent      ──WS /ws/agent───►  Hub ──► task 派发 / 流式回传
```

`Hub` 只维护"连接 → 下行队列"与"task → 消息"两条映射，**不做可见性判定**
——可见性由 store 算出成员列表后传入，避免两份真相。

### 一次 @Agent 的完整时序

```text
用户 ──Send──► 服务端：落库(seq) ──MessageCreated──► 频道成员
                     │
                     └─ 解析 @ → AgentTask ──► Agent
                                                │
        MessageCreated ◄── Begin(blocks) ───────┤
        BlockDelta     ◄── Delta × N ───────────┤
        MessageUpdated ◄── PushBlock/SetBlock ──┤
        MessageState   ◄── End ─────────────────┘
```

## 5. 鉴权

- 人类：`POST /api/auth/login` → HMAC 签名的自包含令牌（`member_id|exp|nonce`），
  重启不失效；密码用 PBKDF2-lite（sha256 迭代 + 每用户盐），
  `Credential` 记下盐与迭代次数，升级算法不失效老密码。
- Agent：一次性下发明文令牌（库中只存 sha256），连接时首帧 `register`。
- 所有比较走常量时间实现。

## 6. 路线图

| 里程碑 | 内容 | 状态 |
| --- | --- | --- |
| **M0** | 登录 / 频道 / 消息 / 流式 Block / Agent 网关 / 示例 Agent / Web 客户端 | 本次 |
| M1 | 未读与已读、消息搜索、消息编辑撤回、改密、成员管理、附件上传 | 计划 |
| M2 | SQLite 存储、Agent 工具审批流、多轮会话上下文、Agent 互相 @ | 计划 |
| M3 | 多工作区、权限模型、审计日志、Webhook 与外部系统集成 | 计划 |
| M4 | 端到端加密、离线推送、音视频（远期） | 愿景 |

## 7. 已知取舍（M0 明确不做）

- **单进程、单工作区**：`Document` 里只有一份 workspace；多租户要按
  `workspace_id` 分文档。
- **存储全量在内存**：适合中小团队与调试，消息表上万条后要换 SQLite。
- **无消息级权限**：私有频道靠成员关系，频道内不再细分。
- **Agent 重连竞争**：同一 Agent 重连时旧连接的收尾可能误删新连接，
  代价是漏收一条任务（见 `hub.rs` 注释）。
