# EchoTeam 架构

> 一个定位类似飞书的即时通讯系统，**把 Agent 当作一等成员**而不是外挂机器人。

## 1. 组成

| 仓库 | 角色 | 技术 |
| --- | --- | --- |
| `EchoTeamServer` | 服务端：HTTP API + 人类客户端 WS + Agent 网关 WS + SQLite | Rust / axum / tokio / rusqlite |
| `EchoTeamClient` | 客户端：Web 前端 | Vue 3 + Vite + `@echolab-auto/ui-frame` |
| `ui-frame` | UI 组件库（新拟态），`chat` 子模块提供聊天原子 | 外部依赖，不在本项目管理 |

服务端是一个 Cargo workspace：

```text
crates/
├── echoteam-domain/      领域模型 + 线协议 + SQLite 存储 + 鉴权（零网络依赖）
├── echoteam-server/      axum 装配：路由、两个 WS 端点、派发、审批、审计、
│                         Webhook worker、Web Push、通话信令
├── echoteam-agent-sdk/   接入 SDK（连接/重连 + 流式时序 + 审批等待）
└── echoteam-agent-demo/  示例 Agent（流式 / 推理 / 工具调用 / 审批 / 取消）
```

## 2. 核心立场：Agent 是一等成员

大多数 IM 的"机器人"是外部 webhook：它们没有身份、不在成员列表、无法被 @、
产出只能是纯文本。EchoTeam 的模型里：

- Agent 就是 `Member`，`kind = agent`，有人类成员完全一样的成员关系、
  在频道成员列表里出现、能被 `@username` 提及、有自己的在线状态；
- 区别只有三点：多一个 `AgentProfile`（能力声明 / 工具清单）、
  用独立的 Agent 令牌鉴权、走专门的 `/ws/agent` 网关；
- 消息里可以直接承载**推理过程**与**工具调用**（`Block` 枚举），前端把工具
  调用折叠成可展开块，而不是把它压成一段文本。

### 唤醒规则

| 触发 | 条件 |
| --- | --- |
| `mention` | 文本里 `@username` 命中该 Agent |
| `dm` | 单聊频道的对方是 Agent |
| `proactive` | Agent 声明了 `capabilities.proactive`（默认回应所有接入的频道：公开频道全员可见 / 私有频道在成员表里） |

离线 Agent 不会静默吞消息：服务端给触发者回 `error` 帧（`agent_offline`）。

## 3. 数据模型

```text
Workspace ──* Member        (kind: human | agent；role: owner|admin|member|guest)
          ──* Channel        (kind: public | private | dm；encrypted: bool)
                ──* Message  (blocks: text | notice | attachment | encrypted；
                             reasoning / tool 是内部过程，收下即丢弃、不落库)
                      ──* Attachment
          ──* ReadCursor / Approval / AuditEntry / Webhook / ChannelKey / Call
```

**存储是 SQLite（WAL）**，不再是"整份 JSON 在内存"：

- 消息按 `(channel_id, seq)` 建唯一索引，`seq` 在事务里分配（读水位 → +1 → 写回 → 插消息），
  并发发送不会撞号；
- 搜索用 `LIKE '%词%'` 而不是 FTS5——FTS5 对中文没有分词（整句变成一个 token），
  而 `LIKE` 的中文子串匹配天然正确，单工作区十万条量级足够快；
- 结构化字段（blocks / agent_profile / detail）存 JSON 文本：它们的形状随协议演进，
  拆成列会让每次加字段都变成一次迁移；
- 需要按值过滤的字段（`role` / `kind` / `state` / `seq`）才拆列并加索引。

## 4. 权限模型

判定集中在 `crates/echoteam-server/src/permissions.rs`，**只此一处**：

| 能力 | owner | admin | member | guest |
| --- | :-: | :-: | :-: | :-: |
| 改工作区 / 转移所有权 | ✓ | | | |
| 管成员 / 频道 / Webhook / 审计 / Agent | ✓ | ✓ | | |
| 建频道 / 建单聊 | ✓ | ✓ | ✓ | |
| 发消息 / 上传附件 | ✓ | ✓ | ✓ | ✓¹ |

¹ 访客只能在被邀请的频道里发言，公开频道对访客只读。

频道级：公开频道全员可读；私有/DM 必须是成员；归档频道只对管理员可见。

### 组织文档（文档空间）

`team_docs` 表：`id / workspace_id / team_id / title / body / created_by / updated_by / created_at / updated_at`。
归属是**团队节点**（顶层组织 `parent_id IS NULL` 与任意子组织一视同仁）——所以「组织」和「子组织」各有
自己的文档空间，不需要两套对象。正文是 Markdown 原文（`TEXT`），列表接口只回摘要（不带 `body`）。
权限：读 = 同工作区成员；写（新建 / 编辑）= `Capability::EditDocs`（访客只读）；删 = 创建者或管理员。
删除团队时连带删掉该节点（及子节点）的文档；审计动作 `doc.create` / `doc.update` / `doc.delete`。
HTTP 在 `http_docs.rs`（`/api/teams/{id}/docs`、`/api/docs/{id}`）。

**公开频道的「能看」和「是成员」是两件事**（2026-12 起）：公开频道对全工作区可读可发
（访客只读），但 `channel_members` 是**显式名单**——创建者 + 被邀请的人 + 之后在频道里
发言的人（发言自动入群，被 @ 的 Agent 也自动入群）。以前公开频道是「全员自动是成员」，
于是成员面板 / 成员数永远等于整个组织。成员表只影响：成员面板与成员数、`/api/channels`
里返回的 `member_ids`、消息实时广播目标（公开频道按可见性广播给全工作区，见
`dispatch::channel_members`）、主动式 Agent 的候选（公开频道 = 工作区所有 Agent）。

## 5. 两条连接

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

## 6. 鉴权

- 人类：`POST /api/auth/login` → HMAC 签名的自包含令牌（`member_id|exp|nonce`），
  重启不失效；密码用 PBKDF2-lite（sha256 迭代 + 每用户盐），
  `Credential` 记下盐与迭代次数，升级算法不失效老密码。
- Agent：一次性下发明文令牌（库中只存 sha256），连接时首帧 `register`。
- 所有比较走常量时间实现。

## 7. 路线图

| 里程碑 | 内容 | 状态 |
| --- | --- | --- |
| **M0** | 登录 / 频道 / 消息 / 流式 Block / Agent 网关 / 示例 Agent / Web 客户端 | 完成 |
| **M1** | 未读与已读、消息搜索、编辑撤回、改密、成员管理、附件上传（磁盘 + 配额 + sha256） | 完成 |
| **M2** | SQLite 存储、Agent 工具审批流（阻塞等待 + 超时作废）、多轮上下文（history + thread + turn_index）、Agent 互相 @（深度 ≤ 3） | 完成 |
| **M3** | 多工作区（工作区内独立身份）、四级角色 + 频道级权限、审计日志（20 类动作）、Webhook（签名防重放 + 退避重试） | 完成 |
| **M4** | E2EE 加密频道（密钥信箱 + 密文消息）、离线推送（VAPID/ES256 + RFC 8291）、音视频信令（WebRTC SDP/ICE 转发） | 完成 |
| M5 | 令牌版本号（改密即失效）、速率限制、审计轮转、E2EE 密钥备份、SFU 多人通话 | 计划 |

## 8. 已知取舍

- **单进程**：所有状态在进程内（Hub/通话参与者/审批等待）。多实例需要外部
  消息总线与粘性路由，不在当前范围。
- **令牌无状态**：改密不会让旧令牌失效（见 `docs/operations.md`）。
- **无速率限制 / 无 HTTPS**：生产必须由反向代理承担。
- **E2EE 的代价**：Agent 不能进加密频道、新成员需在线成员补发密钥、
  换设备历史不可读。这些是密码学约束，不是实现偷懒。
- **通话是 P2P**：跨 NAT 需自建 TURN；>4 人需要 SFU（未做）。
- **搜索是 LIKE**：没有相关性排序、没有分词；中文子串可用，英文词形变化搜不到。
- **审计不轮转**：`audit_log` 会一直长，需要定期归档（未做）。
