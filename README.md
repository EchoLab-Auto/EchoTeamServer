# EchoTeam Server

> 一个定位类似飞书的即时通讯系统，**把 Agent 当作一等成员**而不是外挂机器人。
> Rust（axum + tokio）实现，与 [EchoTeamClient](../EchoTeamClient) 配套。

## 为什么是"Agent 一等成员"

多数 IM 的机器人是外部 webhook：没有身份、不在成员列表、不能被 @、只能吐纯文本。
EchoTeam 的模型里 Agent 就是 `Member`：

- 和人类共用成员表、频道成员关系、在线状态，可以被 `@username` 提及；
- 多一个 `AgentProfile`（能力声明 / 工具清单 / 订阅频道）和独立令牌；
- 走专门的 `/ws/agent` 网关；EchoTeam 是像 QQ 一样的输入 / 输出口：
  消息只保留正文、附件与系统提示——推理块（思考过程）与工具
  调用块属于 Agent 的内部过程，服务端收下即丢弃（不落库、不下发）。

一次 `@Agent` 的时序：

```text
用户 ──Send──► 服务端：落库(seq) ──MessageCreated──► 频道成员
                     │
                     └─ 解析 @ → AgentTask ──► Agent 网关
                                                │
        MessageCreated ◄── Begin(blocks) ───────┤
        BlockDelta     ◄── Delta × N ───────────┤
        MessageUpdated ◄── PushBlock/SetBlock ──┤
        MessageState   ◄── End ─────────────────┘
```

完整设计见 [`docs/architecture.md`](docs/architecture.md)，线协议见
[`docs/protocol.md`](docs/protocol.md)，**接入一个 Agent** 见
[`docs/agent-integration.md`](docs/agent-integration.md)。

## 快速开始

```bash
# 1. 启动服务端（首次启动会建 data/ 与初始管理员）
cargo run -p echoteam-server

# 2. 另开一个终端，启动示例 Agent（会读 data/agent-token.txt）
cargo run -p echoteam-agent-demo

# 3. 端到端自检（登录 → WS → @echo → 流式回包 → 落库校验）
node scripts/e2e.mjs
```

默认监听 `127.0.0.1:8787`，开发账号 `admin` / `admin123`（首次启动的种子数据，
日志里会警告这是开发默认值）。

前端：

```bash
cd ../EchoTeamClient && npm install && npm run dev   # http://localhost:5173
```

## 目录

```text
crates/
├── echoteam-domain/      领域模型 + 线协议 + 存储 + 鉴权（零网络依赖，62 个单测）
├── echoteam-server/      axum 装配：HTTP API、/ws（人类）、/ws/agent（Agent 网关）
├── echoteam-agent-sdk/   接入 SDK：连接/注册/重连 + begin→delta→end 时序
└── echoteam-agent-demo/  示例 Agent（用 SDK 实现）：流式 + 推理 + 工具调用 + 取消
scripts/e2e.mjs           端到端：账号/工作区/频道/消息/未读/搜索/附件
scripts/e2e-m2m4.mjs      端到端：审批/多轮/权限/审计/Webhook/E2EE/推送/通话
docs/                     架构、协议、Agent 接入、运维与安全
```

## 配置

`echoteam.config.json`（可选）+ 环境变量覆盖：

| 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| `ECHOTEAM_BIND` | `127.0.0.1:8787` | 监听地址 |
| `ECHOTEAM_DATA_DIR` | `data` | 数据目录（文档 + Agent 令牌） |
| `ECHOTEAM_TOKEN_SECRET` | 自动生成并回写 | 令牌签名密钥 |
| `ECHOTEAM_ADMIN_USER` / `ECHOTEAM_ADMIN_PASSWORD` | `admin` / `admin123` | 首次启动的初始管理员 |
| `ECHOTEAM_DEMO_AGENT` | `true` | 是否创建示例 Agent `echo` |
| `ECHOTEAM_TOKEN_TTL_SECS` | `604800` | 登录令牌有效期 |
| `ECHOTEAM_WEB_DIR` | `web/dist` | 前端构建产物目录（存在 `index.html` 时同源托管） |
| `ECHOTEAM_MAX_UPLOAD_MB` | `25` | 单附件上限 |
| `ECHOTEAM_QUOTA_MB` | `2048` | 工作区附件总配额 |
| `ECHOTEAM_APPROVAL_TIMEOUT_SECS` | `600` | 工具审批超时（超时视为拒绝） |
| `ECHOTEAM_LOG` | `echoteam_server=info` | 日志过滤 |

> `data/` 与 `echoteam.config.json` 含密钥，已在 `.gitignore` 中排除。

前端通过 `ECHOTEAM_BACKEND` 指定 vite 代理目标（默认 `http://127.0.0.1:8787`）。

### 生产部署（同源单进程）

```bash
cd ../EchoTeamClient && npm run build          # 产物在 EchoTeamClient/dist
cd ../EchoTeamServer
ECHOTEAM_WEB_DIR=../EchoTeamClient/dist cargo run --release -p echoteam-server
# 打开 http://127.0.0.1:8787/ 即是完整应用，/api 与 /ws 同源，无跨域
```

## 测试

```bash
cargo test --workspace
node scripts/e2e.mjs            # 端到端 M0+M1（需要 server + agent 在跑）
node scripts/e2e-m2m4.mjs       # 端到端 M2-M4（会自己起一个本地 Webhook 接收端）
```

## 路线图

| 里程碑 | 内容 | 状态 |
| --- | --- | --- |
| **M0** | 登录 / 频道 / 消息 / 流式 Block / Agent 网关 / 示例 Agent / Web 客户端 | 完成 |
| **M1** | 未读与已读、搜索、编辑撤回、改密、成员管理、附件上传 | 完成 |
| **M2** | SQLite 存储、工具审批流、多轮上下文、Agent 互相 @ | 完成 |
| **M3** | 多工作区、权限模型、审计日志、Webhook 集成 | 完成 |
| **M4** | E2EE 加密频道、离线推送、音视频信令 | 完成 |
| M5 | 令牌版本号、速率限制、审计轮转、E2EE 密钥备份、SFU | 计划 |

## 连接恢复与未读

同一 Agent 重连会接管旧连接。旧任务中止，待审批失效；旧连接稍后退出不会影响新会话。
每个连接有独立的有界 FIFO。超限会告警并断开该连接。客户端重订后逐频道同步最近 60 条历史，较早内容须翻页；订阅本身不推进已读。未读汇总只统计可见频道。
临时信令和未执行的 Agent 任务没有持久化重放保证，不应把网关入队等同于执行成功。

## 已知取舍

完整清单见 [`docs/architecture.md`](docs/architecture.md#8-已知取舍) 与
[`docs/operations.md`](docs/operations.md#安全模型)。最要紧的几条：

- **单进程**：状态都在进程内，多实例需要外部总线。
- **无速率限制、无 HTTPS**：生产必须由反向代理承担。
- **改密不会让旧令牌失效**（自包含令牌的代价；M5 加 token_version）。
- **E2EE 的代价**：Agent 不能进加密频道、新成员需在线成员补发密钥、换设备历史不可读。
- **通话是 P2P**：跨 NAT 需自建 TURN，>4 人需 SFU。
