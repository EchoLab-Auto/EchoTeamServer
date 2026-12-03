# 运维与安全

## 数据

| 路径 | 内容 | 备份策略 |
| --- | --- | --- |
| `<data_dir>/echoteam.db` | SQLite 主库（成员/频道/消息/审计/审批/Webhook/密钥信封） | 热备：`sqlite3 echoteam.db ".backup /backup/$(date +%F).db"`（WAL 模式下可以直接拷） |
| `<data_dir>/uploads/<xx>/<att_...>` | 附件本体（按 sha256 前两位分目录） | 与库分开：体积大、冷数据、可用 `rsync` 增量 |
| `<data_dir>/agent-token.txt` | 示例 Agent 明文令牌（0600） | **不要备份**（重新生成即可） |
| `echoteam.config.json` | 令牌密钥 + VAPID 私钥（0600） | 与库一起备份，但要加密：丢了它等于所有登录态失效 + 推送订阅全废 |
| `/tmp/echoteam.*.log` | 运行日志 | 按需 |

数据库迁移：升级到 SQLite 版本时，启动会自动把老的 `echoteam.json` 导入并把
原文件改名成 `echoteam.json.migrated`（保留不回删）。

## 配置

| 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| `ECHOTEAM_BIND` | `127.0.0.1:8787` | 监听地址 |
| `ECHOTEAM_DATA_DIR` | `data` | 数据目录 |
| `ECHOTEAM_TOKEN_SECRET` | 自动生成并回写 | 令牌签名密钥（改了所有人要重新登录） |
| `ECHOTEAM_ADMIN_USER` / `ECHOTEAM_ADMIN_PASSWORD` | `admin` / `admin123` | 仅首次初始化有效 |
| `ECHOTEAM_DEMO_AGENT` | `true` | 是否创建示例 Agent |
| `ECHOTEAM_TOKEN_TTL_SECS` | `604800` | 登录令牌有效期 |
| `ECHOTEAM_MAX_UPLOAD_MB` | `25` | 单附件上限 |
| `ECHOTEAM_QUOTA_MB` | `2048` | 工作区附件总配额 |
| `ECHOTEAM_APPROVAL_TIMEOUT_SECS` | `600` | 工具审批超时 |
| `ECHOTEAM_WEB_DIR` | `web/dist` | 前端构建产物目录 |
| `ECHOTEAM_VAPID_SUBJECT` | `mailto:admin@example.com` | 推送联系地址（部分推送服务会校验） |
| `ECHOTEAM_LOG` | `echoteam_server=info` | 日志过滤 |

## 安全模型

### 令牌

自包含 HMAC-SHA256（`member_id|exp|nonce`），服务端不存会话表。含义是：

- 重启不会踢掉登录态（这是刻意的）；
- **改密也不会让旧令牌失效**。要让旧令牌立刻失效需要给成员加 `token_version`
  并存进库、签发时带上、校验时比对——M5 的事。当前如果不幸泄漏，唯一手段是
  禁用该账号（`PATCH /api/members/{id}` `{disabled: true}`）。

### 密码

PBKDF2-lite（sha256 迭代 12000 次 + 每用户盐）。迭代次数随记录存，
将来提高强度不会让老密码失效。**不是** argon2id——那需要引入依赖，权衡见
`echoteam-domain/src/auth.rs` 的模块注释。

### 权限

四级角色（owner/admin/member/guest）+ 频道级可见性，判定全部集中在
`crates/echoteam-server/src/permissions.rs`。每个 HTTP handler 与 WS 帧处理
都必须调它，没有例外。

### 附件

- 落盘路径由服务端生成（`sha256 前两位/att_xxx`），不接受客户端提供的路径；
- 下载要过"工作区归属 + 频道可见性"两道门；
- 文件名走 `Content-Disposition` 的 `filename*=UTF-8''`，不会进路径。

### E2EE 的边界（必须对用户说清）

服务端**没有**频道私钥，所以：

1. Agent 不能加入加密频道；
2. 新成员加入需要一名在线成员补发密钥信封，否则读不到历史；
3. 换设备 = 历史不可读（私钥在浏览器 IndexedDB）；
4. 推送、搜索、审计里看不到加密频道的正文——搜不到是**预期**，不是 bug。

### 已知未做

- 无速率限制（登录爆破、消息灌水都没有拦）。生产前面必须加一层反向代理限流。
- 无 HTTPS。生产必须由反代终止 TLS：令牌在 query 里（下载链接）、WS 也带令牌。
- 无备份自动化、无审计日志轮转（`audit_log` 会一直长）。
- Webhook 只允许 http/https，但不做 DNS 解析后的 IP 校验——内网地址仍可被订阅
  （这是刻意的：自建集成常常就在内网）。多租户环境应加 allowlist。

## 排障

| 现象 | 先看 |
| --- | --- |
| 启动即退出 | `ECHOTEAM_LOG=debug` 重跑；重点看"旧数据迁移失败""VAPID 无法加载" |
| 登录 401 但密码没错 | 该成员是否 `disabled`；库里是否有 `credentials` 记录（Agent 没有密码） |
| 消息发出但对方收不到 | `GET /api/health` 看 `clients`；私有频道要确认对方在 `channel_members` |
| Agent 一直"不在线" | Agent 进程是否连上；令牌是否轮换过（旧令牌立即失效） |
| 审批点了没反应 | Agent 是否断线（断线会作废所有 pending，Agent 侧要重新发起） |
| 推送没到 | 是否 HTTPS（SW 只在安全上下文可用）；`/api/push/vapid` 的 `enabled` |
| Webhook 不投递 | `webhook_deliveries` 表的 `status`/`error`/`next_retry_at` |
