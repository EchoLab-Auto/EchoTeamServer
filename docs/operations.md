# 运维与安全

## 数据

| 路径 | 内容 | 备份策略 |
| --- | --- | --- |
| `<data_dir>/echoteam.db` | SQLite 主库（成员/频道/消息/审计/审批/Webhook/密钥信封） | 热备：`sqlite3 echoteam.db ".backup /backup/$(date +%F).db"`（WAL 模式下可以直接拷） |
| `<data_dir>/uploads/<xx>/<att_...>` | 附件本体（按 sha256 前两位分目录） | 与库分开：体积大、冷数据、可用 `rsync` 增量 |
| `<data_dir>/agent-token.txt` | 示例 Agent 明文令牌（0600） | **不要备份**（重新生成即可） |
| `<data_dir>/releases/index.json` | 客户端发行清单（最新版是哪个、校验值） | 不需要：丢了重新登记一遍即可 |
| `<data_dir>/releases/files/` | 客户端安装包本体（每个几十到上百 MB） | **不要备份**：出问题重新打包上传更省事 |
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
| `ECHOTEAM_RELEASES_DIR` | `<data_dir>/releases` | 客户端发行包目录（见下文「客户端发行」） |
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

## 客户端发行（推送更新）

服务端是客户端更新的**唯一来源**：它记着「最新版是哪个」，并在客户端连上来时
判断要不要提示升级。

### 目录

```text
<data_dir>/releases/
├── index.json      ← 清单（服务端唯一负责写的文件，可以直接 cat 看）
└── files/          ← 安装包原件
    └── EchoTeam_0.2.0_x64-setup.exe
```

`index.json` 坏了不会让服务起不来（记一条错误日志后按空清单启动）；发行包丢
了也不会——重传一次再登记即可。所以这两份东西**不需要进备份策略**。

### 发布一次新版本

```bash
# 1. 打包（客户端仓库的 CI 会产出这些）
#    Windows: *.exe（NSIS 安装器）
#    macOS:   *.app.tar.gz
#    Linux:   *.AppImage

# 2. 把包放到服务端
scp EchoTeam_0.2.0_x64-setup.exe me@server:<data_dir>/releases/files/

# 3. 登记（在客户端仓库里跑；服务端会自己算 SHA-256 与字节数）
export ECHOTEAM_TOKEN=<管理员令牌>
node scripts/publish-release.mjs \
  --server http://192.168.31.151:8788 \
  --file ./EchoTeam_0.2.0_x64-setup.exe \
  --version 0.2.0 --platform windows --arch x86_64 --kind nsis
```

登记成功后服务端**立刻**遍历在线连接，所有版本低于 `0.2.0` 的客户端当场收到
`update_available` 帧。没在线的客户端下次连上来时会收到。

`--arch any` 用于「一个包通吃」的发行（例如 macOS 的 universal 包）。

### 浏览器形态也要发一条

网页形态（用户直接用浏览器打开）不需要安装包，但需要告诉浏览器「该刷新
了」。发一条空的 web 记录即可：

```bash
node scripts/publish-release.mjs --server … --version 0.2.0 \
  --platform web --arch any --kind web
```

它的 `url` 是空串，客户端看到就知道"不用下载，刷新页面就行"。

### 监控

`GET /api/health` 里的 `update_clients` 是**已上报版本号的连接数**。如果它长期
是 0 而 `clients` 不是 0，说明客户端没发 `client_hello`（旧版客户端），更新
提示不会出现。

### 已知边界

- **没有签名**。校验只到 SHA-256：防得住「传了一半」「文件被换但清单没换」，
  防不住「服务器被完全接管」（能同时改文件和清单）。这是「不用代码签名证书」
  这个选择的代价，写在这里免得将来有人误以为它防篡改。
- **deb 装的客户端不会自动更新**（需要 root）。登记 `kind: deb` 不会让客户端
  去尝试安装，它只会提示用户手动装。
- 安装包体积算在磁盘上，不进附件配额。定期清理 `files/` 里没人用的旧包。

## 部署（常驻服务）

`deploy/install.sh` 一条命令搞定：编译 release → 写配置 → 装 user 级 systemd
单元 → 启动并自检。不需要 root。

```bash
deploy/install.sh                                    # 默认 8788 端口
deploy/install.sh --port 9000                        # 换端口
deploy/install.sh --web-dir ../EchoTeamClient/dist   # 指定前端产物
deploy/install.sh --stop                             # 卸载（数据保留）
```

**为什么用 user 级而不是 system 级**：装 system 级要 root，而 4090 这类共享
工作站不该为了跑一个后端去改系统服务表。user 级 + `loginctl enable-linger`
就能做到开机自启、注销后仍在跑。

**幂等**：重复执行只覆盖二进制与单元文件。配置里已有的 `token_secret`、
VAPID 密钥不会被重写——那两个字段一改，所有人要重新登录、所有推送订阅作废。

| 路径 | 内容 |
| --- | --- |
| `$DATA_ROOT/echoteam.config.json` | 实际配置（0600），`$DATA_ROOT` 默认 `~/.local/share/echoteam` |
| `~/.config/systemd/user/echoteam.service` | 服务单元 |
| `deploy/echoteam.config.example.json` | 配置模板（字段含义见其 `_comment`） |

### 自检

```bash
systemctl --user is-active echoteam
curl -s http://127.0.0.1:8788/api/health
journalctl --user -u echoteam -f
```

健康检查返回 `{"ok":true,...,"db":true}` 才算真的起来了：
`db:false` 表示 SQLite 没打开（通常是 `data_dir` 权限问题）。

### 这台机器上的实际部署

| 项 | 值 |
| --- | --- |
| 地址 | `http://192.168.31.151:8788`（局域网） |
| 数据 | `~/.local/share/echoteam/` |
| 端口 | 8788（8787 被一个无关的 Python 页面服务占用） |
| 前端 | 同源托管 `EchoTeamClient/dist`，因此无跨域问题 |

## 排障

| 现象 | 先看 |
| --- | --- |
| 启动即退出 | `ECHOTEAM_LOG=debug` 重跑；重点看"旧数据迁移失败""VAPID 无法加载" |
| 登录 401 但密码没错 | 该成员是否 `disabled`；库里是否有 `credentials` 记录（Agent 没有密码） |
| 消息发出但对方收不到 | `GET /api/health` 看 `clients`；私有频道要确认对方在 `channel_members` |
| Agent 一直"不在线" | Agent 进程是否连上；令牌是否轮换过（旧令牌立即失效） |
| 审批点了没反应 | Agent 是否断线（断线会作废所有 pending，Agent 侧要重新发起） |
| 客户端不提示更新 | 是不是旧客户端（没发 `client_hello`）；`/api/health` 的 `update_clients` 是否为 0;`releases/index.json` 里有没有更高版本 |
| 登记报"文件不存在" | 安装包是不是放进了 `<data_dir>/releases/files/`（不是 `releases/` 根下） |
| 客户端下载到一半失败 | 服务端和客户端之间的反向代理是否限制了响应体大小；`/releases/*` 是流式返回的，代理的超时也要够 |
| 推送没到 | 是否 HTTPS（SW 只在安全上下文可用）；`/api/push/vapid` 的 `enabled` |
| Webhook 不投递 | `webhook_deliveries` 表的 `status`/`error`/`next_retry_at` |
