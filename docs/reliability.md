# EchoTeam 可靠通信升级计划

保留模块化单体和 SQLite。以下各期可分别发布；消息已保存、任务已接收、执行已完成是三个不同事实。

## 一期：兼容现有协议

- 人类消息：HTTP POST 与 WS Send 以 `(channel_id, sender_id, client_msg_id)` 为同一次发送。重试复用原 ID，新内容必须换 ID。未提供 ID 不去重。SQLite 先取得写事务再查重和分配 seq；只在首次写入后广播、唤醒 Agent。保留历史重复记录，不把事务防重误当成所有 SQL 写路径的唯一约束。
- 客户端：ACK 确认服务端消息 ID，不代表已经取得正文和 seq。首次正式消息优先于本地时间戳；按服务端 seq 排序。历史与实时回声可重复到达。
- Agent：显式触发的任务在 Begin 前收到 Fail 或断连，通过已有 `agent_unreachable` 告知在线发起人；不转发上游错误原文，不自动重执行。后台订阅不发送此提示。Begin 后沿用失败消息收尾。
- 限制：进程崩溃仍可能发生在消息提交与派发之间；在线提示不保证离线可达。TaskAccept 不是持久化执行凭证。不能用一次网络发送成功推断 Agent 工具操作已完成。

### 回归与发布

服务端运行 `cargo test --workspace --locked`，再 `cargo build --locked -p echoteam-server` 和 `python3 scripts/reliability.py`（Python 3.11+、websockets，默认 target 目录）。脚本启动独立临时实例和模拟 Agent，不连接现有工作区。覆盖 HTTP/WS 并发重试、单次广播和任务、Begin 前失败与断连。另需在两个配套仓库执行各自单测和构建；模拟 Agent 不覆盖真实 Core。

先灰度服务端、再客户端和 Agent。观察重复回执、同消息重复任务、拒绝率和断连率；异常时停止放量，按仓库回退二进制，不删除历史消息。回退到旧服务端会失去原子防重和早期失败提示。

## 二期：已实现范围与恢复边界

- 客户端从内存中的频道锚点出发，用 WS `load_more` 向前补页；不走会推进已读的 HTTP 历史接口。未持久化本地游标，冷启动、编辑和撤回仍需独立同步方案。
- 人类消息、附件绑定和对应 Agent 派发意图在同一事务写入；`agent_tasks` 的 `pending` 行就是专用 Outbox，不涵盖 Webhook 或推送。单实例启动仅恢复未尝试派发的任务，重新检查权限和消息状态后等待对应 Agent 在线。派发前先记录 `dispatching`，重启时 `dispatching/accepted/running` 归为 `interrupted`，宁可人工核对，也不重放可能有外部副作用的操作。不要让多个服务进程共享同一数据库。
- Agent 主动消息：`registered.message_ack` 协商，按发送者、频道和 `client_msg_id` 去重；超时不自动重发。旧端只能确认写出。Rust 枚举新增字段和变体，源码调用方升级时需要同步适配。
- `scripts/reliability.py` 额外验证新旧 Agent 发送、拒绝、任务终态，并在停服后的临时库构造 pending/running 两种状态，重启验证仅前者恢复。不是在真实 Core 执行中注入故障。
- 上线前备份数据库；回退旧版本后不要清表，重新升级前核查遗留 pending 任务。下一步：本地持久化发件箱、Agent 附件事务、任务核对界面和真实 Core 联调。

## 三期：业务分层与本地恢复

人类发送走 `message_service.rs`；客户端消息帧处理位于 `runtime/messageFrames.ts`。成员栏的 Agent 任务记录仅供核查，刷新不会重新派发。客户端 IndexedDB 只存待确认项，不是完整历史库；普通频道内容可能保存在设备上，加密频道不保存明文。恢复后先核对，不自动重发。

浏览器联调：安装 Python Playwright 和 Chromium，构建客户端后，设置 `TEST_WEB_DIST` 为客户端 dist 绝对路径并运行 `python3 scripts/reliability.py`。测试用临时服务器检查任务列表，拦截特定测试消息模拟未送达，刷新后检查恢复及发送次数。未设置该变量时不依赖浏览器。

## 四期：性能基线

设置环境变量 `ECHOTEAM_METRICS_OWNER_ID` 为指定所有者的成员 ID 并重启，使用该所有者的 Bearer 令牌访问 `GET /api/admin/performance`。进程级，跨工作区；默认不开放。移除变量并重启关闭接口。无消息、令牌或用户标签。累计值重启清零，独立原子读取非一致快照，建议按时间窗口取差值。

- `database`：`lock_wait_ns / lock_count` 是每次 Store 连接互斥锁获取的平均耗时，非 SQLite 文件锁；`delta_json_bytes / delta_input_bytes` 是逻辑重写比例，非磁盘写量。
- `messages`：人类发送用例平均耗时 = `total_ns / (created + duplicate + errors)`，不含网络。分母为零不计算。
- `hub`：`dispatch_ok` 仅说明成功入队，`dispatch_congested` 表示队列满。`agent_queue_max_used` 是当前最忙队列占用，非历史峰值。

`python3 scripts/reliability.py` 在临时实例对比相同 4096 字节分 256/32 帧送达，从 Begin 计时至读回历史；另测 10 批各 8 并发 HTTP 发送。使用 debug 构建，非生产容量结论。

## 四期 B：SDK 发送端合并

Rust SDK 默认立即发首段，同任务同块连续增量按 128 字节或 40 ms 合并；切块、切任务和非增量帧先发送余量。收到取消丢弃对应未发增量，断线不重放。设置 Agent 进程环境变量 `ECHOTEAM_STREAM_BATCH=0` 后重启关闭合并。服务端和 MCP 主动消息不变。

构建 debug 服务端后运行 `cargo build --locked -p echoteam-agent-sdk --example stream_probe` 和 `TEST_SDK=1 python3 scripts/reliability.py`，对照同一 256 次调用的写入次数和最终正文。

## 四期 C：有界阻塞隔离

HTTP 鉴权成员查询、频道消息发送/历史/回复及 WS 人类消息发送和历史读取，默认经 64 个准入名额、单个执行许可后交给 spawn_blocking。过载返回 db_busy，db_worker 表示结果不明，不能换 ID 盲目重试。未覆盖全部 Store 调用。服务进程设 ECHOTEAM_DB_OFFLOAD=0 重启回退。

性能接口 executor：started、rejected、wait_ns（等待执行许可，不含线程池调度）、ticks、lag_ns（10ms 定时器累计超期）、slow_ticks（超期至少 5ms）。脚本用 TEST_DB_OFFLOAD=0 或 1 搭配 TOKIO_WORKER_THREADS=2 运行 python3 scripts/reliability.py 对照；消息业务耗时不含排队，须结合 wall_ms。
