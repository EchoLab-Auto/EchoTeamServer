//! 线协议：人类客户端帧 / Agent 网关帧 / HTTP DTO。
//!
//! 三个约定贯穿全文件：
//!
//! 1. **tagged JSON**：所有帧都是 `{"type": "message_created", ...}` 形状，
//!    前端可按 `type` 直接分发，不需要先猜形状。
//! 2. **两个方向的枚举分开**：`ClientFrame` 只出现在上游，`ServerFrame` 只
//!    出现在下游。用同一个枚举双向收发会让"这条帧该不该由我处理"变成隐式
//!    约定，排障时极难查。
//! 3. **协议指纹**：每条连接握手都会交换 [`PROTOCOL_VERSION`]，不匹配直接
//!    拒绝，而不是让旧前端在新服务端上跑出难懂的运行时错误。

use serde::{Deserialize, Serialize};

use crate::model::{
    AgentCapabilities, AgentTool, Block, Channel, ChannelKind, Id, Member, Message, MessageState,
    Presence, Workspace,
};

/// 协议主版本。破坏性改动必须 +1。
pub const PROTOCOL_VERSION: u32 = 1;

/// 服务端标识（握手时返回，便于前端在设置页展示）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
    pub protocol_version: u32,
}

/// 一次客户端发行：服务端告诉客户端「该升到哪个版本、从哪下载、校验值多少」。
///
/// 为什么 `sha256` 在协议里而不是只靠 TLS：TLS 保护传输链路，保护不了
/// 「服务器上的文件被替换」和「下了一半」——客户端必须自己验一遍字节。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRelease {
    /// 目标版本（semver，`0.2.0`）。
    pub version: String,
    /// 发行说明（纯文本，客户端原样展示）。
    #[serde(default)]
    pub notes: String,
    /// 下载地址：站内相对路径（`/releases/x.exe`）或绝对 URL。
    pub url: String,
    /// 字节数，客户端用它显示进度。
    pub size: u64,
    /// 小写十六进制 SHA-256，客户端下载后必须校验。
    pub sha256: String,
    /// 发行时间（Unix 毫秒）。
    pub pub_date: i64,
    /// 安装方式：`nsis`（Windows 安装器）| `app`（macOS 应用包）|
    /// `appimage` | `deb`。客户端据此决定怎么替换自己。
    pub kind: String,
}

// ═══════════════════════ 人类客户端 ═══════════════════════

/// 客户端 → 服务端。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    /// 客户端自报身份：连上后立刻发一次，服务端据此判断要不要推更新。
    ///
    /// **可选**：不发就永远不推更新，服务端不做任何猜测。旧服务端不认识这一
    /// 帧时会回一条 `bad_frame` 错误帧——无害，客户端忽略即可。
    ClientHello {
        /// 客户端自身版本（`0.1.0` 这种 semver）。
        version: String,
        /// `windows` | `macos` | `linux` | `web`。
        platform: String,
        /// `x86_64` | `aarch64` | `armv7`。
        arch: String,
        /// 发行形态：`desktop`（装过、能自替换）或 `web`（浏览器标签页，
        /// 只能重新加载）。
        #[serde(default)]
        flavor: Option<String>,
    },
    /// 订阅频道（服务端会先补发这些频道的最近消息）。
    Subscribe { channel_ids: Vec<Id> },
    Unsubscribe { channel_ids: Vec<Id> },
    /// 发送消息。`blocks` 与 `text` 二选一，`text` 是便利写法。
    Send {
        channel_id: Id,
        #[serde(default)]
        blocks: Vec<Block>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<Id>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_msg_id: Option<String>,
    },
    /// 编辑自己的消息（重发全量块，服务端做替换并广播）。
    Edit { message_id: Id, blocks: Vec<Block> },
    /// 取消一条正在流式生成的消息（仅发送者或被 @ 的 Agent 可取消）。
    Cancel { message_id: Id },
    /// 撤回自己发的消息（M1）。
    Recall { message_id: Id },
    /// 拉取更早的消息（重连补拉 / 向上翻页）。
    LoadMore {
        channel_id: Id,
        before_seq: u64,
        #[serde(default)]
        limit: Option<usize>,
    },
    /// 发起通话（M4）。
    CallStart {
        channel_id: Id,
        /// `audio` | `video`
        kind: String,
    },
    /// 应答通话（被叫方）。
    CallAccept { call_id: Id },
    /// 转发 WebRTC 信令（SDP / ICE）。
    CallSignal {
        call_id: Id,
        payload: serde_json::Value,
    },
    /// 结束通话。
    CallEnd { call_id: Id },
    /// 正在输入（客户端节流到 3s 一次）。
    Typing { channel_id: Id },
    /// 标记已读（更新读游标）。
    Read { channel_id: Id, seq: u64 },
    Ping,
}

/// 服务端 → 客户端。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Hello {
        server: ServerInfo,
        me: Member,
    },
    /// 连接建立后的全量快照：工作区 + 我可见的频道 + 成员。
    Snapshot {
        workspace: Workspace,
        channels: Vec<Channel>,
        members: Vec<Member>,
        me: Member,
    },
    MessageCreated {
        message: Message,
    },
    /// 消息被整体替换（编辑完成、流式段落收尾、工具状态变化）。
    MessageUpdated {
        message: Message,
    },
    /// 流式增量：把 `delta` 追加到 `blocks[block_index]` 的 text 字段。
    BlockDelta {
        channel_id: Id,
        message_id: Id,
        block_index: usize,
        delta: String,
    },
    MessageStateChanged {
        channel_id: Id,
        message_id: Id,
        state: MessageState,
    },
    PresenceChanged {
        member_id: Id,
        presence: Presence,
    },
    /// Agent 忙碌度变化（active_tasks），客户端据此渲染"思考中 / 运行中"。
    AgentActivity {
        member_id: Id,
        active_tasks: u32,
    },
    ChannelChanged {
        channel: Channel,
    },
    /// 成员资料变化（改名 / 头衔 / 角色 / 禁用 / 头像）。
    MemberChanged {
        member: Member,
    },
    /// 成员被移出工作区（前端据此把该成员从列表移除）。
    MemberRemoved {
        member_id: Id,
    },
    Typing {
        channel_id: Id,
        member_id: Id,
    },
    /// 发送回执：把客户端的临时 id 与落库 id 对上。
    Ack {
        client_msg_id: String,
        message_id: Id,
    },
    /// 订阅补发：某频道最近 N 条（升序）。
    History {
        channel_id: Id,
        messages: Vec<Message>,
        /// 是否还有更早的消息（前端据此显示"加载更早"）。
        has_more: bool,
    },
    /// 有人请求了一次需要审批的工具调用（M2）。前端渲染成审批卡片。
    ApprovalRequested {
        approval: ApprovalView,
    },
    /// 审批已被决定（M2）。
    ApprovalDecided {
        approval: ApprovalView,
    },
    /// 未读汇总（M1）：进工作区/收到新消息后由服务端推送，前端不必轮询。
    UnreadSummary {
        counts: Vec<UnreadCount>,
    },
    /// 通话状态变化（M4）。
    CallState {
        call: CallView,
    },
    /// 通话信令：SDP offer/answer 与 ICE candidate 原样转发（M4）。
    ///
    /// 服务端**不解析** `payload`——它是 WebRTC 的不透明协商数据，
    /// 掺和进去只会让协议跟着 WebRTC 版本走。
    CallSignal {
        call_id: Id,
        from: Id,
        payload: serde_json::Value,
    },
    /// 有可用的客户端更新：服务端在收到 `ClientHello` 后（版本落后时）或管理员
    /// 发布新版本时推给它。客户端整条生命周期只信这一帧，不需要轮询。
    UpdateAvailable {
        release: UpdateRelease,
    },
    Error {
        code: String,
        message: String,
    },
    Pong,
}

/// 审批的对外视图（不含内部 task_id 细节）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalView {
    pub id: Id,
    pub channel_id: Id,
    pub message_id: Option<Id>,
    pub agent_id: Id,
    pub tool_name: String,
    pub tool_input: String,
    /// Agent 侧的工具调用 id：前端靠它把审批卡片和消息里的工具块对上。
    pub call_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `pending` | `approved` | `rejected` | `expired`
    pub status: String,
    pub requested_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// 未读条数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadCount {
    pub channel_id: Id,
    pub count: u64,
    /// 第一条未读的 seq（0 = 无未读）。
    pub first_seq: u64,
}

/// 通话的对外视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallView {
    pub id: Id,
    pub channel_id: Id,
    pub initiator_id: Id,
    /// `audio` | `video`
    pub kind: String,
    /// `ringing` | `active` | `ended`
    pub state: String,
    pub started_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<i64>,
    /// 已加入的成员（信令层不管理媒体，只记录谁应答了）。
    #[serde(default)]
    pub participants: Vec<Id>,
}

impl ServerFrame {
    pub fn error(code: &str, message: impl Into<String>) -> Self {
        ServerFrame::Error {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

// ═══════════════════════ Agent 网关 ═══════════════════════

/// Agent → 服务端。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentInbound {
    /// 首帧鉴权。`capabilities` / `tools` 缺省表示沿用档案里的声明。
    Register {
        token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capabilities: Option<AgentCapabilities>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tools: Option<Vec<AgentTool>>,
    },
    /// 接受任务（服务端随后把任务帧发来；此帧用于抑制重复派发）。
    TaskAccept { task_id: String },
    /// 开始产出一条流式消息。`blocks` 是初始块（通常是一个空 text 块）。
    Begin { task_id: String, blocks: Vec<Block> },
    /// 追加增量到 `block_index` 的 text 字段。
    Delta {
        task_id: String,
        block_index: usize,
        delta: String,
    },
    /// 整块替换（工具状态从 running → succeeded、或写入 reasoning）。
    SetBlock {
        task_id: String,
        block_index: usize,
        block: Block,
    },
    /// 追加一个新块（Agent 想新开一段思考 / 一个工具调用时用）。
    PushBlock {
        task_id: String,
        block: Block,
    },
    /// 结束任务（消息转为 `Final`）。
    End { task_id: String },
    /// 任务失败（消息转为 `Failed`，`error` 写入末尾 Notice 块）。
    Fail { task_id: String, error: String },
    /// 请求人工审批一次工具调用（M2）。
    ///
    /// 服务端会把这次请求落库并广播给频道成员；Agent 之后要么等到
    /// `ApprovalDecision`（已批准/拒绝），要么收到 `Cancel`。
    /// **Agent 不该在批准前执行该工具**——协议层无法强制，所以文档里写明。
    RequestApproval {
        task_id: String,
        /// 与 `set_block` 里 tool 块的 `call_id` 对应。
        call_id: String,
        tool_name: String,
        tool_input: String,
        #[serde(default)]
        reason: Option<String>,
    },
    /// 主动发言（不需要任务；`proactive` 能力或 DM 场景）。
    SendMessage {
        channel_id: Id,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_msg_id: Option<String>,
        blocks: Vec<Block>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<Id>,
    },
    /// 读一段频道历史（给按需查询用）。
    ///
    /// 为什么任务帧里的 `history` 不够：那是服务端**猜**的上下文（最近若干条），
    /// 而一个被 MCP 驱动的 Agent 常常需要"往上翻更多"或"读另一个频道"，
    /// 靠派发时塞给它的那点历史做不到。
    ///
    /// `request_id` 由 Agent 自己生成：这条链路上可能同时有多个未完成的查询，
    /// 不带上它就无法把 `History` 帧对上号（帧没有 RPC 语义）。
    QueryHistory {
        request_id: String,
        channel_id: Id,
        /// 取多少条（服务端 clamp 到 1..=500）。
        limit: usize,
        /// 取 `seq` 更早的一页；`None` = 最新若干条。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_seq: Option<u64>,
    },
    /// 读成员目录（谁是人、谁是 Agent、各自叫什么）。
    ///
    /// 为什么这个也必须按需查：`Registered` 只回频道不回成员，而 Agent 要
    /// @ 人就得知道对方的 `username`（服务端按文本 `@username` 解析提及），
    /// 光有 id 没法发出有效的 @。
    QueryMembers {
        request_id: String,
        /// 只看这个频道的成员；`None` = 整个工作区。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel_id: Option<Id>,
    },
    Typing { channel_id: Id },
    Pong,
}

/// 服务端 → Agent。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentOutbound {
    /// 鉴权成功，返回 Agent 自己的成员档案与可见频道。
    Registered {
        #[serde(default)]
        message_ack: bool,
        me: Member,
        channels: Vec<Channel>,
        server: ServerInfo,
    },
    /// 仅响应带 client_msg_id 的主动消息，确认的是落库而非阅读或执行。
    MessageAck { client_msg_id: String, channel_id: Id, message_id: Id, seq: u64 },
    MessageRejected { client_msg_id: String, channel_id: Id, code: String, message: String },
    /// 派发任务。Agent 应当先回 `TaskAccept`（可选），再 `Begin`。
    Task { task: AgentTask },
    /// 取消任务（用户点了停止，或消息被删）。
    Cancel { task_id: String },
    /// 审批结果（M2）：`approved = false` 时 Agent 必须跳过该工具调用。
    ApprovalDecision {
        task_id: String,
        call_id: String,
        approved: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        /// 决策人（用于 Agent 在回复里写"经 X 批准"）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decided_by: Option<String>,
    },
    /// 频道里的新消息（仅 `proactive` Agent 会收到）。
    Message { message: Message },
    /// `QueryHistory` 的结果。
    ///
    /// `request_id` 原样带回；调用方据此把结果交给正确的等待者。
    /// `messages` 升序（与客户端翻历史的直觉一致）。
    History {
        request_id: String,
        channel_id: Id,
        messages: Vec<Message>,
        /// 更早还有没有（`before_seq` 翻页用）。
        has_more: bool,
    },
    /// `QueryMembers` 的结果。
    Members { request_id: String, members: Vec<Member> },
    Error {
        code: String,
        message: String,
    },
    Ping,
}

impl AgentOutbound {
    pub fn error(code: &str, message: impl Into<String>) -> Self {
        AgentOutbound::Error {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

/// 一次派发给 Agent 的任务。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTask {
    pub task_id: String,
    pub channel: Channel,
    pub trigger: Trigger,
    /// 上下文（最近若干条消息，升序，含触发消息本身）。
    pub history: Vec<Message>,
    /// 线程上下文：触发消息若在某线程里，这里是该线程的全部消息（升序）。
    /// 空 = 触发消息不在线程中。
    #[serde(default)]
    pub thread: Vec<Message>,
    /// 这是该 Agent 在本频道的第几轮（0 = 首次）。用于让 Agent 保持立场一致，
    /// 也便于服务端做"同一任务重派"的去重判断。
    #[serde(default)]
    pub turn_index: i32,
    /// 服务端汇总给 Agent 的指令文本（含 @ 提及与引用内容）。
    pub instruction: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trigger {
    pub kind: TriggerKind,
    pub message: Message,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mentioned_by: Option<Id>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    /// 消息里 @ 了该 Agent。
    Mention,
    /// 单聊。
    Dm,
    /// 主动式 Agent（proactive）：对所有接入的频道都响应。
    Proactive,
    /// 人工从 UI 手动唤起（"让这个 Agent 处理"）。
    Manual,
}

// ═══════════════════════ HTTP DTO ═══════════════════════

/// 一个团队在界面上的完整样子。
///
/// 服务端把"树结构 + 成员数 + 负责人"组装好再发，而不是让前端拿 `Team` 原样
/// 去补：负责人要显示成名字、成员数要现算，这些都得读库，前端做不了。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamView {
    pub id: Id,
    pub parent_id: Option<Id>,
    pub name: String,
    pub description: String,
    /// 头像（data URL / 图片地址）。`None` = 没有，界面用名字首字母。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    /// 同级排序（小的在前）。
    pub position: i32,
    /// 负责人（已解析成成员档案，前端直接显示 `display_name`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lead: Option<Member>,
    /// **直接**成员数（不含子团队，与飞书的部门人数口径一致）。
    pub member_count: usize,
    pub created_at: i64,
}

/// 一条频道授权在界面上的样子。
///
/// 主体已经解析成名字：`subject_id` 对用户没有意义，而"研发中心 / 值班组 /
/// @bob"是能直接读的。解不出来的（主体被删了）保留 id 并标 `missing`，
/// 让用户知道该撤掉这条——而不是让它静默消失、权限却还在。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelGrantView {
    pub subject: crate::model::GrantSubject,
    pub subject_id: Id,
    pub subject_name: String,
    pub permission: crate::model::ChannelPermission,
    pub granted_at: i64,
    /// 主体已不存在（团队/用户组被删、成员被移除）。
    #[serde(default)]
    pub missing: bool,
}

/// 一个用户组在界面上的样子。
///
/// 与 [`TeamView`] 刻意不同：没有 `parent_id`、没有 `lead`。加一个永远为
/// `null` 的字段只会让调用方去猜"它是不是偶尔会有值"。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupView {
    pub id: Id,
    pub name: String,
    pub description: String,
    pub member_count: usize,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    /// 指定进入哪个工作区；缺省 = 该账号的第一个工作区。
    /// 同一用户名可能存在于多个工作区（各自独立身份），所以登录是
    /// "验证密码 + 选身份"两步合一。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    pub token: String,
    /// 过期时刻，**Unix 秒**（与 JWT `exp` 惯例一致；本文件其余时间戳都是毫秒）。
    pub expires_at: i64,
    pub me: Member,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapResponse {
    pub workspace: Workspace,
    pub me: Member,
    pub channels: Vec<Channel>,
    pub members: Vec<Member>,
    pub server: ServerInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateChannelRequest {
    pub name: String,
    #[serde(default)]
    pub topic: String,
    #[serde(default = "default_channel_kind")]
    pub kind: ChannelKind,
    #[serde(default)]
    pub member_ids: Vec<Id>,
}

fn default_channel_kind() -> ChannelKind {
    ChannelKind::Public
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostMessageRequest {
    #[serde(default)]
    pub blocks: Vec<Block>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_msg_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessagesResponse {
    pub channel_id: Id,
    /// 升序。
    pub messages: Vec<Message>,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_frame_roundtrips_as_tagged_json() {
        let frame = ClientFrame::Send {
            channel_id: "chn_1".into(),
            blocks: vec![Block::text("hi")],
            text: None,
            reply_to: None,
            client_msg_id: Some("local-1".into()),
        };
        let json = serde_json::to_value(&frame).unwrap();
        assert_eq!(json["type"], "send");
        assert_eq!(json["channel_id"], "chn_1");
        assert_eq!(json["blocks"][0]["type"], "text");
        let back: ClientFrame = serde_json::from_value(json).unwrap();
        assert_eq!(back, frame);
    }

    #[test]
    fn server_frame_error_helper() {
        let f = ServerFrame::error("bad_request", "nope");
        match f {
            ServerFrame::Error { code, message } => {
                assert_eq!(code, "bad_request");
                assert_eq!(message, "nope");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn agent_frames_are_disjoint_enums() {
        let inbound: AgentInbound =
            serde_json::from_value(serde_json::json!({"type":"delta","task_id":"t1","block_index":0,"delta":"x"}))
                .unwrap();
        assert!(matches!(inbound, AgentInbound::Delta { .. }));
        // 反向帧不应被 inbound 解析成功
        let outbound_json = serde_json::to_value(AgentOutbound::Cancel { task_id: "t1".into() }).unwrap();
        assert!(serde_json::from_value::<AgentInbound>(outbound_json).is_err());
    }
}
