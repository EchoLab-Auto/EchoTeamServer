//! 领域模型。
//!
//! 刻意保持"扁平 + 可全量序列化"：整个工作区就是一份 JSON 文档，M0 阶段
//! 便于调试与迁移，接口形状不因存储后端而变。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::id::{mint, now_millis};

pub type Id = String;

// ─────────────────────────── 成员 ───────────────────────────

/// 成员种类。**这是整个产品的核心区分点**：Agent 与人类平级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberKind {
    Human,
    Agent,
}

impl MemberKind {
    pub fn is_agent(self) -> bool {
        matches!(self, MemberKind::Agent)
    }
}

/// 在线状态。Agent 的 `Busy` 表示正在跑任务，不是"忙勿扰"。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    Online,
    Away,
    Busy,
    #[default]
    Offline,
}

/// 工作区内的角色。权限判定见 `echoteam-server::permissions`，
/// 但角色作为**身份的一部分**必须存在领域模型里——否则序列化给前端时
/// 客户端无法决定"要不要显示成员管理入口"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// 工作区所有者：唯一，可转移，拥有全部权限。
    Owner,
    /// 管理员：可管理成员与频道，但不能删工作区。
    Admin,
    /// 普通成员：能发消息、建频道、上传附件。
    #[default]
    Member,
    /// 访客：只能读被邀请的频道，不能建频道、不能 @ 全员。
    Guest,
}

impl Role {
    /// 是否具备"管理"级别的权限（成员、频道、Webhook、审计）。
    pub fn is_manager(self) -> bool {
        matches!(self, Role::Owner | Role::Admin)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Admin => "admin",
            Role::Member => "member",
            Role::Guest => "guest",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "owner" => Some(Role::Owner),
            "admin" => Some(Role::Admin),
            "member" => Some(Role::Member),
            "guest" => Some(Role::Guest),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub id: Id,
    /// 所属工作区（M3 多工作区：同一自然人跨工作区是两条成员记录）。
    #[serde(default)]
    pub workspace_id: Id,
    pub username: String,
    pub display_name: String,
    pub kind: MemberKind,
    #[serde(default)]
    pub role: Role,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub presence: Presence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub created_at: i64,
    /// Agent 专属档案；`kind == Agent` 时必然是 `Some`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentProfile>,
}

impl Member {
    pub fn new_human(username: &str, display_name: &str) -> Self {
        Self {
            id: mint("usr"),
            workspace_id: String::new(),
            username: username.to_string(),
            display_name: display_name.to_string(),
            kind: MemberKind::Human,
            role: Role::Member,
            disabled: false,
            presence: Presence::Offline,
            avatar: None,
            title: None,
            created_at: now_millis(),
            agent: None,
        }
    }

    pub fn new_agent(username: &str, display_name: &str, profile: AgentProfile) -> Self {
        Self {
            id: mint("agt"),
            workspace_id: String::new(),
            username: username.to_string(),
            display_name: display_name.to_string(),
            kind: MemberKind::Agent,
            role: Role::Member,
            disabled: false,
            presence: Presence::Offline,
            avatar: None,
            title: None,
            created_at: now_millis(),
            agent: Some(profile),
        }
    }

    pub fn is_agent(&self) -> bool {
        self.kind.is_agent()
    }

    /// 链式赋值工作区（构造时常忘了设，用 builder 比字段赋值更难漏）。
    pub fn in_workspace(mut self, workspace_id: &str) -> Self {
        self.workspace_id = workspace_id.to_string();
        self
    }

    pub fn with_role(mut self, role: Role) -> Self {
        self.role = role;
        self
    }

    pub fn with_kind(mut self, kind: MemberKind) -> Self {
        self.kind = kind;
        self
    }
}

/// Agent 的静态档案（持久化部分）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentProfile {
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default)]
    pub capabilities: AgentCapabilities,
    #[serde(default)]
    pub tools: Vec<AgentTool>,
    /// 主动式 Agent 订阅的频道（非 `proactive` 的 Agent 靠 @ 唤起，无需订阅）。
    #[serde(default)]
    pub subscriptions: Vec<Id>,
}

impl Default for AgentProfile {
    fn default() -> Self {
        Self::new("")
    }
}

impl AgentProfile {
    pub fn new(description: &str) -> Self {
        Self {
            description: description.to_string(),
            model: None,
            capabilities: AgentCapabilities::default(),
            tools: Vec::new(),
            subscriptions: Vec::new(),
        }
    }
}

/// 能力声明：客户端据此决定 UI 形态，服务端据此决定是否接受相应帧。
///
/// `#[serde(default)]` 挂在结构体上：**缺字段时用 `Default` 的对应值**，
/// 而不是让整条成员记录解析失败。这是向后兼容的关键——M0 的 Agent 只写了
/// `{"streaming":true}`，若这里要求全字段，`member()` 会返回 `None`，
/// 表现为"成员明明在库里却查不到"，排查成本极高（踩过一次）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentCapabilities {
    /// 支持逐字流式增量。
    pub streaming: bool,
    /// 支持展示推理过程。
    pub reasoning: bool,
    /// 支持工具调用块（含状态流转）。
    pub tool_calls: bool,
    /// 支持多轮（可在同一频道里继续对话）。
    pub multi_turn: bool,
    /// 支持主动发言（不需要 @ 也会参与订阅频道）。
    pub proactive: bool,
}

impl Default for AgentCapabilities {
    fn default() -> Self {
        Self {
            streaming: true,
            reasoning: false,
            tool_calls: false,
            multi_turn: true,
            proactive: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentTool {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// 需要人工确认才可执行（M2 接入审批流，M0 仅展示）。
    #[serde(default)]
    pub requires_approval: bool,
}

// ─────────────────────────── 频道 ───────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// 工作区公开频道，新成员自动加入。
    Public,
    /// 私有频道，仅成员可见。
    Private,
    /// 单聊（两人的私有频道，`member_ids` 恰好两人）。
    Dm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channel {
    pub id: Id,
    #[serde(default)]
    pub workspace_id: Id,
    pub name: String,
    #[serde(default)]
    pub topic: String,
    pub kind: ChannelKind,
    /// M4 E2EE：加密频道。服务端只存密文块，Agent 不得加入。
    #[serde(default)]
    pub encrypted: bool,
    pub member_ids: Vec<Id>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub archived: bool,
    pub created_at: i64,
    pub last_message_at: i64,
    /// 频道内消息序号水位（每条新消息 +1）。
    #[serde(default)]
    pub last_seq: u64,
    /// 归属团队（飞书的「关联部门」）。
    ///
    /// ## 它**不改可见性**
    ///
    /// 这是一个归属标签，不是访问控制。原因有三条，都很具体：
    ///
    /// 1. **方向一（团队 ⊆ 可见）会扩大权限**：团队加人 = 那个人立刻能读到
    ///    这个频道的历史消息。而把他加进团队通常只是"他负责这条产线"，不是
    ///    "他可以看这里过去三个月的讨论"。
    /// 2. **方向二（可见 ⊆ 团队）会缩小权限**：把人移出团队，他就失去了这个
    ///    频道的访问权——但他可能还有别的理由要看（转岗了仍在项目群里）。
    /// 3. **隐式同步是最容易出 bug 的地方**：团队成员变了之后频道成员该跟着变
    ///    多少、谁的手工加入不该被覆盖，这类问题没有不出错的默认答案。
    ///
    /// 所以只提供**一次性动作**：把当前团队成员全部加进本频道（`POST
    /// /api/channels/{id}/sync-team`）。之后两边各自演化，谁也不隐式改谁。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<Id>,
    /// 只读频道：在该频道里能读不能发。
    ///
    /// 与角色无关的**频道级**开关（公告、发布说明这类）。管理员不受它约束
    /// ——否则公告频道发错一条就再也改不掉，只能删消息重发。
    /// 默认 `false` = 现状（是成员就能发）。
    #[serde(default)]
    pub readonly: bool,
}

impl Channel {
    pub fn new(name: &str, kind: ChannelKind, member_ids: Vec<Id>) -> Self {
        let now = now_millis();
        Self {
            id: mint("chn"),
            workspace_id: String::new(),
            name: name.to_string(),
            topic: String::new(),
            kind,
            encrypted: false,
            member_ids,
            pinned: false,
            archived: false,
            created_at: now,
            last_message_at: now,
            last_seq: 0,
            team_id: None,
            readonly: false,
        }
    }
}

// ─────────────────────────── 消息 ───────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageState {
    /// 正在生成（Agent 流式输出中）。
    Streaming,
    Final,
    Cancelled,
    Failed,
    /// 已撤回：正文被清空，只留"此消息已撤回"的痕迹。
    Deleted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Running,
    Succeeded,
    Failed,
}

/// 消息内容块。
///
/// 为什么不是 `content: String`：Agent 的产出天然是异构的（正文 / 思考 /
/// 工具调用），塞进字符串就只能用魔法分隔符，前端再解析回来——那是把领域
/// 知识泄漏成文本协议。块列表让工具调用成为一等内容，`ChatFold` 直接折叠。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Block {
    Text {
        text: String,
    },
    Reasoning {
        text: String,
    },
    Tool {
        call_id: String,
        name: String,
        #[serde(default)]
        input: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<String>,
        status: ToolStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// 系统提示（"已加入频道""任务被取消"），不算发言。
    Notice {
        text: String,
    },
    /// 密文块（M4 E2EE）：频道密钥加密后的消息正文。
    ///
    /// 服务端只搬运，不解密也不校验内容。`sender_key_id` 让接收方知道该用
    /// 哪一份密钥信封（轮换密钥后旧消息仍用旧密钥）。
    Encrypted {
        /// base64(AES-GCM 密文)
        ciphertext: String,
        /// base64(12 字节 IV)
        nonce: String,
        /// 密钥版本（频道密钥轮换时递增）
        key_version: u32,
    },
    /// 附件（M2 接入对象存储后启用）。
    Attachment {
        name: String,
        url: String,
        #[serde(default)]
        mime: String,
        #[serde(default)]
        size: u64,
    },
}

impl Block {
    pub fn text(s: impl Into<String>) -> Self {
        Block::Text { text: s.into() }
    }

    pub fn notice(s: impl Into<String>) -> Self {
        Block::Notice { text: s.into() }
    }

    pub fn reasoning(s: impl Into<String>) -> Self {
        Block::Reasoning { text: s.into() }
    }

    pub fn encrypted(ciphertext: impl Into<String>, nonce: impl Into<String>, key_version: u32) -> Self {
        Block::Encrypted {
            ciphertext: ciphertext.into(),
            nonce: nonce.into(),
            key_version,
        }
    }

    /// 消息是否含密文块（加密频道判定用）。
    pub fn is_encrypted(&self) -> bool {
        matches!(self, Block::Encrypted { .. })
    }

    /// 是否为 Agent 的内部过程块（思考过程 / 工具调用）。
    ///
    /// EchoTeam 是「像 QQ 一样的输入 / 输出口」：这两类块是 Agent 的内部过程，
    /// 不属于聊天内容。服务端收下后直接丢弃——不落库、不广播、不下发、不进历史。
    /// 枚举变体保留只是为了让仍按旧协议发送它们的 Agent 不报错。
    pub fn is_internal(&self) -> bool {
        matches!(self, Block::Reasoning { .. } | Block::Tool { .. })
    }

    /// 检索/预览用的纯文本（不含工具与思考）。
    pub fn plain_text(&self) -> Option<&str> {
        match self {
            Block::Text { text } | Block::Reasoning { text } | Block::Notice { text } => Some(text),
            Block::Tool { .. } | Block::Attachment { .. } | Block::Encrypted { .. } => None,
        }
    }

    /// 附件块的元信息：`(名称, MIME, 字节数, URL)`；不是附件块返回 `None`。
    ///
    /// URL 是站内相对路径（`/api/attachments/<id>/<name>`）：Agent 下载时
    /// 拼上服务端地址、带自己的 Agent 令牌即可（见 `http_media` 的下载鉴权）。
    pub fn attachment_info(&self) -> Option<(&str, &str, u64, &str)> {
        match self {
            Block::Attachment {
                name,
                url,
                mime,
                size,
            } => Some((name.as_str(), mime.as_str(), *size, url.as_str())),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: Id,
    pub channel_id: Id,
    /// 频道内单调递增序号（前端据此排序与补拉）。
    pub seq: u64,
    pub sender_id: Id,
    pub blocks: Vec<Block>,
    pub state: MessageState,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<Id>,
    #[serde(default)]
    pub meta: MessageMeta,
    /// M2：这条消息是第几层 Agent 触发的产物（0 = 人类发言）。
    /// 用于限制"Agent 叫 Agent 叫 Agent"的链长，防自激。
    #[serde(default)]
    pub depth: i32,
    /// 最后一次编辑时间（`None` = 从未编辑）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_at: Option<i64>,
    /// 撤回时间（软删：行仍在，`blocks` 清空、`state` 变 `Deleted`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<i64>,
}

impl Message {
    pub fn new_text(channel_id: &str, sender_id: &str, seq: u64, text: &str) -> Self {
        let now = now_millis();
        Self {
            id: mint("msg"),
            channel_id: channel_id.to_string(),
            seq,
            sender_id: sender_id.to_string(),
            blocks: vec![Block::text(text)],
            state: MessageState::Final,
            created_at: now,
            updated_at: now,
            reply_to: None,
            meta: MessageMeta::default(),
            depth: 0,
            edited_at: None,
            deleted_at: None,
        }
    }

    pub fn plain_text(&self) -> String {
        self.blocks
            .iter()
            .filter_map(Block::plain_text)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// 消息里的附件清单（给 Agent 的指令、工具输出与系统提示共用的一份人话描述）。
    ///
    /// 形如 `- 图片 photo.png（image/png，12.3 KB）：/api/attachments/att_…/photo.png`；
    /// 没有附件返回空串。
    pub fn attachments_summary(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        for block in &self.blocks {
            if let Some((name, mime, size, url)) = block.attachment_info() {
                let kind = if mime.starts_with("image/") { "图片" } else { "文件" };
                lines.push(format!(
                    "- {kind} {name}（{mime}，{}）：{url}",
                    format_size(size)
                ));
            }
        }
        lines.join("\n")
    }

    /// 消息里 @ 到的成员 id（由服务端从文本 `@username` 解析后写入 meta）。
    pub fn mentioned_ids(&self) -> &[Id] {
        &self.meta.mentions
    }
}

/// 字节数的可读形式（附件清单里给 Agent 看的大小）。
fn format_size(size: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    let bytes = size as f64;
    if bytes >= MB {
        format!("{:.1} MB", bytes / MB)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes / KB)
    } else {
        format!("{size} B")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageMeta {
    /// Agent 产出消息的溯源信息（哪次任务、哪个模型）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_run: Option<AgentRunRef>,
    /// 被 @ 的成员 id（服务端解析，客户端只读）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<Id>,
    /// 客户端幂等键（重发去重）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_msg_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRunRef {
    pub agent_id: Id,
    pub task_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

// ─────────────────────────── 工作区 ───────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workspace {
    pub id: Id,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub owner_id: Id,
    pub created_at: i64,
}

// ─────────────────────────── 团队（组织的基本单位）───────────────────────────

/// 团队：组织内的**树形**分组，对齐飞书的「部门」。
///
/// ## 为什么是树，而不是扁平标签
///
/// 飞书的组织模型就是部门树：可无限嵌套，成员既能挂在叶子也能挂在中间层，
/// 每个部门有负责人。扁平标签表达不了"研发中心 > 后端组"这种归属——而只要
/// 支持一层父子，任意深度就顺带支持了（递归而已）。
///
/// ## 与 `Channel` 的关系：无关
///
/// 飞书里「部门」和「群」是两套东西：部门决定组织归属与审批链，群决定谁在
/// 哪个会话里说话。这里照抄这条边界——频道不看团队，团队不改频道可见性。
/// 将来若要做"频道按团队收窄可见范围"，那是一次独立的权限变更，不该混在
/// 建模阶段偷偷生效。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Team {
    pub id: Id,
    pub workspace_id: Id,
    /// 上级团队；`None` = 组织直属的顶层团队。
    ///
    /// 用 `Option` 而不是"根节点指向自己"：后者会让每个递归都要判一次
    /// 自我指向，而"没有上级"本来就是 `None` 的语义。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<Id>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// 团队负责人（飞书的「部门负责人」）。
    ///
    /// **不强制**是团队成员：飞书允许负责人不在本部门。硬约束成"必须是成员"
    /// 会在换岗时逼出一个无意义的两步操作（先加人、再付责）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lead_id: Option<Id>,
    /// 头像（data URL 或图片地址）；`None` = 没有，界面用名字首字母。
    ///
    /// 与 `Member::avatar` 同一个约定：一个字符串，客户端存什么就是什么。
    /// 组织（顶层那个团队）设了头像，侧栏顶部就显示它，代替首字母。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    /// 同级排序（小的在前）。飞书后台可拖拽排序；这里先只保证顺序稳定。
    #[serde(default)]
    pub position: i32,
    pub created_at: i64,
}

impl Team {
    pub fn new(workspace_id: &str, name: &str, parent_id: Option<Id>) -> Self {
        Self {
            id: mint("tem"),
            workspace_id: workspace_id.to_string(),
            parent_id,
            name: name.to_string(),
            description: String::new(),
            lead_id: None,
            avatar: None,
            position: 0,
            created_at: now_millis(),
        }
    }

    pub fn is_root(&self) -> bool {
        self.parent_id.is_none()
    }
}

// ─────────────────────────── 组织文档（文档空间） ───────────────────────────

/// 一份组织文档（Markdown 正文）。
///
/// 归属是**团队**（组织 / 子组织）：`team_id` 指向 `teams` 的一个节点——
/// 顶层组织是 `parent_id IS NULL` 的那条，子组织是任意子节点。
/// 文档只属于一个团队（单值），不做多归属：和频道一样，树里每样东西只挂在
/// 一个节点下面，看的时候才不用猜"这文档算谁的"。
///
/// 正文（`body`）放整段 Markdown 原文：结构化查询（搜索 / 权限）只用到
/// `title` / `team_id` / `workspace_id`，把正文当文本存最省事，也离编辑器
/// 的真实形状最近。上限定在 [`MAX_DOC_BODY_BYTES`]（HTTP 层把关）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamDoc {
    pub id: Id,
    pub workspace_id: Id,
    pub team_id: Id,
    pub title: String,
    /// Markdown 原文（可以为空）。
    #[serde(default)]
    pub body: String,
    /// 创建者 / 最后编辑者（成员 id）。显示名由客户端用成员表解析。
    pub created_by: Id,
    pub updated_by: Id,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TeamDoc {
    pub fn new(workspace_id: &str, team_id: &str, title: &str, body: &str, author: &str) -> Self {
        let now = now_millis();
        Self {
            id: mint("doc"),
            workspace_id: workspace_id.to_string(),
            team_id: team_id.to_string(),
            title: title.to_string(),
            body: body.to_string(),
            created_by: author.to_string(),
            updated_by: author.to_string(),
            created_at: now,
            updated_at: now,
        }
    }
}

/// 文档空间里的一份**列表项**（不带正文）。
///
/// 列表接口不传 `body`：一个子组织可能攒几十份文档，每份几 KB 正文——列表
/// 只需要标题和时间。正文由 `GET /api/docs/{id}` 单独取。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamDocSummary {
    pub id: Id,
    pub team_id: Id,
    pub title: String,
    pub created_by: Id,
    pub updated_by: Id,
    pub created_at: i64,
    pub updated_at: i64,
}

// ─────────────────────────── 频道授权 ───────────────────────────

/// 授权主体：谁能被授予频道权限。
///
/// 三种主体共用一张表而不是三张：判定逻辑完全一样（都是"这个成员在不在
/// 这个主体里"），拆表只会让 `can_read` 里出现三个结构相同的分支。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantSubject {
    /// 单个成员（与「在频道里」的区别：授权不需要是会话成员）。
    Member,
    /// 整个团队（组织部门树上的一个节点，**不含子团队**）。
    Team,
    /// 整个用户组。
    Group,
}

impl GrantSubject {
    pub fn as_str(self) -> &'static str {
        match self {
            GrantSubject::Member => "member",
            GrantSubject::Team => "team",
            GrantSubject::Group => "group",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "member" => Some(GrantSubject::Member),
            "team" => Some(GrantSubject::Team),
            "group" => Some(GrantSubject::Group),
            _ => None,
        }
    }
}

/// 频道权限档位。
///
/// **包含关系**：`Manage ⊇ Write ⊇ Read`。判定时按包含展开，所以给一个人
/// `manage` 就同时给了他读和写——不需要三行记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelPermission {
    /// 能读（看历史、搜索命中、事件推送）。
    Read,
    /// 能读 + 能发。
    Write,
    /// 能读能发 + 能改频道设置、能管授权。
    Manage,
}

impl ChannelPermission {
    pub fn as_str(self) -> &'static str {
        match self {
            ChannelPermission::Read => "read",
            ChannelPermission::Write => "write",
            ChannelPermission::Manage => "manage",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "read" => Some(ChannelPermission::Read),
            "write" => Some(ChannelPermission::Write),
            "manage" => Some(ChannelPermission::Manage),
            _ => None,
        }
    }
}

/// 一条授权记录（对外形状；判定不需要它，管理面需要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelGrant {
    pub channel_id: Id,
    pub subject: GrantSubject,
    pub subject_id: Id,
    pub permission: ChannelPermission,
    pub granted_at: i64,
}

// ─────────────────────────── 用户组（跨部门的扁平集合）───────────────────────────

/// 用户组：一批成员的**扁平**集合，对齐飞书的「用户组」。
///
/// ## 与「团队」的区别不是可选的
///
/// | | 团队（部门） | 用户组 |
/// |---|---|---|
/// | 形状 | 树（有上级、有负责人） | 扁平（无层级） |
/// | 语义 | **组织归属**：这个人属于哪条产线 | **批量对象**：这批人一起被授权/通知 |
/// | 能跨部门 | 不能（挂在树上） | 能，本来就是它的用途 |
///
/// 所以两套表、两套 API——把它们合并成"带 `parent_id` 的组"会得到一个
/// 永远不会用到层级的分组，而层级字段又会诱导用户去用。
///
/// 飞书里用户组的典型用途是：给"值班组"一次性开某个文档权限，而不必把
/// 值班的五六个人从各自的部门里挪出来。这也是这里唯一预留的用途。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserGroup {
    pub id: Id,
    pub workspace_id: Id,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub created_at: i64,
}

impl UserGroup {
    pub fn new(workspace_id: &str, name: &str) -> Self {
        Self {
            id: mint("grp"),
            workspace_id: workspace_id.to_string(),
            name: name.to_string(),
            description: String::new(),
            created_at: now_millis(),
        }
    }
}

// ─────────────────────────── 凭证 ───────────────────────────

/// 人类账号的密码材料（PBKDF2-lite；M2 换 argon2id）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    pub member_id: Id,
    pub salt: String,
    pub hash: String,
    /// 迭代次数，随记录存以便将来提高强度而不失效老密码。
    pub iterations: u32,
}

/// Agent 网关令牌（每个 Agent 一条，可轮换）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCredential {
    pub member_id: Id,
    pub token_hash: String,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<i64>,
}

/// 频道成员未读数（按成员 id 索引，简化实现：M0 只在内存里维护，M1 落盘）。
pub type ReadCursors = BTreeMap<Id, BTreeMap<Id, u64>>;
