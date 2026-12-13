//! MCP 服务端实现：`list_tools` 返回静态表，`call_tool` 分发到 Team 客户端。
//!
//! # 错误分两层
//!
//! - **协议错误**（`Err(McpError)`）只用于"这个请求根本没法路由"：未知工具名。
//! - **工具错误**（`Ok(CallToolResult::error(...))`）用于其余全部失败：没连上、
//!   超时、不是频道成员。原因只有一个——MCP 客户端会把协议错误渲染成
//!   「Tool result missing due to internal error」，模型看见的是这句废话，
//!   而不是「你不在这个频道里」。排查信息必须走工具错误这一层。

use std::time::Duration;

use echoteam_domain::model::{Channel, ChannelKind, Member, Presence};
use echoteam_domain::protocol::{AgentOutbound, TriggerKind};
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, ServerCapabilities, ServerConfig, ToolsCapability,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer};

use crate::client::{Client, LinkState};
use crate::config::Config;
use crate::tools;

/// `team_read_messages` 的缺省条数。
const DEFAULT_LIMIT: usize = 30;

pub struct TeamServer {
    client: Client,
    config: Config,
}

impl TeamServer {
    pub fn new(client: Client, config: Config) -> Self {
        Self { client, config }
    }
}

impl ServerHandler for TeamServer {
    fn get_info(&self) -> ServerConfig {
        // `ServerCapabilities` 是 non_exhaustive：只能用 Default + 字段赋值
        let mut capabilities = ServerCapabilities::default();
        capabilities.tools = Some(ToolsCapability::default());
        let mut info = ServerConfig::new(capabilities);
        let mut implementation = Implementation::default();
        implementation.name = "agent-module-echo-team".to_string();
        implementation.version = env!("CARGO_PKG_VERSION").to_string();
        info.server_info = implementation;
        info.instructions = Some(
            "EchoTeam 的频道读写工具。第一次用先调 team_whoami 确认身份与可见频道；\
             收到任务后按 task.history 给的上下文作答，用 team_send_message 回复。"
                .to_string(),
        );
        info
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        // 静态返回，不碰网络：等连接就绪再答会让 5 秒的宿主握手超时（见 tools.rs）
        Ok(ListToolsResult {
            tools: tools::all(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let name = request.name.as_ref().to_string();
        let args = request.arguments;

        let outcome = match name.as_str() {
            "team_whoami" => self.whoami().await,
            "team_list_channels" => self.list_channels().await,
            "team_list_members" => self.list_members(&args).await,
            "team_read_messages" => self.read_messages(&args).await,
            "team_send_message" => self.send_message(&args).await,
            "team_wait_events" => self.wait_events(&args).await,
            other => {
                // 唯一走协议错误的路径：名字都不认识，没法路由
                return Err(McpError::invalid_params(
                    format!("未知工具「{other}」；可用：team_whoami / team_list_channels / team_list_members / team_read_messages / team_send_message / team_wait_events"),
                    None,
                ));
            }
        };

        let result = match outcome {
            Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
            Err(text) => CallToolResult::error(vec![ContentBlock::text(text)]),
        };
        Ok(CallToolResponse::Complete(result))
    }
}

// ─────────────────────────── 各工具 ───────────────────────────

impl TeamServer {
    async fn whoami(&self) -> Result<String, String> {
        match self.client.state().await {
            LinkState::Ready(ready) => {
                let mut out = format!(
                    "我是 {}（@{}，id={}）\n服务端版本 {}\n可见频道 {} 个：\n",
                    ready.me.display_name,
                    ready.me.username,
                    ready.me.id,
                    ready.server_version,
                    ready.channels.len()
                );
                if ready.channels.is_empty() {
                    out.push_str("（还没有加入任何频道）\n");
                }
                for channel in &ready.channels {
                    out.push_str(&format!("- {}\n", channel_line(channel)));
                }
                Ok(out)
            }
            LinkState::Connecting => Err(format!(
                "还没连上 Team 服务端（{}）。进程会自动重连，稍后再试。",
                self.config.url
            )),
            LinkState::Down(reason) => Err(format!(
                "与 Team 服务端的连接已断开：{reason}。进程会自动重连，稍后再试。"
            )),
        }
    }

    async fn list_channels(&self) -> Result<String, String> {
        let ready = self.client.ready().await?;
        if ready.channels.is_empty() {
            return Ok("当前没有可见频道。".to_string());
        }
        let mut out = format!("{} 个频道：\n", ready.channels.len());
        for channel in &ready.channels {
            out.push_str(&format!("- {}\n", channel_line(channel)));
        }
        Ok(out)
    }

    async fn list_members(&self, args: &Option<JsonObject>) -> Result<String, String> {
        let channel_id = arg_text(args, "channel_id");
        let members = self.client.request_members(channel_id.clone()).await?;
        if members.is_empty() {
            return Ok("没有成员。".to_string());
        }
        let scope = match &channel_id {
            Some(id) => format!("频道 {id} 的成员"),
            None => "工作区全部成员".to_string(),
        };
        let mut out = format!("{scope}（{} 人）：\n", members.len());
        for member in &members {
            let kind = if member.is_agent() { "Agent" } else { "人" };
            let presence = match member.presence {
                Presence::Online => "在线",
                Presence::Away => "离开",
                Presence::Busy => "忙",
                Presence::Offline => "离线",
            };
            out.push_str(&format!(
                "- {} @{}（id={}）{} · {} · {}\n",
                member.display_name,
                member.username,
                member.id,
                kind,
                presence,
                role_label(&member)
            ));
        }
        out.push_str("\n要 @ 某人，直接在消息正文里写 `@username`（服务端按 username 解析）。");
        Ok(out)
    }

    async fn read_messages(&self, args: &Option<JsonObject>) -> Result<String, String> {
        let channel_id = arg_text(args, "channel_id")
            .ok_or_else(|| "缺少参数 channel_id（用 team_list_channels 查）".to_string())?;
        let limit = arg_u64(args, "limit")
            .map(|v| v as usize)
            .unwrap_or(DEFAULT_LIMIT)
            .clamp(1, 500);
        let before_seq = arg_u64(args, "before_seq");

        let page = self
            .client
            .request_history(&channel_id, limit, before_seq)
            .await?;

        // 额外查一次成员，把 sender_id 换成人能读的名字。
        // 换不到就退回 id——多一次往返换可读性，值得。
        let members = self
            .client
            .request_members(Some(channel_id.clone()))
            .await
            .unwrap_or_default();

        if page.messages.is_empty() {
            return Ok(format!("频道 {channel_id} 里没有消息。"));
        }

        let mut out = format!(
            "频道 {channel_id} 的消息 {} 条{}：\n",
            page.messages.len(),
            if page.has_more { "（更早还有）" } else { "（已到最早）" }
        );
        for message in &page.messages {
            out.push_str(&format!(
                "\n[seq {}] {} (id={})\n{}\n",
                message.seq,
                name_of(&members, &message.sender_id),
                message.id,
                message.plain_text()
            ));
        }
        if page.has_more {
            let oldest = page.messages.first().map(|m| m.seq).unwrap_or(0);
            out.push_str(&format!(
                "\n想看更早的，用 before_seq={oldest} 再调一次 team_read_messages。"
            ));
        }
        Ok(out)
    }

    async fn send_message(&self, args: &Option<JsonObject>) -> Result<String, String> {
        let channel_id = arg_text(args, "channel_id")
            .ok_or_else(|| "缺少参数 channel_id".to_string())?;
        let text = arg_text(args, "text").ok_or_else(|| "缺少参数 text".to_string())?;
        if text.trim().is_empty() {
            return Err("消息正文是空的".to_string());
        }
        let reply_to = arg_text(args, "reply_to");

        self.client
            .send_message(&channel_id, &text, reply_to.clone())
            .await?;

        // 诚实措辞：服务端不对成功回执，所以只能说"已交给连接"
        Ok(format!(
            "已把消息交给连接（频道 {channel_id}{}）。服务端不返回成功回执，\
             所以这不等于「已落库」；如果失败，之后 team_wait_events 里会出现一条 error 事件。",
            match &reply_to {
                Some(id) => format!("，回复 {id}"),
                None => String::new(),
            }
        ))
    }

    async fn wait_events(&self, args: &Option<JsonObject>) -> Result<String, String> {
        let requested = arg_u64(args, "timeout_secs").unwrap_or(self.config.default_wait_secs);
        let timeout = requested.clamp(1, self.config.max_wait_secs);

        match self.client.next_event(Duration::from_secs(timeout)).await? {
            None => Ok(format!(
                "{timeout} 秒内没有新事件。这不是错误——没人找你的时候就是这样，\
                 可以再等一次，或者先做别的事。"
            )),
            Some(event) => {
                // 多查一次成员，把消息里的 sender_id 换成人名：
                // 模型看到一串 `agt_…` 判断不出"这是我自己说的还是别人说的"。
                let channel_id = match &event {
                    AgentOutbound::Task { task } => Some(task.channel.id.clone()),
                    AgentOutbound::Message { message } => Some(message.channel_id.clone()),
                    _ => None,
                };
                let names = match channel_id {
                    Some(id) => self
                        .client
                        .request_members(Some(id))
                        .await
                        .unwrap_or_default(),
                    None => Vec::new(),
                };
                Ok(render_event(event, &names))
            }
        }
    }
}

// ─────────────────────────── 渲染 ───────────────────────────

fn channel_line(channel: &Channel) -> String {
    let kind = match channel.kind {
        ChannelKind::Public => "公开",
        ChannelKind::Private => "私有",
        ChannelKind::Dm => "单聊",
    };
    let topic = if channel.topic.trim().is_empty() {
        String::new()
    } else {
        format!(" · {}", channel.topic)
    };
    format!(
        "{}（{}）{} · {} 人 · 消息水位 {}{}",
        channel.name,
        channel.id,
        kind,
        channel.member_ids.len(),
        channel.last_seq,
        topic
    )
}

/// `sender_id` → `@username`；查不到就退回 id（不能因此少一行信息）。
fn name_of(names: &[Member], id: &str) -> String {
    names
        .iter()
        .find(|member| member.id == id)
        .map(|member| format!("@{}", member.username))
        .unwrap_or_else(|| id.to_string())
}

fn role_label(member: &Member) -> String {
    use echoteam_domain::model::Role;
    match member.role {
        Role::Owner => "所有者".to_string(),
        Role::Admin => "管理员".to_string(),
        Role::Member => "成员".to_string(),
        Role::Guest => "访客".to_string(),
    }
}

/// 把一条下行帧渲染成模型可读的事件说明。
fn render_event(event: AgentOutbound, names: &[Member]) -> String {
    match event {
        AgentOutbound::Task { task } => {
            let trigger = match task.trigger.kind {
                TriggerKind::Mention => "在消息里 @ 了我",
                TriggerKind::Dm => "单聊找我",
                TriggerKind::Proactive => "我订阅的频道有新消息",
                TriggerKind::Manual => "有人从界面手动唤起我",
            };
            let mut out = format!(
                "收到任务 {}\n频道：{}（{}）\n触发：{}（消息 id={}）\n这是本频道第 {} 轮\n指令：{}\n",
                task.task_id,
                task.channel.name,
                task.channel.id,
                trigger,
                task.trigger.message.id,
                task.turn_index,
                task.instruction
            );
            if !task.thread.is_empty() {
                out.push_str(&format!("\n线程上下文 {} 条。\n", task.thread.len()));
            }
            out.push_str(&format!("\n历史 {} 条（升序）：\n", task.history.len()));
            for message in &task.history {
                out.push_str(&format!(
                    "\n[seq {}] {}（id={}）\n{}\n",
                    message.seq,
                    name_of(names, &message.sender_id),
                    message.id,
                    message.plain_text()
                ));
            }
            out.push_str(
                "\n回复用 team_send_message（渠道 id 用上面的频道 id，reply_to 填触发消息 id）。",
            );
            out
        }
        AgentOutbound::Message { message } => format!(
            "频道有一条新消息（我在旁听，不一定要回）\n频道：{}\n[seq {}] {}\n{}\n",
            message.channel_id,
            message.seq,
            name_of(names, &message.sender_id),
            message.plain_text()
        ),
        AgentOutbound::Cancel { task_id } => format!(
            "任务 {task_id} 被取消了。别再继续这个任务。"
        ),
        AgentOutbound::ApprovalDecision {
            call_id,
            approved,
            note,
            ..
        } => format!(
            "审批结果：{call_id} 被{}\n{}",
            if approved { "批准" } else { "拒绝" },
            note.unwrap_or_default()
        ),
        AgentOutbound::Error { code, message } => {
            format!("服务端返回错误（{code}）：{message}")
        }
        // 其余帧（Registered / History / Members / Ping）在上游已被消化，
        // 不应该出现在事件队列里；真到了就说明有分支漏了，如实报出来。
        other => format!("收到一条非事件帧（可能是实现问题）：{other:?}"),
    }
}

// ─────────────────────────── 参数 ───────────────────────────

fn arg_text(args: &Option<JsonObject>, key: &str) -> Option<String> {
    args.as_ref()?
        .get(key)?
        .as_str()
        .map(str::to_string)
        .filter(|v| !v.is_empty())
}

fn arg_u64(args: &Option<JsonObject>, key: &str) -> Option<u64> {
    args.as_ref()?.get(key)?.as_u64()
}
