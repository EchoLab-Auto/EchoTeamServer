//! 人类发送用例：HTTP/WS 只映射输入、错误和回执。依赖方向为入口 → 服务 → 派发。
use crate::{
    dispatch::{self, WakePlan},
    permissions,
    state::AppState,
};
use echoteam_domain::model::{
    Block, Channel, ChannelKind, Member, Message, MessageMeta, MessageState,
};
use echoteam_domain::protocol::PostMessageRequest;
use echoteam_domain::store::{NewMessage, StoreError};

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

#[derive(Default)]
pub(crate) struct SendMetrics {
    created: AtomicU64,
    duplicate: AtomicU64,
    errors: AtomicU64,
    total_ns: AtomicU64,
    max_ns: AtomicU64,
}

impl SendMetrics {
    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "created": self.created.load(Relaxed), "duplicate": self.duplicate.load(Relaxed),
            "errors": self.errors.load(Relaxed), "total_ns": self.total_ns.load(Relaxed),
            "max_ns": self.max_ns.load(Relaxed),
        })
    }
}

#[derive(Debug)]
pub(crate) enum SendError {
    NotFound,
    Denied(permissions::Denied),
    Empty,
    Invalid(String),
    Store(StoreError),
}

pub(crate) enum Origin {
    Http,
    Ws,
}

pub(crate) struct MessageService<'a> {
    state: &'a AppState,
}

impl<'a> MessageService<'a> {
    pub(crate) fn new(state: &'a AppState) -> Self {
        Self { state }
    }

    pub(crate) fn send(
        &self,
        member: &Member,
        channel_id: &str,
        input: PostMessageRequest,
        origin: Origin,
    ) -> Result<Message, SendError> {
        let start = Instant::now();
        let metrics = &self.state.sends;
        let result = self.execute(member, channel_id, input, origin);
        let elapsed = start.elapsed().as_nanos() as u64;
        metrics.total_ns.fetch_add(elapsed, Relaxed);
        metrics.max_ns.fetch_max(elapsed, Relaxed);
        match &result {
            Ok((_, true)) => &metrics.created,
            Ok((_, false)) => &metrics.duplicate,
            Err(_) => &metrics.errors,
        }.fetch_add(1, Relaxed);
        result.map(|(message, _)| message)
    }

    fn execute(
        &self,
        member: &Member,
        channel_id: &str,
        input: PostMessageRequest,
        origin: Origin,
    ) -> Result<(Message, bool), SendError> {
        let state = self.state;
        // 先鉴权再校验内容，包括幂等重试。check_post 已包含 check_read。
        let channel = state.store.channel(channel_id).ok_or(SendError::NotFound)?;
        permissions::ensure_workspace(member, &channel.workspace_id).map_err(SendError::Denied)?;
        permissions::allow_post_channel(state, member, &channel).map_err(SendError::Denied)?;
        let PostMessageRequest {
            blocks,
            text,
            reply_to,
            client_msg_id,
        } = input;
        let blocks = blocks_from_input(blocks, text);
        if blocks.is_empty() {
            return Err(SendError::Empty);
        }
        validate_encryption(&channel, &blocks).map_err(SendError::Invalid)?;

        let mentions = state.store.resolve_mentions(&member.workspace_id, &blocks);
        // 深度：回复某条 Agent 消息时继承其深度 + 1
        let depth = match &reply_to {
            Some(parent) => state
                .store
                .message(parent)
                .map(|m| m.depth + 1)
                .unwrap_or(0),
            None => 0,
        };
        let plan = WakePlan::prepare(state, &channel, member, &mentions, depth);
        let attachments = attachment_ids(&blocks);

        // 消息、附件、派发意图同一事务；重复发送返回原消息，不能重做副作用。
        let write = state
            .store
            .insert_with_dispatch(
                &member.workspace_id,
                &channel.id,
                &member.id,
                blocks,
                MessageState::Final,
                NewMessage {
                    reply_to,
                    meta: MessageMeta {
                        client_msg_id,
                        mentions,
                        agent_run: None,
                    },
                    depth,
                },
                &attachments,
                plan.intents(),
            )
            .map_err(SendError::Store)?;
        let message = write.message;
        if write.inserted {
            self.after_insert(member, &channel, &message, plan, origin);
        }
        Ok((message, write.inserted))
    }

    fn after_insert(
        &self,
        member: &Member,
        channel: &Channel,
        message: &Message,
        plan: WakePlan,
        origin: Origin,
    ) {
        let state = self.state;
        // 公开频道：发言即加入频道成员（成员表是显式名单——谁在频道里说过话，谁就在
        // 成员里；没说过话但能看的人不算成员）。私有/单聊本来就必须是成员，不用管。
        if channel.kind == ChannelKind::Public
            && !channel.member_ids.iter().any(|id| id == &member.id)
        {
            let _ = state
                .store
                .add_channel_members(&channel.id, std::slice::from_ref(&member.id));
            if let Some(fresh) = state.store.channel(&channel.id) {
                dispatch::notify_channel(state, &fresh);
            }
        }
        // 自己发的话等于已读到这里
        state
            .store
            .advance_read(&member.id, &channel.id, message.seq);
        dispatch::announce_message(state, message);
        plan.deliver(state, channel, message);
        let detail = match origin {
            Origin::Http => serde_json::json!({"channel": channel.id, "seq": message.seq}),
            Origin::Ws => serde_json::json!({"channel": channel.id, "via": "ws"}),
        };
        state.store.audit(
            Some(&member.workspace_id),
            Some(&member.id),
            echoteam_domain::store::action::MESSAGE_CREATE,
            Some(("message", &message.id)),
            Some(detail),
        );
    }
}

pub(crate) fn validate_encryption(channel: &Channel, blocks: &[Block]) -> Result<(), String> {
    let has_plain = blocks
        .iter()
        .any(|b| matches!(b, Block::Text { text } if !text.trim().is_empty()));
    let has_cipher = blocks.iter().any(Block::is_encrypted);
    if channel.encrypted {
        if has_plain {
            return Err("加密频道只接受密文块：请先在客户端用频道密钥加密".into());
        }
        if !has_cipher && !blocks.iter().any(|b| matches!(b, Block::Attachment { .. })) {
            return Err("加密频道至少需要一个密文块".into());
        }
    } else if has_cipher {
        return Err("非加密频道不接受密文块（接收方没有密钥）".into());
    }
    Ok(())
}

/// 把纯文本转成一个 text 块（HTTP/WS 的便利路径共用）。
fn blocks_from_input(blocks: Vec<Block>, text: Option<String>) -> Vec<Block> {
    // 思考 / 工具调用是 Agent 的内部过程，不属于聊天内容：人类消息通道同样丢弃。
    let mut blocks: Vec<Block> = blocks.into_iter().filter(|b| !b.is_internal()).collect();
    if blocks.is_empty() {
        if let Some(t) = text {
            if !t.trim().is_empty() {
                blocks.push(Block::text(t));
            }
        }
    }
    blocks
}

/// 从块里收集附件 id（`Block::Attachment` 的 `url` 里带 `att_xxx`）。
pub(crate) fn attachment_ids(blocks: &[Block]) -> Vec<String> {
    blocks
        .iter()
        .filter_map(|b| match b {
            Block::Attachment { url, .. } => {
                // 约定：url = `/api/attachments/<id>/<filename>`
                url.split('/')
                    .find(|seg| seg.starts_with("att_"))
                    .map(str::to_string)
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use echoteam_domain::model::ToolStatus;
    #[test]
    fn blocks_from_input_prefers_explicit_blocks() {
        let explicit = vec![Block::text("a")];
        assert_eq!(
            blocks_from_input(explicit.clone(), Some("b".into())),
            explicit
        );
        assert_eq!(
            blocks_from_input(vec![], Some("b".into())),
            vec![Block::text("b")]
        );
        // 纯空白不算内容
        assert!(blocks_from_input(vec![], Some("   ".into())).is_empty());
        // 思考 / 工具块是 Agent 内部过程：人类发消息通道同样丢弃
        let with_internal = vec![
            Block::reasoning("想"),
            Block::text("你好"),
            Block::Tool {
                call_id: "c1".into(),
                name: "x".into(),
                input: String::new(),
                output: None,
                status: ToolStatus::Running,
                error: None,
            },
        ];
        assert_eq!(
            blocks_from_input(with_internal, None),
            vec![Block::text("你好")]
        );
    }

    #[test]
    fn attachment_ids_extracted_from_url() {
        let blocks = vec![
            Block::text("看图"),
            Block::Attachment {
                name: "a.png".into(),
                url: "/api/attachments/att_abc123/a.png".into(),
                mime: "image/png".into(),
                size: 10,
            },
        ];
        assert_eq!(attachment_ids(&blocks), vec!["att_abc123"]);
    }

    #[test]
    fn retry_across_transports_rechecks_access_without_rebroadcast() {
        use crate::{config::Config, hub::Hub};
        use echoteam_domain::{Store, TokenAuthority};
        let config = Config::default();
        let auth = TokenAuthority::new(config.token_secret.clone(), config.token_ttl_secs);
        let state = AppState::new(Store::in_memory(), Hub::new(), auth, config, None);
        let (_, mut owner, channel) = state.store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let (_, _, mut frames) = state.hub.register_client(&owner.id);
        let service = MessageService::new(&state);
        let input = || PostMessageRequest {
            blocks: vec![],
            text: Some("hello".into()),
            reply_to: None,
            client_msg_id: Some("retry".into()),
        };
        let first = service
            .send(&owner, &channel.id, input(), Origin::Http)
            .unwrap();
        assert!(!frames.is_empty());
        while frames.try_recv().is_ok() {}
        let retry = service
            .send(&owner, &channel.id, input(), Origin::Ws)
            .unwrap();
        assert_eq!(first.id, retry.id);
        owner.disabled = true;
        assert!(matches!(
            service.send(&owner, &channel.id, input(), Origin::Http),
            Err(SendError::Denied(_))
        ));
        assert!(frames.is_empty());
    }
}
