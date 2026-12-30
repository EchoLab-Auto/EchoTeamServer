//! 唤醒判定：谁应该因为这条消息被叫起来。
//!
//! 纯读、无副作用，所以能穷举测试。三类规则：
//!
//! | 触发 | 条件 |
//! | --- | --- |
//! | mention | 文本里 `@username` 命中（大小写不敏感） |
//! | dm | 单聊里对方是 Agent |
//! | proactive | 声明了 `capabilities.proactive` 且（无订阅限制或订阅了该频道） |
//!
//! 刻意**不在这里**判定深度上限、加密频道、离线——那些是"派发策略"，
//! 属于 server 层（它们要发错误帧给用户，需要传输层）。store 只回答
//! "语义上该谁响应"。

use crate::model::{Channel, ChannelKind, Id, MemberKind, Message};

use super::Store;

impl Store {
    /// 需要被唤起的 Agent：`(member_id, 是否因 @ 触发)`。
    pub fn agents_to_wake(&self, channel: &Channel, message: &Message) -> Vec<(Id, bool)> {
        self.wake_targets(channel, &message.sender_id, message.mentioned_ids())
    }

    pub fn wake_targets(&self, channel: &Channel, sender: &str, mentions: &[Id]) -> Vec<(Id, bool)> {
        let mut out: Vec<(Id, bool)> = Vec::new();

        // ① 被 @ 的
        for mentioned in mentions {
            let Some(m) = self.member(mentioned) else {
                continue;
            };
            if m.kind == MemberKind::Agent && !out.iter().any(|(id, _)| id == mentioned) {
                out.push((m.id.clone(), true));
            }
        }

        // ② 单聊里的 Agent（DM 的语义就是"对方要回话"，不要求 proactive）
        if channel.kind == ChannelKind::Dm {
            for mid in &channel.member_ids {
                let Some(m) = self.member(mid) else { continue };
                if m.kind != MemberKind::Agent || m.id == sender {
                    continue;
                }
                if !out.iter().any(|(id, _)| id == mid) {
                    out.push((m.id.clone(), false));
                }
            }
        }

        // ③ 主动式 Agent：**默认回应所有接入的频道**（不再有按频道订阅的白名单）
        //
        // 公开频道：候选是工作区里所有 Agent——公开频道对全员可见，主动式 Agent
        // 不该因为"没被拉进成员表"就听不到。私有频道：只看频道成员（频道接入 =
        // 成员表里有它）。
        if channel.kind != ChannelKind::Dm {
            let candidates: Vec<String> = if channel.kind == ChannelKind::Public {
                self.members_of(&channel.workspace_id, true)
                    .into_iter()
                    .filter(|m| m.kind == MemberKind::Agent)
                    .map(|m| m.id)
                    .collect()
            } else {
                channel.member_ids.clone()
            };
            for mid in &candidates {
                let Some(m) = self.member(mid) else { continue };
                if m.kind != MemberKind::Agent || m.id == sender {
                    continue;
                }
                if out.iter().any(|(id, _)| id == mid) {
                    continue;
                }
                let Some(profile) = &m.agent else { continue };
                if profile.capabilities.proactive {
                    out.push((m.id.clone(), false));
                }
            }
        }
        out
    }

    /// 旁听者：所有主动式 Agent（收 `Message` 通知，不要求响应）。
    ///
    /// 与 `agents_to_wake` 同一口径：**默认回应所有接入的频道**（不再有按频道
    /// 订阅的白名单）。公开频道 = 工作区里所有 proactive Agent；私有频道 = 频道
    /// 成员里的 proactive Agent（「接入」= 在成员表里）。
    pub fn proactive_watchers(&self, channel: &Channel) -> Vec<Id> {
        let candidates: Vec<String> = if channel.kind == ChannelKind::Public {
            self.members_of(&channel.workspace_id, true)
                .into_iter()
                .filter(|m| m.kind == MemberKind::Agent)
                .map(|m| m.id)
                .collect()
        } else {
            channel.member_ids.clone()
        };
        candidates
            .into_iter()
            .filter(|id| {
                self.member(id)
                    .and_then(|m| m.agent.as_ref().map(|p| p.capabilities.proactive))
                    .unwrap_or(false)
            })
            .collect()
    }

    /// 按频道 id 取旁听者（server 层便利入口）。
    pub fn read_proactive_watchers(&self, channel_id: &str) -> Vec<Id> {
        match self.channel(channel_id) {
            Some(ch) => self.proactive_watchers(&ch),
            None => Vec::new(),
        }
    }

    /// 解析文本块里的 `@username`，返回被提及的成员 id（去重、保持出现顺序）。
    ///
    /// 规则：`@` 后允许 `[A-Za-z0-9_-]`（Agent 用户名常带连字符），大小写不敏感。
    /// 中文名不支持——那需要真正的富文本提及结构，而不是在纯文本里猜。
    pub fn resolve_mentions(&self, workspace_id: &str, blocks: &[crate::model::Block]) -> Vec<Id> {
        let mut out: Vec<Id> = Vec::new();
        for block in blocks {
            let crate::model::Block::Text { text } = block else {
                continue;
            };
            for name in extract_mentions(text) {
                if let Some(m) = self.member_by_username(workspace_id, &name) {
                    if !out.contains(&m.id) {
                        out.push(m.id);
                    }
                }
            }
        }
        out
    }
}

/// 从文本里抽出所有 `@name`（name 字符集：字母数字下划线连字符）。
pub fn extract_mentions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(pos) = text[cursor..].find('@') {
        let start = cursor + pos + 1;
        let mut end = start;
        for (i, ch) in text[start..].char_indices() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                end = start + i + ch.len_utf8();
            } else {
                break;
            }
        }
        if end > start {
            out.push(text[start..end].to_string());
        }
        cursor = end.max(start).min(text.len());
        if cursor >= text.len() {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AgentProfile, Block, ChannelKind, Member, MessageMeta, MessageState,
    };

    fn seeded() -> (Store, String, String, String) {
        let store = Store::in_memory();
        let (ws, owner, general) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        (store, ws.id, owner.id, general.id)
    }

    fn insert(store: &Store, ws: &str, channel: &str, sender: &str, text: &str) -> Message {
        let blocks = vec![Block::text(text)];
        let mentions = store.resolve_mentions(ws, &blocks);
        let meta = MessageMeta {
            mentions,
            ..Default::default()
        };
        store
            .insert_message(ws, channel, sender, blocks, MessageState::Final, super::super::messages::NewMessage {
                meta,
                ..Default::default()
            })
            .unwrap()
    }

    #[test]
    fn mention_triggers_agent_even_without_proactive() {
        let (store, ws, owner, general) = seeded();
        let mut profile = AgentProfile::new("助手");
        profile.capabilities.proactive = false;
        let agent = Member::new_agent("echo", "Echo", profile).in_workspace(&ws);
        store.add_member(&agent).unwrap();
        // add_member 已把 Agent 加进 public 频道
        let msg = insert(&store, &ws, &general, &owner, "@echo 你好");
        let channel = store.channel(&general).unwrap();
        assert_eq!(msg.mentioned_ids(), vec![agent.id.clone()]);
        let wakes = store.agents_to_wake(&channel, &msg);
        assert_eq!(wakes.len(), 1);
        assert!(wakes[0].1, "应标记为 mention");
    }

    #[test]
    fn dm_wakes_agent_without_proactive() {
        let (store, ws, owner, _general) = seeded();
        let agent = Member::new_agent("bot", "Bot", AgentProfile::new("单聊")).in_workspace(&ws);
        store.add_member(&agent).unwrap();
        let dm = store
            .create_channel(&ws, "dm::Bot", ChannelKind::Dm, vec![owner.clone(), agent.id.clone()])
            .unwrap();
        let msg = insert(&store, &ws, &dm.id, &owner, "在吗");
        let wakes = store.agents_to_wake(&dm, &msg);
        assert_eq!(wakes.len(), 1, "单聊必须唤醒: {wakes:?}");
        assert!(!wakes[0].1, "DM 不是 mention 触发");
    }

    #[test]
    fn proactive_agent_responds_to_all_channels_it_can_access() {
        let (store, ws, owner, general) = seeded();
        let mut profile = AgentProfile::new("观察者");
        profile.capabilities.proactive = true;
        let watcher = Member::new_agent("watch", "Watcher", profile).in_workspace(&ws);
        store.add_member(&watcher).unwrap();
        // 另一条**私有**频道，它不在里面 → 看不到，自然不唤醒
        let other = store
            .create_channel(&ws, "other", ChannelKind::Private, vec![owner.clone()])
            .unwrap();
        let msg = insert(&store, &ws, &other.id, &owner, "只在这里说");
        assert!(
            store.agents_to_wake(&other, &msg).is_empty(),
            "不在私有频道里（没接入）不该唤起"
        );
        // 把 Agent 加进私有频道后：协议上「接入」= 在成员表里 → 也主动响应
        store.add_channel_members(&other.id, std::slice::from_ref(&watcher.id)).unwrap();
        let other = store.channel(&other.id).unwrap();
        let wakes = store.agents_to_wake(&other, &msg);
        assert_eq!(wakes.len(), 1, "接入的私有频道也要主动响应");
        assert_eq!(wakes[0].0, watcher.id);
        // 公开频道：不用被拉进成员表，proactive 就响应
        let msg2 = insert(&store, &ws, &general, &owner, "随便聊聊");
        let ch = store.channel(&general).unwrap();
        let wakes = store.agents_to_wake(&ch, &msg2);
        assert_eq!(wakes.len(), 1);
        assert_eq!(wakes[0].0, watcher.id);
    }

    #[test]
    fn agent_never_wakes_itself() {
        let (store, ws, _owner, general) = seeded();
        let mut profile = AgentProfile::new("自我");
        profile.capabilities.proactive = true;
        let agent = Member::new_agent("self", "Self", profile).in_workspace(&ws);
        store.add_member(&agent).unwrap();
        let msg = insert(&store, &ws, &general, &agent.id, "我的话");
        let ch = store.channel(&general).unwrap();
        assert!(
            store.agents_to_wake(&ch, &msg).is_empty(),
            "Agent 自己的消息不能唤醒自己"
        );
    }

    #[test]
    fn mention_parsing_edge_cases() {
        assert_eq!(extract_mentions("@echo 你好"), vec!["echo"]);
        assert_eq!(extract_mentions("前缀@agent-x-1 后缀"), vec!["agent-x-1"]);
        assert_eq!(extract_mentions("@a @b @a"), vec!["a", "b", "a"]);
        assert!(extract_mentions("@ 空").is_empty());
        assert!(extract_mentions("邮箱 a@b.com").is_empty() || extract_mentions("邮箱 a@b.com") == vec!["b"]);
        assert_eq!(extract_mentions("没有 at"), Vec::<String>::new());
        // 中文提及不支持，应返回空而不是猜
        assert!(extract_mentions("@张三").is_empty());
    }

    #[test]
    fn private_channel_watchers_are_limited_to_members() {
        let (store, ws, owner, _general) = seeded();
        let mut profile = AgentProfile::new("旁听者");
        profile.capabilities.proactive = true;
        let agent = Member::new_agent("ghost", "Ghost", profile).in_workspace(&ws);
        store.add_member(&agent).unwrap();
        // 私有频道：不在成员表里 → 不是旁听者
        let secret = store
            .create_channel(&ws, "secret", ChannelKind::Private, vec![owner.clone()])
            .unwrap();
        assert!(
            store.read_proactive_watchers(&secret.id).is_empty(),
            "私有频道的旁听者只来自频道成员"
        );
        // 把它接进去 → 成为旁听者
        store.add_channel_members(&secret.id, std::slice::from_ref(&agent.id)).unwrap();
        assert_eq!(store.read_proactive_watchers(&secret.id), vec![agent.id.clone()]);
        // 公开频道：工作区里所有 proactive Agent 都是旁听者（默认回应所有接入的频道）
        assert_eq!(store.read_proactive_watchers(&_general), vec![agent.id]);
    }
}
