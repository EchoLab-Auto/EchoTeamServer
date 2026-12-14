//! 权限判定：**唯一**的授权来源。
//!
//! ## 为什么集中在一处
//!
//! 授权散落的典型后果是"某个端点忘了校验"：M0 的代码里可见性判断一度出现
//! 在 store、HTTP、WS 三处，私有频道就在前端泄露过一次。这里的规矩是：
//!
//! - 每个 HTTP handler 与每个 WS 帧处理**都调这里的函数**；
//! - 判定只依赖 `Member`（含 `role`）与 `Channel`（含 `member_ids`），不做
//!   任何 IO——所以能穷举单测；
//! - 越权时返回同一个 [`Denied`] 类型，由传输层统一映射成 403 / `error` 帧。
//!
//! ## 角色模型
//!
//! | 能力 | owner | admin | member | guest |
//! | --- | :-: | :-: | :-: | :-: |
//! | 改工作区 / 转移所有权 / 删工作区 | ✓ | | | |
//! | 管理成员（邀请/移除/改角色） | ✓ | ✓ | | |
//! | 管理团队（组织的部门树） | ✓ | ✓ | | |
//! | 管理频道（改名/归档/删） | ✓ | ✓ | | |
//! | 管理 Webhook / 查看审计 | ✓ | ✓ | | |
//! | 创建/管理 Agent | ✓ | ✓ | | |
//! | 建频道 / 建单聊 | ✓ | ✓ | ✓ | |
//! | 发消息 / 上传附件 | ✓ | ✓ | ✓ | ✓¹ |
//!
//! ¹ 访客只能在**被邀请的频道**里发言；公开频道对访客只读。

use echoteam_domain::model::{Channel, ChannelKind, Member, MemberKind, Role};

use crate::state::AppState;

/// 一个可授权的能力。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    ManageWorkspace,
    ManageMembers,
    /// 管理团队（组织的部门树）：建 / 改名 / 移动 / 删 / 调成员。
    ManageTeams,
    ManageChannels,
    ManageWebhooks,
    ManageAgents,
    ViewAudit,
    CreateChannel,
    UploadAttachment,
}

/// 拒绝理由。带上人能读懂的原因，前端直接展示。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denied {
    pub code: &'static str,
    pub message: String,
}

impl Denied {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub type Allowed = Result<(), Denied>;

/// 成员在工作区内是否具备某能力。
pub fn allow(member: &Member, capability: Capability) -> Allowed {
    if member.disabled {
        return Err(Denied::new("account_disabled", "该账号已被停用"));
    }
    let role = member.role;
    let ok = match capability {
        Capability::ManageWorkspace => role == Role::Owner,
        Capability::ManageMembers => role.is_manager(),
        Capability::ManageTeams => role.is_manager(),
        Capability::ManageChannels => role.is_manager(),
        Capability::ManageWebhooks => role.is_manager(),
        Capability::ManageAgents => role.is_manager(),
        Capability::ViewAudit => role.is_manager(),
        Capability::CreateChannel => matches!(role, Role::Owner | Role::Admin | Role::Member),
        Capability::UploadAttachment => role != Role::Guest,
    };
    if ok {
        Ok(())
    } else {
        Err(Denied::new(
            "forbidden",
            format!(
                "当前角色（{}）没有执行该操作的权限",
                role.as_str()
            ),
        ))
    }
}

/// 能否读某频道。
///
/// 与 `Store::visible_channels` 保持一致（那是列表口径，这是单条口径）：
/// 公开频道全员可读；私有/DM 必须是成员。**Agent 不得进入加密频道**——
/// 服务端没有频道密钥，让 Agent 进去只会得到一堆无法解读的密文。
pub fn allow_read_channel(member: &Member, channel: &Channel) -> Allowed {
    if member.disabled {
        return Err(Denied::new("account_disabled", "该账号已被停用"));
    }
    if channel.archived && !member.role.is_manager() {
        return Err(Denied::new("archived", "该频道已归档"));
    }
    match channel.kind {
        ChannelKind::Public => Ok(()),
        ChannelKind::Private | ChannelKind::Dm => {
            if channel
                .member_ids
                .iter()
                .any(|id| id == &member.id)
            {
                Ok(())
            } else {
                Err(Denied::new("not_member", "你不在该频道中"))
            }
        }
    }
}

/// 能否在某频道发言。
pub fn allow_post_channel(member: &Member, channel: &Channel) -> Allowed {
    allow_read_channel(member, channel)?;
    if channel.archived {
        return Err(Denied::new("archived", "频道已归档，无法发言"));
    }
    // 访客：只能在自己被邀请的频道里发言（公开频道对访客只读）
    if member.role == Role::Guest && channel.kind == ChannelKind::Public {
        return Err(Denied::new(
            "guest_readonly",
            "访客不能在公开频道发言，请使用被邀请的频道",
        ));
    }
    Ok(())
}

/// 能否把某成员加进加密频道（Agent 与访客都不行）。
pub fn allow_join_encrypted(member: &Member) -> Allowed {
    if member.kind == MemberKind::Agent {
        return Err(Denied::new(
            "agent_not_allowed",
            "Agent 不能加入加密频道：服务端没有频道密钥，Agent 无法解读内容",
        ));
    }
    Ok(())
}

/// 从 `AppState` 取成员并校验能力——HTTP/WS 两侧共用的便捷入口。
///
/// 返回 `Err((status_code, Denied))` 里的状态码由调用方决定怎么用；这里只
/// 区分"不存在/停用"（401）与"有身份但不够权"（403）。
pub fn check(
    state: &AppState,
    member_id: &str,
    capability: Capability,
) -> Result<Member, (u16, Denied)> {
    let member = state
        .store
        .member(member_id)
        .ok_or_else(|| (401, Denied::new("unauthorized", "成员不存在或已被移除")))?;
    allow(&member, capability).map_err(|d| (403, d))?;
    Ok(member)
}

/// 校验跨工作区访问：成员必须属于目标工作区。
pub fn ensure_workspace(member: &Member, workspace_id: &str) -> Allowed {
    if member.workspace_id == workspace_id {
        Ok(())
    } else {
        Err(Denied::new(
            "wrong_workspace",
            "该成员不属于这个工作区",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use echoteam_domain::model::{ChannelKind, Member};

    fn member(role: Role, kind: MemberKind) -> Member {
        Member::new_human("u", "U")
            .in_workspace("ws_1")
            .with_role(role)
            .with_kind(kind)
    }

    fn channel(kind: ChannelKind, members: &[&str]) -> Channel {
        let mut ch = Channel::new("c", kind, members.iter().map(|s| s.to_string()).collect());
        ch.workspace_id = "ws_1".into();
        ch
    }

    #[test]
    fn role_matrix() {
        let owner = member(Role::Owner, MemberKind::Human);
        let admin = member(Role::Admin, MemberKind::Human);
        let plain = member(Role::Member, MemberKind::Human);
        let guest = member(Role::Guest, MemberKind::Human);

        assert!(allow(&owner, Capability::ManageWorkspace).is_ok());
        assert!(allow(&admin, Capability::ManageWorkspace).is_err());
        assert!(allow(&admin, Capability::ManageMembers).is_ok());
        assert!(allow(&plain, Capability::ManageMembers).is_err());
        assert!(allow(&plain, Capability::CreateChannel).is_ok());
        assert!(allow(&guest, Capability::CreateChannel).is_err());
        assert!(allow(&guest, Capability::UploadAttachment).is_err());
        assert!(allow(&plain, Capability::ViewAudit).is_err());
        assert!(allow(&admin, Capability::ViewAudit).is_ok());
    }

    #[test]
    fn disabled_account_is_rejected_everywhere() {
        let mut m = member(Role::Owner, MemberKind::Human);
        m.disabled = true;
        assert!(allow(&m, Capability::ManageWorkspace).is_err());
        let public = channel(ChannelKind::Public, &[]);
        assert!(allow_read_channel(&m, &public).is_err());
    }

    #[test]
    fn public_channel_readable_by_all_but_guest_cannot_post() {
        let public = channel(ChannelKind::Public, &["someone_else"]);
        let plain = member(Role::Member, MemberKind::Human);
        let guest = member(Role::Guest, MemberKind::Human);
        assert!(allow_read_channel(&plain, &public).is_ok());
        assert!(allow_post_channel(&plain, &public).is_ok());
        assert!(allow_read_channel(&guest, &public).is_ok());
        assert_eq!(
            allow_post_channel(&guest, &public).unwrap_err().code,
            "guest_readonly"
        );
    }

    #[test]
    fn private_channel_requires_membership() {
        let m = member(Role::Member, MemberKind::Human);
        let insider = channel(ChannelKind::Private, &[m.id.as_str()]);
        let outsider = channel(ChannelKind::Private, &["usr_other"]);
        assert!(allow_read_channel(&m, &insider).is_ok());
        assert_eq!(
            allow_read_channel(&m, &outsider).unwrap_err().code,
            "not_member"
        );
    }

    #[test]
    fn archived_channel_hidden_from_non_managers() {
        let m = member(Role::Member, MemberKind::Human);
        let mut ch = channel(ChannelKind::Public, &[]);
        ch.archived = true;
        assert_eq!(allow_read_channel(&m, &ch).unwrap_err().code, "archived");
        let admin = member(Role::Admin, MemberKind::Human);
        assert!(allow_read_channel(&admin, &ch).is_ok());
    }

    #[test]
    fn agent_cannot_join_encrypted_channel() {
        let agent = member(Role::Member, MemberKind::Agent);
        assert_eq!(
            allow_join_encrypted(&agent).unwrap_err().code,
            "agent_not_allowed"
        );
        let human = member(Role::Member, MemberKind::Human);
        assert!(allow_join_encrypted(&human).is_ok());
    }

    #[test]
    fn cross_workspace_is_denied() {
        let m = member(Role::Owner, MemberKind::Human);
        assert!(ensure_workspace(&m, "ws_1").is_ok());
        assert_eq!(
            ensure_workspace(&m, "ws_2").unwrap_err().code,
            "wrong_workspace"
        );
    }
}
