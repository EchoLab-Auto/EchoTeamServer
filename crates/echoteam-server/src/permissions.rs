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
//! | 建频道（公开/私有） | ✓ | ✓ | ✓ | |
//! | 发起单聊（同工作区双人） | ✓ | ✓ | ✓ | |
//! | 发消息 / 上传附件 | ✓ | ✓ | ✓ | ✓¹ |
//!
//! ¹ 访客只能在**被邀请的频道**里发言；公开频道对访客只读。

use echoteam_domain::model::{Channel, Member, MemberKind, Role};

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
    /// 发起同工作区双人单聊（与建频道同档：普通成员可以，访客不行）。
    CreateDm,
    UploadAttachment,
    /// 写组织文档（新建 / 编辑）：普通成员可以，访客只读。
    EditDocs,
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
        Capability::CreateDm => matches!(role, Role::Owner | Role::Admin | Role::Member),
        Capability::UploadAttachment => role != Role::Guest,
        Capability::EditDocs => role != Role::Guest,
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
/// **委托给 `Store::check_read`**——那是唯一实现。这里只做两件事：
/// 拿到 `AppState` 里的 store、把 `Denial` 翻译成上层的拒绝类型。
///
/// 为什么不再自己判一遍：这个能力原先有两份规则（SQL 列表口径 + 这里的
/// 单条口径），必须永远一致，而**不一致的方向是泄露**。引入授权维度后两份
/// 同时改对的可能性太低，所以规则收进 store，这里只负责调用。
pub fn allow_read_channel(state: &AppState, member: &Member, channel: &Channel) -> Allowed {
    state
        .store
        .check_read(member, channel)
        .map_err(|denial| Denied::new(denial.code, denial.message))
}

/// 能否在某频道发言。同样委托给 `Store::check_post`。
pub fn allow_post_channel(state: &AppState, member: &Member, channel: &Channel) -> Allowed {
    state
        .store
        .check_post(member, channel)
        .map_err(|denial| Denied::new(denial.code, denial.message))
}

/// 能否改这个频道的设置（改名 / 主题 / 归档 / 归属团队 / 只读 / 授权）。
pub fn allow_manage_channel(state: &AppState, member: &Member, channel: &Channel) -> Allowed {
    state
        .store
        .check_manage_channel(member, channel)
        .map_err(|denial| Denied::new(denial.code, denial.message))
}

/// 能否把某成员加进加密频道（Agent 与访客都不行）。
pub fn allow_join_encrypted(member: &Member) -> Allowed {
    if member.kind == MemberKind::Agent {
        return Err(Denied::new(
            "agent_not_allowed",
            "Agent 不能加入加密频道：服务端没有频道密钥，Agent 无法解读内容",
        ));
    }
    if member.role == Role::Guest {
        return Err(Denied::new(
            "guest_not_allowed",
            "访客不能加入加密频道",
        ));
    }
    Ok(())
}

/// 能否与目标成员发起单聊（纯身份规则，查库由调用方负责）。
///
/// 单聊恰好两人：目标不能是发起人自己、必须同属一个工作区、不能被停用。
/// 运行环境里"目标是否存在"需要 store，因此那一步仍由 HTTP 层先查再调用这里。
pub fn allow_dm_with(requester: &Member, target: &Member) -> Allowed {
    if target.id == requester.id {
        return Err(Denied::new("self_dm", "不能和自己发起单聊"));
    }
    if target.workspace_id != requester.workspace_id {
        return Err(Denied::new(
            "wrong_workspace",
            "不能和其他工作区的成员发起单聊",
        ));
    }
    if target.disabled {
        return Err(Denied::new("target_disabled", "对方账号已停用"));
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
    //! 这里只测**不依赖 store** 的判定（角色矩阵 / 加密准入 / 跨工作区）。
    //!
    //! 频道可见性与发言权的用例搬去了 `echoteam-domain` 的
    //! `store/grants.rs`——那边是唯一实现，在那儿测才不会"测的是副本"。
    //! 这一层现在只剩三行委托，单独为它写测试等于测 `map_err`。

    use super::*;
    use echoteam_domain::model::{Member, MemberKind};

    fn member(role: Role, kind: MemberKind) -> Member {
        Member::new_human("u", "U")
            .in_workspace("ws_1")
            .with_role(role)
            .with_kind(kind)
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
        assert!(allow(&plain, Capability::CreateDm).is_ok());
        assert!(allow(&admin, Capability::CreateDm).is_ok());
        assert!(allow(&owner, Capability::CreateDm).is_ok());
        assert!(allow(&guest, Capability::CreateDm).is_err());
        assert!(allow(&guest, Capability::UploadAttachment).is_err());
        assert!(allow(&plain, Capability::ViewAudit).is_err());
        assert!(allow(&admin, Capability::ViewAudit).is_ok());
        // 团队管理与成员管理同档（owner/admin）
        assert!(allow(&admin, Capability::ManageTeams).is_ok());
        assert!(allow(&plain, Capability::ManageTeams).is_err());
    }

    #[test]
    fn disabled_account_is_rejected_everywhere() {
        let mut m = member(Role::Owner, MemberKind::Human);
        m.disabled = true;
        assert!(allow(&m, Capability::ManageWorkspace).is_err());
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
        let guest = member(Role::Guest, MemberKind::Human);
        assert_eq!(
            allow_join_encrypted(&guest).unwrap_err().code,
            "guest_not_allowed",
            "文档承诺访客不能加入加密频道，判定必须与之一致"
        );
    }

    #[test]
    fn dm_target_must_be_same_workspace_not_self_and_active() {
        let me = member(Role::Member, MemberKind::Human);
        let mut target = Member::new_human("other", "对方").in_workspace("ws_1");
        assert!(allow_dm_with(&me, &target).is_ok());

        let mut other_ws = target.clone();
        other_ws.workspace_id = "ws_2".to_string();
        assert_eq!(
            allow_dm_with(&me, &other_ws).unwrap_err().code,
            "wrong_workspace"
        );

        let mut disabled = target.clone();
        disabled.disabled = true;
        assert_eq!(
            allow_dm_with(&me, &disabled).unwrap_err().code,
            "target_disabled"
        );

        target.id = me.id.clone();
        assert_eq!(allow_dm_with(&me, &target).unwrap_err().code, "self_dm");

        // 停用的发起人连能力检查都过不了
        let mut disabled_me = me;
        disabled_me.disabled = true;
        assert_eq!(
            allow(&disabled_me, Capability::CreateDm).unwrap_err().code,
            "account_disabled"
        );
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
