//! 频道授权：谁能看、谁能发、谁能管。
//!
//! # 为什么单独一个模块，而且是**唯一**判定实现
//!
//! 这个能力之前有两份规则：`Store::visible_channels`（SQL 做列表过滤）和
//! `permissions::allow_read_channel`（Rust 做单条判定）。两份规则要一直保持
//! 一致，而**不一致的方向是泄露**——列表里没有、直连却能看到，或者反过来。
//!
//! 加了授权维度之后，两处同时改错的风险高得不能接受。所以这里定下一条：
//!
//! > SQL 只负责"筛出候选集"，**最终判定一律走 [`Store::can_read`] /
//! > [`Store::can_manage`]**。
//!
//! `visible_channels` 因此变成"查全部 + 用 `can_read` 过滤"。比纯 SQL 慢一点
//! （每次频道列表要 N 次授权查询），但换来只有一处判定——而频道数量在 IM 里
//! 是几十到几百的量级，这点开销可以接受。
//!
//! # 授权是**并集**，不改既有权限
//!
//! ```text
//! can_read  = 公开频道
//!           ∪ 在 channel_members 里
//!           ∪ 有 read/write/manage 授权（成员直接 / 团队 / 用户组）
//! ```
//!
//! 三条并列，没有任何一条会**拿走**权限。这条是刻意的：现有成员不该因为
//! 引入权限系统而突然被踢出某个频道——那是破坏性变更，且用户会认为是 bug。
//!
//! 唯一会收权限的是 `channels.readonly`（能读不能发），而它默认关闭。
//!
//! # 团队授权**不含子团队**
//!
//! 给"研发中心"授权不会让"后端组"的人自动获得访问。理由：子团队是**更小**
//! 的圈子，父团队授权如果向下传递，就等于把"研发中心"这个粗粒度决定强加给
//! 所有子部门——而子部门恰恰是最需要独立边界的那一层。要覆盖全树就逐个授权，
//! 或者用一个用户组。

use std::collections::HashMap;

use rusqlite::Row;

use crate::id::now_millis;
use crate::model::{
    Channel, ChannelGrant, ChannelKind, ChannelPermission, GrantSubject, Member, Role,
};

use super::{Store, StoreError};

const GRANT_COLS: &str = "channel_id, subject_kind, subject_id, permission, granted_at";

fn map_grant(row: &Row<'_>) -> Result<ChannelGrant, StoreError> {
    let kind: String = row.get(1)?;
    let permission: String = row.get(3)?;
    Ok(ChannelGrant {
        channel_id: row.get(0)?,
        subject: GrantSubject::parse(&kind)
            .ok_or_else(|| StoreError::Parse(format!("未知的授权主体: {kind}")))?,
        subject_id: row.get(2)?,
        permission: ChannelPermission::parse(&permission)
            .ok_or_else(|| StoreError::Parse(format!("未知的权限档位: {permission}")))?,
        granted_at: row.get(4)?,
    })
}

impl Store {
    // ───────────────── 授权的读写 ─────────────────

    /// 某频道的全部授权。
    pub fn channel_grants(&self, channel_id: &str) -> Vec<ChannelGrant> {
        self.query_all(
            &format!(
                "SELECT {GRANT_COLS} FROM channel_grants WHERE channel_id = ?1 \
                 ORDER BY granted_at ASC"
            ),
            [channel_id],
            map_grant,
        )
        .unwrap_or_default()
    }

    /// 授一条权限（幂等：同一主体同一档位重复授不会重复插入）。
    ///
    /// 调用方负责校验主体存在且同组织——这里只做存储。校验放在 HTTP 层是因为
    /// 它需要 `AppState`（要读团队/用户组），而 store 不该知道那些。
    pub fn add_channel_grant(
        &self,
        channel_id: &str,
        subject: GrantSubject,
        subject_id: &str,
        permission: ChannelPermission,
    ) -> Result<(), StoreError> {
        // 单聊只对两位参与者开放：任何一条授权（成员/团队/用户组）都会让
        // 第三人"旁观"私聊内容。HTTP 层会拒绝，这里是存储层的兜底——
        // 包括未来新增的调用方与脚本。
        if self.channel_is_dm(channel_id) {
            return Err(StoreError::Rejected(
                "单聊不支持授权：成员固定为两位".into(),
            ));
        }
        self.conn()
            .execute(
                "INSERT OR IGNORE INTO channel_grants \
                 (channel_id, subject_kind, subject_id, permission, granted_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    channel_id,
                    subject.as_str(),
                    subject_id,
                    permission.as_str(),
                    now_millis()
                ],
            )
            .map(|_| ())
            .map_err(StoreError::from)
    }

    /// 撤一条授权（幂等）。
    pub fn remove_channel_grant(
        &self,
        channel_id: &str,
        subject: GrantSubject,
        subject_id: &str,
        permission: ChannelPermission,
    ) -> Result<(), StoreError> {
        self.conn()
            .execute(
                "DELETE FROM channel_grants WHERE channel_id = ?1 AND subject_kind = ?2 \
                 AND subject_id = ?3 AND permission = ?4",
                rusqlite::params![
                    channel_id,
                    subject.as_str(),
                    subject_id,
                    permission.as_str()
                ],
            )
            .map(|_| ())
            .map_err(StoreError::from)
    }

    /// 该成员在哪些频道上拥有至少 `permission` 的授权（含经团队/用户组传递）。
    ///
    /// 一次查完而不是逐频道问：`visible_channels` 要给每个候选频道判一次，
    /// N+1 次查询在频道多时相当可观。
    pub(super) fn granted_channel_ids(
        &self,
        member_id: &str,
    ) -> HashMap<String, ChannelPermission> {
        // 该成员所在的主体集合：自己 + 所有团队 + 所有用户组。
        // 三个来源合成**一条** SQL（json_each 展开），查询次数不随团队/用户组
        // 数量增长——`visible_channels` / `unread_summary` 每条新消息 × 每个
        // 在线成员都会走一遍，按主体逐个查就是另一处 N+1。
        let teams_json = serde_json::to_string(&self.teams_of_member(member_id))
            .unwrap_or_else(|_| "[]".into());
        let groups_json = serde_json::to_string(&self.groups_of_member(member_id))
            .unwrap_or_else(|_| "[]".into());
        let rows: Vec<(String, String)> = self
            .query_all(
                "SELECT channel_id, permission FROM channel_grants \
                 WHERE (subject_kind = 'member' AND subject_id = ?1) \
                    OR (subject_kind = 'team' \
                        AND subject_id IN (SELECT value FROM json_each(?2))) \
                    OR (subject_kind = 'group' \
                        AND subject_id IN (SELECT value FROM json_each(?3)))",
                rusqlite::params![member_id, teams_json, groups_json],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap_or_default();

        let mut best: HashMap<String, ChannelPermission> = HashMap::new();
        for (channel_id, raw) in rows {
            let Some(permission) = ChannelPermission::parse(&raw) else {
                continue;
            };
            // 同一频道可能从多个主体各得一份授权：取最高的那个
            best.entry(channel_id)
                .and_modify(|existing| {
                    if permission > *existing {
                        *existing = permission;
                    }
                })
                .or_insert(permission);
        }
        best
    }

    // ───────────────── 判定（唯一实现）─────────────────

    /// 该成员能否读这个频道，**以及为什么不行**。
    ///
    /// 判定与原因是同一份实现：分成两个函数的话，规则改了而原因忘了改，
    /// 用户会看到"你不在该频道中"——但他明明在，只是频道归档了。那类错误
    /// 比拒绝本身更消耗信任。
    ///
    /// 顺序按"最便宜的判定先做"：停用 → 归档 → 公开 → 成员 → 授权。
    /// 前三步不查表，所以公开频道与 DM 的常见路径不产生额外查询。
    pub fn check_read(
        &self,
        member: &Member,
        channel: &Channel,
    ) -> Result<(), Denial> {
        self.check_read_with(member, channel, None)
    }

    /// [`Store::check_read`] 的实体：`grants` 已由调用方算好时直接传进来，
    /// 省掉"每个频道各查一遍授权表"。
    ///
    /// `visible_channels` 是"一次判一串频道"的路径：不预取的话，列表长度是
    /// `频道数 ×（1 + 团队数 + 用户组数）` 条 SQL。判定规则本身仍然只有这一份。
    pub(super) fn check_read_with(
        &self,
        member: &Member,
        channel: &Channel,
        grants: Option<&HashMap<String, ChannelPermission>>,
    ) -> Result<(), Denial> {
        if member.disabled {
            return Err(Denial::new("account_disabled", "该账号已被停用"));
        }
        if channel.archived && !member.role.is_manager() {
            return Err(Denial::new("archived", "该频道已归档"));
        }
        if channel.kind == ChannelKind::Public {
            return Ok(());
        }
        if channel.member_ids.iter().any(|id| id == &member.id) {
            return Ok(());
        }
        // 单聊的可见性只由两位成员决定。即便库里残留了历史授权（或有人绕过
        // `add_channel_grant` 直接写了行），也绝不能让第三人读/发/收到推送——
        // 否则"私聊"就成了可以旁观的内容。
        if channel.kind == ChannelKind::Dm {
            return Err(Denial::new("not_member", "单聊只对两位参与者可见"));
        }
        let granted = match grants {
            Some(table) => table.contains_key(&channel.id),
            None => self.granted_channel_ids(&member.id).contains_key(&channel.id),
        };
        if granted {
            return Ok(());
        }
        Err(Denial::new("not_member", "你不在该频道中"))
    }

    pub fn can_read(&self, member: &Member, channel: &Channel) -> bool {
        self.check_read(member, channel).is_ok()
    }

    /// 该成员能否在这个频道发言，以及为什么不行。
    ///
    /// 三道闸，顺序不能换：
    ///
    /// 1. **能读**是前提（读都读不到，谈不上发）。
    /// 2. **只读频道**只有管理员能发。管理员不受约束是刻意的：否则公告频道
    ///    发错一条就再也改不掉，只能删消息重发。
    /// 3. **频道成员或写授权**。`read` 授权只给读不给发——否则"read"这个词在
    ///    权限表里就成了摆设。而**频道成员**保持原样（是成员就能发），不能让
    ///    引入权限系统把现有成员悄悄变成只读。
    pub fn check_post(
        &self,
        member: &Member,
        channel: &Channel,
    ) -> Result<(), Denial> {
        // 读的失败原因原样往上抛：用户更需要知道"你看不到"而不是"你不能发"
        self.check_read(member, channel)?;
        if channel.archived {
            return Err(Denial::new("archived", "频道已归档，无法发言"));
        }
        // 访客在公开频道只读（与改动前一致）
        if member.role == Role::Guest && channel.kind == ChannelKind::Public {
            return Err(Denial::new(
                "guest_readonly",
                "访客不能在公开频道发言，请使用被邀请的频道",
            ));
        }
        if channel.readonly && !member.role.is_manager() {
            return Err(Denial::new("readonly", "该频道是只读的"));
        }
        // 公开频道：任何工作区成员都能发言（访客在上面已经挡掉了）。
        // 「发言」会自动把发言者加入频道成员（见 dispatch::commit_message）——
        // 成员表是显式名单，不再等于「全工作区」。
        if channel.kind == ChannelKind::Public {
            return Ok(());
        }
        if member.role.is_manager() || channel.member_ids.iter().any(|id| id == &member.id) {
            return Ok(());
        }
        let granted = self.granted_channel_ids(&member.id);
        match granted.get(&channel.id) {
            Some(permission) if *permission >= ChannelPermission::Write => Ok(()),
            Some(_) => Err(Denial::new(
                "read_only_grant",
                "你在这个频道只有查看权限",
            )),
            None => Err(Denial::new("not_member", "你不在该频道中")),
        }
    }

    pub fn can_post(&self, member: &Member, channel: &Channel) -> bool {
        self.check_post(member, channel).is_ok()
    }

    /// 该成员能否管这个频道（改设置、管授权）。
    ///
    /// 两层：组织角色是 manager，**或者**在该频道上被授予 `manage`。
    /// 后者存在是为了"某个频道的负责人不是管理员"这种常见情况。
    pub fn check_manage_channel(
        &self,
        member: &Member,
        channel: &Channel,
    ) -> Result<(), Denial> {
        if member.disabled {
            return Err(Denial::new("account_disabled", "该账号已被停用"));
        }
        if member.role.is_manager() {
            return Ok(());
        }
        let granted = self.granted_channel_ids(&member.id);
        match granted.get(&channel.id) {
            Some(ChannelPermission::Manage) => Ok(()),
            _ => Err(Denial::new(
                "forbidden",
                "只有管理员或该频道的管理者可以改频道设置",
            )),
        }
    }

    pub fn can_manage_channel(&self, member: &Member, channel: &Channel) -> bool {
        self.check_manage_channel(member, channel).is_ok()
    }
}

/// 一次拒绝：机器可读的原因码 + 人能读懂的一句话。
///
/// 定义在 domain 侧而不是 server 侧：判定在 store 里做，原因必须跟着判定
/// 一起产出——分两处写就会出现"规则说不行、原因说另一件事"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub code: &'static str,
    pub message: &'static str,
}

impl Denial {
    pub fn new(code: &'static str, message: &'static str) -> Self {
        Self { code, message }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AgentProfile, Workspace};

    /// 一个组织 + admin/成员/访客 三人 + 一个私有频道（只有 admin 在里面）。
    fn setup() -> (Store, Workspace, Member, Member, Member, Channel) {
        let store = Store::in_memory();
        let mut admin = Member::new_human("admin", "管理员");
        let workspace = store.create_workspace("测试组织", &admin.id).expect("建组织");
        admin.workspace_id = workspace.id.clone();
        admin.role = Role::Owner;
        store.add_member(&admin).expect("插 admin");

        let mut bob = Member::new_human("bob", "鲍勃");
        bob.workspace_id = workspace.id.clone();
        store.add_member(&bob).expect("插 bob");

        let mut guest = Member::new_human("visitor", "访客");
        guest.workspace_id = workspace.id.clone();
        guest.role = Role::Guest;
        store.add_member(&guest).expect("插访客");

        let channel = store
            .create_channel(
                &workspace.id,
                "secret",
                ChannelKind::Private,
                vec![admin.id.clone()],
            )
            .expect("建频道");

        (store, workspace, admin, bob, guest, channel)
    }

    #[test]
    fn 成员能读能发_非成员读不到() {
        let (store, _, admin, bob, _, channel) = setup();
        let channel = store.channel(&channel.id).unwrap();
        assert!(store.can_read(&admin, &channel));
        assert!(store.can_post(&admin, &channel));
        assert!(!store.can_read(&bob, &channel), "不在频道里的普通成员看不到");
        assert!(!store.can_post(&bob, &channel));
    }

    #[test]
    fn visible_channels_也认授权_与单条判定同一口径() {
        let (store, ws, admin, bob, _, secret) = setup();
        let public = store
            .create_channel(&ws.id, "random", ChannelKind::Public, vec![])
            .expect("建公开频道");
        let ids_of = |member_id: &str| -> Vec<String> {
            store
                .visible_channels(&ws.id, member_id)
                .into_iter()
                .map(|c| c.id)
                .collect()
        };

        // 未授权：bob 只看得见公开频道
        assert!(ids_of(&bob.id).contains(&public.id));
        assert!(!ids_of(&bob.id).contains(&secret.id));

        // 一条只读授权之后，secret 必须出现在列表里（列表口径 = 单条判定）
        store
            .add_channel_grant(
                &secret.id,
                GrantSubject::Member,
                &bob.id,
                ChannelPermission::Read,
            )
            .expect("授权");
        assert!(ids_of(&bob.id).contains(&secret.id), "有授权就该出现在列表里");
        // admin 是频道成员：始终在
        assert!(ids_of(&admin.id).contains(&secret.id));

        // 撤回后立即从列表消失
        store
            .remove_channel_grant(
                &secret.id,
                GrantSubject::Member,
                &bob.id,
                ChannelPermission::Read,
            )
            .expect("撤回");
        assert!(!ids_of(&bob.id).contains(&secret.id));
    }

    #[test]
    fn 直接授权可以让非成员读但不能发() {
        let (store, _, _, bob, _, channel) = setup();
        store
            .add_channel_grant(
                &channel.id,
                GrantSubject::Member,
                &bob.id,
                ChannelPermission::Read,
            )
            .expect("授权");
        let channel = store.channel(&channel.id).unwrap();
        assert!(store.can_read(&bob, &channel), "授权后能读");
        // 注意：`can_post` 只看能否读 —— 有 read 授权就等于能发吗？
        // 这里的选择是「读授权 = 只读」：能读不等于能发，否则"只读"这个词
        // 在频道层就没有意义了。
        assert!(
            !store.can_post(&bob, &channel),
            "只有 read 授权时不能发言"
        );
    }

    #[test]
    fn 写授权能读也能发() {
        let (store, _, _, bob, _, channel) = setup();
        store
            .add_channel_grant(
                &channel.id,
                GrantSubject::Member,
                &bob.id,
                ChannelPermission::Write,
            )
            .expect("授权");
        let channel = store.channel(&channel.id).unwrap();
        assert!(store.can_read(&bob, &channel));
        assert!(store.can_post(&bob, &channel));
    }

    #[test]
    fn 团队授权覆盖全组成员_但不含子团队() {
        let (store, ws, _, bob, _, channel) = setup();
        let parent = store.create_team(&ws.id, "研发中心", None).expect("父团队");
        let child = store.create_team(&ws.id, "后端组", Some(&parent.id)).expect("子团队");
        store.add_team_member(&parent.id, &bob.id).expect("bob 进父团队");

        store
            .add_channel_grant(
                &channel.id,
                GrantSubject::Team,
                &parent.id,
                ChannelPermission::Write,
            )
            .expect("授权父团队");

        let channel = store.channel(&channel.id).unwrap();
        assert!(store.can_read(&bob, &channel), "父团队成员能读");
        assert!(store.can_post(&bob, &channel), "write 授权能发");

        // bob 退出父团队、进子团队：授权**不向下传递**，所以读不到
        store.remove_team_member(&parent.id, &bob.id).expect("移出父");
        store.add_team_member(&child.id, &bob.id).expect("进子");
        assert!(
            !store.can_read(&bob, &channel),
            "子团队成员不该继承父团队的授权"
        );
    }

    #[test]
    fn 用户组授权是他们存在的第一个真实用途() {
        let (store, ws, _, bob, _, channel) = setup();
        let group = store.create_group(&ws.id, "值班组").expect("建组");
        store.add_group_member(&group.id, &bob.id).expect("bob 进组");

        assert!(!store.can_read(&bob, &store.channel(&channel.id).unwrap()));

        store
            .add_channel_grant(
                &channel.id,
                GrantSubject::Group,
                &group.id,
                ChannelPermission::Read,
            )
            .expect("授权");

        assert!(store.can_read(&bob, &store.channel(&channel.id).unwrap()));
        assert!(store.groups_of_member(&bob.id).contains(&group.id), "组关系是真源");
    }

    #[test]
    fn 多主体授权取最高档位() {
        let (store, ws, _, bob, _, channel) = setup();
        let group = store.create_group(&ws.id, "值班组").expect("建组");
        store.add_group_member(&group.id, &bob.id).expect("进组");

        store
            .add_channel_grant(
                &channel.id,
                GrantSubject::Member,
                &bob.id,
                ChannelPermission::Read,
            )
            .expect("直接授 read");
        store
            .add_channel_grant(
                &channel.id,
                GrantSubject::Group,
                &group.id,
                ChannelPermission::Write,
            )
            .expect("组授 write");

        let channel = store.channel(&channel.id).unwrap();
        assert!(store.can_post(&bob, &channel), "取最高的 write，不是 read");
    }

    #[test]
    fn 只读频道_成员能读不能发_管理员能发() {
        let (store, _, admin, _, _, channel) = setup();
        let mut channel = store.channel(&channel.id).unwrap();
        channel.readonly = true;
        store.update_channel(&channel).expect("改只读");

        let channel = store.channel(&channel.id).unwrap();
        assert!(channel.readonly);
        assert!(store.can_read(&admin, &channel));
        assert!(
            store.can_post(&admin, &channel),
            "管理员不受只读约束——否则公告发错了改不掉"
        );
    }

    #[test]
    fn 停用账号一律拒绝() {
        let (store, _, mut admin, _, _, channel) = setup();
        admin.disabled = true;
        let channel = store.channel(&channel.id).unwrap();
        assert!(!store.can_read(&admin, &channel));
        assert!(!store.can_post(&admin, &channel));
        assert!(!store.can_manage_channel(&admin, &channel), "停用后连管理权也没了");
    }

    #[test]
    fn 访客在公开频道只读() {
        let (store, ws, _, _, guest, _) = setup();
        let public = store
            .create_channel(&ws.id, "公告", ChannelKind::Public, Vec::new())
            .expect("建公开频道");

        assert!(store.can_read(&guest, &public));
        assert!(!store.can_post(&guest, &public), "访客在公开频道只读");
    }

    #[test]
    fn 无人被意外踢出_改动前能读的现在仍能读() {
        // 这条是"并集语义"的回归测试：引入授权前，频道成员能读能发；
        // 引入后必须一模一样。
        let (store, _, admin, _, _, channel) = setup();
        let channel = store.channel(&channel.id).unwrap();
        assert!(store.can_read(&admin, &channel));
        assert!(store.can_post(&admin, &channel));
        assert!(store.can_manage_channel(&admin, &channel));
    }

    #[test]
    fn 授权可以管辖频道设置() {
        let (store, _, _, mut bob, _, channel) = setup();
        bob.role = Role::Member;
        store.update_member(&bob).expect("改角色");
        let channel = store.channel(&channel.id).unwrap();

        assert!(!store.can_manage_channel(&bob, &channel), "普通成员本来管不了");

        store
            .add_channel_grant(
                &channel.id,
                GrantSubject::Member,
                &bob.id,
                ChannelPermission::Manage,
            )
            .expect("授 manage");
        assert!(
            store.can_manage_channel(&bob, &channel),
            "频道负责人不必是管理员"
        );
    }

    #[test]
    fn 撤回授权立即生效() {
        let (store, _, _, bob, _, channel) = setup();
        store
            .add_channel_grant(
                &channel.id,
                GrantSubject::Member,
                &bob.id,
                ChannelPermission::Write,
            )
            .expect("授");
        let channel_now = store.channel(&channel.id).unwrap();
        assert!(store.can_read(&bob, &channel_now));

        store
            .remove_channel_grant(
                &channel.id,
                GrantSubject::Member,
                &bob.id,
                ChannelPermission::Write,
            )
            .expect("撤");
        assert!(!store.can_read(&bob, &store.channel(&channel.id).unwrap()));
    }

    #[test]
    fn 重复授权是幂等的() {
        let (store, _, _, bob, _, channel) = setup();
        for _ in 0..3 {
            store
                .add_channel_grant(
                    &channel.id,
                    GrantSubject::Member,
                    &bob.id,
                    ChannelPermission::Read,
                )
                .expect("授");
        }
        assert_eq!(store.channel_grants(&channel.id).len(), 1);
    }

    #[test]
    fn agent_也能被授权() {
        // Agent 与人类走同一套判定——没有理由为它们单开一条规则
        let (store, ws, _, _, _, channel) = setup();
        let mut agent = Member::new_agent("bot", "机器人", AgentProfile::new(""));
        agent.workspace_id = ws.id.clone();
        store.add_member(&agent).expect("插 agent");

        let channel_ref = store.channel(&channel.id).unwrap();
        assert!(!store.can_read(&agent, &channel_ref));

        store
            .add_channel_grant(
                &channel.id,
                GrantSubject::Member,
                &agent.id,
                ChannelPermission::Write,
            )
            .expect("授");
        assert!(store.can_read(&agent, &store.channel(&channel.id).unwrap()));
    }
    #[test]
    fn 单聊不能被授权旁观_即使库里有残留授权也不放行() {
        let (store, ws, admin, bob, guest, _secret) = setup();
        let (dm, _) = store
            .find_or_create_dm(&ws.id, &admin.id, &bob.id, "dm::Bob")
            .expect("建单聊");
        assert_eq!(dm.kind, ChannelKind::Dm);

        // 正常入口直接拒绝
        let err = store
            .add_channel_grant(
                &dm.id,
                GrantSubject::Member,
                &guest.id,
                ChannelPermission::Read,
            )
            .unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)), "单聊不能授予旁观");
        assert!(store.channel_grants(&dm.id).is_empty());

        // 绕过入口直接写一条历史/脏授权：判定仍然不能放行（读、发、列表都不行）
        store
            .conn()
            .execute(
                "INSERT INTO channel_grants \
                 (channel_id, subject_kind, subject_id, permission, granted_at) \
                 VALUES (?1, 'member', ?2, 'manage', 0)",
                rusqlite::params![dm.id, guest.id],
            )
            .expect("直接插脏授权");
        let dm_now = store.channel(&dm.id).unwrap();
        assert!(
            !store.can_read(&guest, &dm_now),
            "残留授权也不能让第三人读到单聊"
        );
        assert!(!store.can_post(&guest, &dm_now));
        assert!(
            !store
                .visible_channels(&ws.id, &guest.id)
                .iter()
                .any(|c| c.id == dm.id),
            "单聊不应出现在第三人（哪怕有残留授权）的频道列表里"
        );
        // 两位真实参与者不受影响
        assert!(store.can_read(&admin, &dm_now));
        assert!(store.can_read(&bob, &dm_now));
        assert!(store.can_post(&bob, &dm_now));
    }

    #[test]
    fn 单聊不能加第三人() {
        let (store, ws, admin, bob, guest, _secret) = setup();
        let (dm, _) = store
            .find_or_create_dm(&ws.id, &admin.id, &bob.id, "dm::Bob")
            .expect("建单聊");
        let err = store
            .add_channel_members(&dm.id, std::slice::from_ref(&guest.id))
            .unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)));
        let fresh = store.channel(&dm.id).unwrap();
        assert_eq!(fresh.member_ids.len(), 2);
        assert!(!fresh.member_ids.contains(&guest.id));
        assert!(!store.can_read(&guest, &fresh));
    }

    #[test]
    fn 多人私有频道仍按授权规则工作() {
        let (store, ws, admin, bob, guest, _secret) = setup();
        let private = store
            .create_channel(
                &ws.id,
                "多人私有",
                ChannelKind::Private,
                vec![admin.id.clone(), bob.id.clone()],
            )
            .expect("建多人私有频道");
        assert_eq!(private.kind, ChannelKind::Private);
        assert!(store.can_read(&admin, &private));
        assert!(store.can_read(&bob, &private));
        assert!(!store.can_read(&guest, &private));
        // 私有频道仍可授权旁听（只有单聊不行）
        store
            .add_channel_grant(
                &private.id,
                GrantSubject::Member,
                &guest.id,
                ChannelPermission::Read,
            )
            .expect("私有频道授权应成功");
        assert!(store.can_read(&guest, &store.channel(&private.id).unwrap()));
    }

}
