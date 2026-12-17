//! 频道与频道成员关系的读写。
//!
//! 可见性规则只在这里定义一次（[`Store::visible_channels`]），HTTP 与 WS 两侧
//! 都调它——M0 曾把规则散在两处，私有频道一度在前端泄露过。

use std::collections::HashMap;

use rusqlite::{OptionalExtension, Row};

use crate::id::now_millis;
use crate::model::{Channel, ChannelKind};

use super::{Store, StoreError};

const CHANNEL_COLS: &str = "id, workspace_id, name, topic, kind, encrypted, pinned, archived, \
                            created_at, last_message_at, last_seq, team_id, readonly";

/// 两人单聊的查重 SQL：成员**恰好**是给定的两人（顺序无关，所以 a→b 与 b→a
/// 命中同一条）。`find_dm` 与 `find_or_create_dm` 共用，避免两份查询条件漂移。
const FIND_DM_SQL: &str = "SELECT c.id FROM channels c \
     WHERE c.workspace_id = ?1 AND c.kind = 'dm' \
       AND EXISTS (SELECT 1 FROM channel_members m WHERE m.channel_id=c.id AND m.member_id=?2) \
       AND EXISTS (SELECT 1 FROM channel_members m WHERE m.channel_id=c.id AND m.member_id=?3) \
       AND (SELECT COUNT(*) FROM channel_members m WHERE m.channel_id=c.id) = 2 \
     LIMIT 1";

fn map_channel(row: &Row<'_>) -> Result<Channel, StoreError> {
    let kind: String = row.get(4)?;
    Ok(Channel {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        name: row.get(2)?,
        topic: row.get(3)?,
        kind: match kind.as_str() {
            "private" => ChannelKind::Private,
            "dm" => ChannelKind::Dm,
            _ => ChannelKind::Public,
        },
        encrypted: row.get::<_, i64>(5)? != 0,
        member_ids: Vec::new(), // 由 with_members 填充
        pinned: row.get::<_, i64>(6)? != 0,
        archived: row.get::<_, i64>(7)? != 0,
        created_at: row.get(8)?,
        last_message_at: row.get(9)?,
        last_seq: row.get::<_, i64>(10)? as u64,
        team_id: row.get(11)?,
        readonly: row.get::<_, i64>(12)? != 0,
    })
}

impl Store {
    /// 单个频道（含成员列表）。
    pub fn channel(&self, id: &str) -> Option<Channel> {
        let mut channel = self
            .query_one(
                &format!("SELECT {CHANNEL_COLS} FROM channels WHERE id = ?1"),
                [id],
                map_channel,
            )
            .ok()
            .flatten()?;
        channel.member_ids = self.channel_member_ids(id);
        Some(channel)
    }

    pub fn channel_member_ids(&self, channel_id: &str) -> Vec<String> {
        self.query_all(
            "SELECT member_id FROM channel_members WHERE channel_id = ?1 ORDER BY joined_at",
            [channel_id],
            |row| Ok(row.get(0)?),
        )
        .unwrap_or_default()
    }

    /// 给一批频道一次性填好 `member_ids`。
    ///
    /// 逐频道调 `channel_member_ids` 就是 N+1：`visible_channels` 在每次
    /// 频道列表 / 未读汇总 / WS 快照时都会跑，频道多时白付 O(频道数) 条 SQL。
    fn fill_channel_members(&self, channels: &mut [Channel]) {
        if channels.is_empty() {
            return;
        }
        let ids: Vec<&str> = channels.iter().map(|c| c.id.as_str()).collect();
        let ids_json = serde_json::to_string(&ids).unwrap_or_else(|_| "[]".into());
        let rows: Vec<(String, String)> = self
            .query_all(
                "SELECT channel_id, member_id FROM channel_members \
                 WHERE channel_id IN (SELECT value FROM json_each(?1)) \
                 ORDER BY channel_id, joined_at",
                rusqlite::params![ids_json],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap_or_default();
        let mut by_channel: HashMap<String, Vec<String>> = HashMap::new();
        for (channel_id, member_id) in rows {
            by_channel.entry(channel_id).or_default().push(member_id);
        }
        for ch in channels.iter_mut() {
            ch.member_ids = by_channel.remove(&ch.id).unwrap_or_default();
        }
    }

    pub fn is_channel_member(&self, channel_id: &str, member_id: &str) -> bool {
        self.query_one(
            "SELECT 1 FROM channel_members WHERE channel_id = ?1 AND member_id = ?2",
            rusqlite::params![channel_id, member_id],
            |row| Ok(row.get::<_, i64>(0)?),
        )
        .ok()
        .flatten()
        .is_some()
    }

    /// 某成员可见的频道。**这是可见性规则的唯一来源。**
    ///
    /// - public：工作区内全员可见（不要求成员表里有记录，避免"公开频道漏人"）；
    /// - private / dm：必须在 `channel_members` 里；
    /// - archived：对普通读取隐藏（管理接口另有参数）。
    ///
    /// 排序：DM 优先，然后按最近活跃时间倒序——和飞书/Slack 的侧栏一致。
    pub fn visible_channels(&self, workspace_id: &str, member_id: &str) -> Vec<Channel> {
        // **候选集用宽口径**（全部未归档频道），真正的判定交给 `can_read`。
        //
        // 为什么不在 SQL 里做完整判定：授权涉及"成员 → 团队/用户组 → 频道"
        // 三段关系，写成 SQL 会是一坨嵌套 EXISTS，而它必须与 Rust 侧的
        // `check_read` **永远一致**——不一致的方向是泄露。所以这里只筛掉
        // "肯定不可能"的（归档），剩下的逐条走 `check_read_with`。
        //
        // 代价是每个候选频道一次 `check_read_with`（授权表本身在循环外查一次，
        // 逐频道只做内存查表）。频道数量在 IM 里是几十到几百，这个开销是毫秒级。
        let mut list = self
            .query_all(
                &format!(
                    "SELECT {CHANNEL_COLS} FROM channels c WHERE c.workspace_id = ?1 \
                     AND c.archived = 0"
                ),
                [workspace_id],
                map_channel,
            )
            .unwrap_or_default();
        // 一次批量查完成员列表，不逐频道各查一次（之前是 N+1）。
        self.fill_channel_members(&mut list);
        // 归档频道不出现在列表里（SQL 已滤掉 archived=1）。管理员凭 id 仍能直读：
        // `channel_for_read` → `check_read` 的 archived 分支对 manager 放行——
        // 归档该让历史消息"不在侧栏"，而不是"再也读不到"。
        if let Some(member) = self.member(member_id) {
            // 授权表**只查一次**：`can_read` 逐频道各查一遍的话，一次列表
            // 就是 `频道数 × (1 + 团队数 + 用户组数)` 条 SQL。
            let grants = self.granted_channel_ids(&member.id);
            list.retain(|channel| self.check_read_with(&member, channel, Some(&grants)).is_ok());
        } else {
            // 成员不存在：只给公开频道（与原 SQL 的兜底一致）
            list.retain(|channel| channel.kind == ChannelKind::Public);
        }
        list.sort_by(|a, b| {
            let rank = |c: &Channel| usize::from(c.kind != ChannelKind::Dm);
            rank(a)
                .cmp(&rank(b))
                .then(b.last_message_at.cmp(&a.last_message_at))
        });
        list
    }

    /// 工作区内全部频道（管理接口 / 审计用，不做可见性过滤）。
    pub fn all_channels(&self, workspace_id: &str) -> Vec<Channel> {
        let mut list = self
            .query_all(
                &format!(
                    "SELECT {CHANNEL_COLS} FROM channels WHERE workspace_id = ?1 ORDER BY created_at"
                ),
                [workspace_id],
                map_channel,
            )
            .unwrap_or_default();
        self.fill_channel_members(&mut list);
        list
    }

    /// 建频道。公开频道自动纳入工作区全部成员（与 `add_member` 对称）。
    pub fn create_channel(
        &self,
        workspace_id: &str,
        name: &str,
        kind: ChannelKind,
        member_ids: Vec<String>,
    ) -> Result<Channel, StoreError> {
        if self.workspace(workspace_id).is_none() {
            return Err(StoreError::NotFound(format!("工作区 {workspace_id}")));
        }
        // 单聊的成员不变量必须由 store 自己保证：HTTP 层之外的调用（脚本、
        // 测试、未来端点）也不能建出"一个人的单聊"或把同一人写两次。
        // 多人私有频道（Private）不受这条约束——它本来就是为多人建的。
        if kind == ChannelKind::Dm
            && (member_ids.len() != 2 || member_ids[0] == member_ids[1])
        {
            return Err(StoreError::Rejected(
                "单聊必须恰好两位不同的成员".into(),
            ));
        }
        // 单聊统一走原子“查或建”：即使调用方直接调 `create_channel`，同一对
        // 成员（无论顺序）也只会有一条 DM，不会出现两条相同的私聊。
        if kind == ChannelKind::Dm {
            let (channel, _) = self.find_or_create_dm(
                workspace_id,
                &member_ids[0],
                &member_ids[1],
                name,
            )?;
            return Ok(channel);
        }
        // 非 DM 的频道名在工作区内唯一；DM 的名字是"对方显示名"，允许重复
        if kind != ChannelKind::Dm {
            let exists: Option<String> = self
                .query_one(
                    "SELECT id FROM channels WHERE workspace_id = ?1 AND name = ?2 AND kind != 'dm'",
                    rusqlite::params![workspace_id, name],
                    |row| Ok(row.get(0)?),
                )
                .ok()
                .flatten();
            if exists.is_some() {
                return Err(StoreError::Conflict(format!("频道名 {name} 已存在")));
            }
        }
        let mut channel = Channel::new(name, kind, member_ids.clone());
        channel.workspace_id = workspace_id.to_string();
        let auto_all = kind == ChannelKind::Public;
        self.tx(|tx| {
            insert_channel_rows(tx, &channel, &member_ids, workspace_id, auto_all)
        })?;
        channel.member_ids = self.channel_member_ids(&channel.id);
        Ok(channel)
    }

    /// 批量加成员（幂等）。
    ///
    /// 单聊成员固定为两人：第三人不能从这里挤进去（也不允许任何途径把
    /// `kind=dm` 的频道变成三人频道）。HTTP 层已先拒绝，这里是第二道门。
    pub fn add_channel_members(
        &self,
        channel_id: &str,
        member_ids: &[String],
    ) -> Result<usize, StoreError> {
        if self.channel_is_dm(channel_id) {
            return Err(StoreError::Rejected("单聊不能添加成员".into()));
        }
        let now = now_millis();
        self.tx(|tx| {
            let mut added = 0;
            for member_id in member_ids {
                added += tx.execute(
                    "INSERT OR IGNORE INTO channel_members (channel_id, member_id, joined_at) \
                     VALUES (?1, ?2, ?3)",
                    rusqlite::params![channel_id, member_id, now],
                )?;
            }
            Ok(added)
        })
    }

    pub fn remove_channel_member(
        &self,
        channel_id: &str,
        member_id: &str,
    ) -> Result<bool, StoreError> {
        if self.channel_is_dm(channel_id) {
            return Err(StoreError::Rejected(
                "单聊成员固定为两位，不能移除".into(),
            ));
        }
        let conn = self.conn();
        let changed = conn.execute(
            "DELETE FROM channel_members WHERE channel_id = ?1 AND member_id = ?2",
            rusqlite::params![channel_id, member_id],
        )?;
        Ok(changed > 0)
    }

    /// 更新频道元信息（名称 / 主题 / 置顶 / 归档 / 加密标记）。
    pub fn update_channel(&self, channel: &Channel) -> Result<(), StoreError> {
        let conn = self.conn();
        let changed = conn.execute(
            "UPDATE channels SET name=?2, topic=?3, pinned=?4, archived=?5, encrypted=?6, \
             team_id=?7, readonly=?8 WHERE id=?1",
            rusqlite::params![
                channel.id,
                channel.name,
                channel.topic,
                channel.pinned as i64,
                channel.archived as i64,
                channel.encrypted as i64,
                channel.team_id,
                channel.readonly as i64,
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("频道 {}", channel.id)));
        }
        Ok(())
    }

    /// 把团队成员一次性加进频道，返回**新加入**的成员 id。
    ///
    /// 这是频道与团队之间唯一的写联动，而且是**用户手动触发的一次性动作**，
    /// 不是同步机制——之后两边各自演化（理由见 `model::Channel::team_id`）。
    ///
    /// 只加不删：已经手工加进频道的非团队成员不会被踢走。反向操作（按团队
    /// 清理频道成员）留给人自己决定——"顺手帮你删人"是权限事故的高发形式。
    pub fn sync_team_into_channel(
        &self,
        channel_id: &str,
        team_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        if self.channel_is_dm(channel_id) {
            return Err(StoreError::Rejected("单聊不能按团队同步成员".into()));
        }
        let existing: std::collections::HashSet<String> =
            self.channel_member_ids(channel_id).into_iter().collect();
        let mut added = Vec::new();
        let now = now_millis();
        for member_id in self.team_member_ids(team_id) {
            if existing.contains(&member_id) {
                continue;
            }
            self.conn().execute(
                "INSERT OR IGNORE INTO channel_members (channel_id, member_id, joined_at) \
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![channel_id, member_id, now],
            ).map(|_| ())?;
            added.push(member_id);
        }
        Ok(added)
    }

    /// 删除频道及其成员关系、读游标、密钥。
    ///
    /// 消息保留（`channel_id` 悬空但不参与任何查询）——比级联删掉整段历史安全：
    /// 误删频道后仍能从备份里按 id 捞回来。
    pub fn delete_channel(&self, channel_id: &str) -> Result<bool, StoreError> {
        self.tx(|tx| {
            tx.execute("DELETE FROM channel_members WHERE channel_id = ?1", [channel_id])?;
            tx.execute("DELETE FROM read_cursors WHERE channel_id = ?1", [channel_id])?;
            tx.execute("DELETE FROM channel_keys WHERE channel_id = ?1", [channel_id])?;
            let changed = tx.execute("DELETE FROM channels WHERE id = ?1", [channel_id])?;
            Ok(changed > 0)
        })
    }

    /// 该频道是否为单聊（写路径上的不变量守卫共用）。
    pub(super) fn channel_is_dm(&self, channel_id: &str) -> bool {
        self.query_one(
            "SELECT kind FROM channels WHERE id = ?1",
            [channel_id],
            |row| Ok(row.get::<_, String>(0)?),
        )
        .ok()
        .flatten()
        .map(|kind| kind == "dm")
        .unwrap_or(false)
    }

    /// 两人是否已有 DM 频道（单聊去重）。
    pub fn find_dm(&self, workspace_id: &str, a: &str, b: &str) -> Option<Channel> {
        let id: Option<String> = self
            .query_one(
                FIND_DM_SQL,
                rusqlite::params![workspace_id, a, b],
                |row| Ok(row.get(0)?),
            )
            .ok()
            .flatten();
        id.and_then(|id| self.channel(&id))
    }

    /// 原子地“查或建”两人的单聊，返回 `(频道, 是否本次新建)`。
    ///
    /// 为什么不能沿用 `find_dm` + `create_channel` 两步：A→B 与 B→A 并发
    /// 发起时，两边都可能先查到"没有"（两次查询之间没有锁），随后各建一条
    /// DM——同一个聊天在侧栏出现两次。这里把查重与写入放进**同一个事务**，
    /// 而 `Store` 的连接由 `Mutex<Connection>` 串行化，所以无论请求方向、
    /// 无论并发多少，最多只会有第一条被创建，其余全部复用它的 id。
    ///
    /// 数据库层没有给"两人 DM"加唯一索引（DM 的成员在关联表里，唯一约束
    /// 表达不了），因此不变量靠这一处入口保证；`create_channel` 对 DM 也
    /// 会转到本方法，避免出现另一条绕过查重的写路径。
    pub fn find_or_create_dm(
        &self,
        workspace_id: &str,
        a: &str,
        b: &str,
        name: &str,
    ) -> Result<(Channel, bool), StoreError> {
        if a.is_empty() || b.is_empty() || a == b {
            return Err(StoreError::Rejected(
                "单聊必须恰好两位不同的成员".into(),
            ));
        }
        if self.workspace(workspace_id).is_none() {
            return Err(StoreError::NotFound(format!("工作区 {workspace_id}")));
        }
        let (id, created) = self.tx(|tx| {
            let existing: Option<String> = tx
                .query_row(
                    FIND_DM_SQL,
                    rusqlite::params![workspace_id, a, b],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(id) = existing {
                return Ok((id, false));
            }
            let mut channel =
                Channel::new(name, ChannelKind::Dm, vec![a.to_string(), b.to_string()]);
            channel.workspace_id = workspace_id.to_string();
            let members = channel.member_ids.clone();
            insert_channel_rows(tx, &channel, &members, workspace_id, false)?;
            Ok((channel.id, true))
        })?;
        let channel = self
            .channel(&id)
            .ok_or_else(|| StoreError::NotFound(format!("频道 {id}")))?;
        Ok((channel, created))
    }
}

/// 在事务里写一条频道 + 成员关系。`create_channel` 与 `find_or_create_dm`
/// 共用，字段列表只写一遍（漏一列就会在老库上直接失败，之前踩过两次）。
fn insert_channel_rows(
    tx: &rusqlite::Transaction<'_>,
    channel: &Channel,
    member_ids: &[String],
    workspace_id: &str,
    auto_all: bool,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO channels (id, workspace_id, name, topic, kind, encrypted, pinned, \
         archived, created_at, last_message_at, last_seq, team_id, readonly) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        rusqlite::params![
            channel.id,
            channel.workspace_id,
            channel.name,
            channel.topic,
            kind_str(channel.kind),
            channel.encrypted as i64,
            channel.pinned as i64,
            channel.archived as i64,
            channel.created_at,
            channel.last_message_at,
            channel.last_seq as i64,
            channel.team_id,
            channel.readonly as i64,
        ],
    )?;
    let now = now_millis();
    for member_id in member_ids {
        tx.execute(
            "INSERT OR IGNORE INTO channel_members (channel_id, member_id, joined_at) \
             VALUES (?1, ?2, ?3)",
            rusqlite::params![channel.id, member_id, now],
        )?;
    }
    if auto_all {
        tx.execute(
            "INSERT OR IGNORE INTO channel_members (channel_id, member_id, joined_at) \
             SELECT ?1, id, ?2 FROM members WHERE workspace_id = ?3",
            rusqlite::params![channel.id, now, workspace_id],
        )?;
    }
    Ok(())
}

pub(crate) fn kind_str(kind: ChannelKind) -> &'static str {
    match kind {
        ChannelKind::Public => "public",
        ChannelKind::Private => "private",
        ChannelKind::Dm => "dm",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Member, Role, Workspace};

    fn setup() -> (Store, Workspace, Member, Member, Member, Member) {
        let store = Store::in_memory();
        let mut owner = Member::new_human("owner", "所有者").with_role(Role::Owner);
        let ws = store.create_workspace("测试工作区", &owner.id).expect("建工作区");
        owner.workspace_id = ws.id.clone();
        store.add_member(&owner).expect("插 owner");
        let mut a = Member::new_human("alice", "Alice");
        a.workspace_id = ws.id.clone();
        store.add_member(&a).expect("插 alice");
        let mut b = Member::new_human("bob", "Bob");
        b.workspace_id = ws.id.clone();
        store.add_member(&b).expect("插 bob");
        let mut c = Member::new_human("carol", "Carol");
        c.workspace_id = ws.id.clone();
        store.add_member(&c).expect("插 carol");
        (store, ws, owner, a, b, c)
    }

    #[test]
    fn 单聊必须恰好两位不同成员() {
        let (store, ws, _owner, a, b, _c) = setup();
        // 一个人 / 自己跟自己 / 同一人重复都不合法
        assert!(store
            .create_channel(&ws.id, "dm", ChannelKind::Dm, vec![a.id.clone()])
            .is_err());
        assert!(store
            .create_channel(
                &ws.id,
                "dm",
                ChannelKind::Dm,
                vec![a.id.clone(), a.id.clone()]
            )
            .is_err());
        let dm = store
            .find_or_create_dm(&ws.id, &a.id, &b.id, "dm::Bob")
            .expect("建单聊");
        assert!(dm.1);
        assert_eq!(dm.0.kind, ChannelKind::Dm);
        assert_eq!(dm.0.member_ids.len(), 2);
        assert!(dm.0.member_ids.contains(&a.id));
        assert!(dm.0.member_ids.contains(&b.id));

        assert!(store
            .find_or_create_dm(&ws.id, &a.id, &a.id, "dm::self")
            .is_err());
    }

    #[test]
    fn 双向单聊复用同一条() {
        let (store, ws, _owner, a, b, _c) = setup();
        let (ab, created) = store
            .find_or_create_dm(&ws.id, &a.id, &b.id, "dm::Bob")
            .expect("A→B");
        assert!(created);
        // 反方向（B→A）必须命中同一条
        let (ba, created_again) = store
            .find_or_create_dm(&ws.id, &b.id, &a.id, "dm::Alice")
            .expect("B→A");
        assert!(!created_again, "复用已有单聊，不应新建");
        assert_eq!(ab.id, ba.id);
        let dms = store
            .all_channels(&ws.id)
            .into_iter()
            .filter(|c| c.kind == ChannelKind::Dm)
            .count();
        assert_eq!(dms, 1, "工作区内同一对成员只能有一条单聊");
    }

    #[test]
    fn 并发发起单聊只产生一条() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let (store, ws, _owner, a, b, _c) = setup();
        let store = Arc::new(store);
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for (from, to, name) in [
            (a.id.clone(), b.id.clone(), "dm::Bob"),
            (b.id.clone(), a.id.clone(), "dm::Alice"),
        ] {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            let ws_id = ws.id.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                store
                    .find_or_create_dm(&ws_id, &from, &to, name)
                    .expect("并发查或建")
            }));
        }
        let results: Vec<(Channel, bool)> =
            handles.into_iter().map(|h| h.join().expect("线程")).collect();
        assert_eq!(results[0].0.id, results[1].0.id, "双向并发必须复用同一 id");
        assert_eq!(
            results.iter().filter(|(_, created)| *created).count(),
            1,
            "只有一方真正创建，另一方复用"
        );
        let dms = store
            .all_channels(&ws.id)
            .into_iter()
            .filter(|c| c.kind == ChannelKind::Dm)
            .count();
        assert_eq!(dms, 1);
    }

    #[test]
    fn 单聊不能加人_不能移除_不能同步团队() {
        let (store, ws, _owner, a, b, c) = setup();
        let (dm, _) = store
            .find_or_create_dm(&ws.id, &a.id, &b.id, "dm::Bob")
            .expect("建单聊");

        let err = store
            .add_channel_members(&dm.id, std::slice::from_ref(&c.id))
            .unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)), "单聊不能加第三人");
        assert_eq!(store.channel(&dm.id).unwrap().member_ids.len(), 2);

        let err = store.remove_channel_member(&dm.id, &a.id).unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)), "单聊成员固定两位");
        assert_eq!(store.channel(&dm.id).unwrap().member_ids.len(), 2);

        let err = store.sync_team_into_channel(&dm.id, "team_x").unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)), "单聊不能按团队同步");
        assert_eq!(store.channel(&dm.id).unwrap().member_ids.len(), 2);
    }

    #[test]
    fn 多人私有频道仍可创建且恰好成员可见() {
        let (store, ws, _owner, a, b, c) = setup();
        let private = store
            .create_channel(
                &ws.id,
                "项目组",
                ChannelKind::Private,
                vec![a.id.clone(), b.id.clone(), c.id.clone()],
            )
            .expect("普通成员可建多人私有频道");
        assert_eq!(private.kind, ChannelKind::Private);
        assert_eq!(private.member_ids.len(), 3);
        assert!(store.can_read(&a, &private));
        assert!(store.can_post(&b, &private));
        assert!(store.can_read(&c, &private));
        // 不在成员表里的 owner（非成员）看不到私有频道
        let (store2, ws2, owner2, _a2, _b2, _c2) = setup();
        let p2 = store2
            .create_channel(
                &ws2.id,
                "小圈子",
                ChannelKind::Private,
                vec![_a2.id.clone(), _b2.id.clone()],
            )
            .expect("建私有频道");
        assert!(!store2.can_read(&owner2, &p2), "私有频道不因角色是 owner 就可见");
        // 同一套 setup 里的另一个频道不受影响
        assert!(store.all_channels(&ws.id).iter().any(|x| x.id == private.id));
    }
}
