//! 用户组的读写：跨部门的扁平集合。
//!
//! # 与 `teams.rs` 的分工
//!
//! 那两个模块几乎不能共用实现，因为不变量完全不同：
//!
//! | | 团队 | 用户组 |
//! |---|---|---|
//! | 层级 | 有（成环检测、级联删除、同级重名） | **无** |
//! | 名称唯一性 | 同级唯一（跨层可重） | **全组织唯一**（没有层级就没有"同级"） |
//! | 删除 | 级联子树 | 只删自己 |
//! | 成员关系 | 多对多 + 负责人 | 纯多对多 |
//!
//! 硬凑成一个"带可选 parent 的组"会让团队那一侧的不变量全变成 `if parent
//! .is_some()` 分支，而用户组那一侧永远走不到那些分支——两边都变难读。
//!
//! # 一条不变量
//!
//! **名称在全组织唯一。** 用户组没有层级，重名就真的无法指认了（团队还能靠
//! "研发中心下的后端组"区分，用户组没有这个上下文）。

use rusqlite::Row;

use crate::id::now_millis;
use crate::model::UserGroup;

use super::{Store, StoreError};

const GROUP_COLS: &str = "id, workspace_id, name, description, created_at";

fn map_group(row: &Row<'_>) -> Result<UserGroup, StoreError> {
    Ok(UserGroup {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        name: row.get(2)?,
        description: row.get(3)?,
        created_at: row.get(4)?,
    })
}

/// 用户组 + 成员数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMemberCount {
    pub group_id: String,
    pub members: usize,
}

impl Store {
    // ───────────────── 读 ─────────────────

    pub fn groups_of(&self, workspace_id: &str) -> Vec<UserGroup> {
        self.query_all(
            &format!(
                "SELECT {GROUP_COLS} FROM groups WHERE workspace_id = ?1 ORDER BY created_at ASC"
            ),
            [workspace_id],
            map_group,
        )
        .unwrap_or_default()
    }

    pub fn group(&self, id: &str) -> Option<UserGroup> {
        self.query_one(
            &format!("SELECT {GROUP_COLS} FROM groups WHERE id = ?1"),
            [id],
            map_group,
        )
        .ok()
        .flatten()
    }

    pub fn group_member_ids(&self, group_id: &str) -> Vec<String> {
        self.query_all(
            "SELECT member_id FROM group_members WHERE group_id = ?1 ORDER BY created_at ASC",
            [group_id],
            |row| Ok(row.get(0)?),
        )
        .unwrap_or_default()
    }

    /// 某成员所在的全部用户组。
    pub fn groups_of_member(&self, member_id: &str) -> Vec<String> {
        self.query_all(
            "SELECT group_id FROM group_members WHERE member_id = ?1 ORDER BY created_at ASC",
            [member_id],
            |row| Ok(row.get(0)?),
        )
        .unwrap_or_default()
    }

    /// 整个组织的用户组 → 成员数（一次查完，避免面板 N+1）。
    pub fn group_member_counts(&self, workspace_id: &str) -> Vec<GroupMemberCount> {
        self.query_all(
            "SELECT g.id, COUNT(gm.member_id) FROM groups g \
             LEFT JOIN group_members gm ON gm.group_id = g.id \
             WHERE g.workspace_id = ?1 GROUP BY g.id",
            [workspace_id],
            |row| {
                Ok(GroupMemberCount {
                    group_id: row.get(0)?,
                    members: row.get::<_, i64>(1)? as usize,
                })
            },
        )
        .unwrap_or_default()
    }

    // ───────────────── 写 ─────────────────

    pub fn create_group(
        &self,
        workspace_id: &str,
        name: &str,
    ) -> Result<UserGroup, StoreError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(StoreError::Rejected("用户组名不能为空".into()));
        }
        self.ensure_unique_group_name(workspace_id, name, None)?;

        let group = UserGroup::new(workspace_id, name);
        self.conn()
            .execute(
                "INSERT INTO groups (id, workspace_id, name, description, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    group.id,
                    group.workspace_id,
                    group.name,
                    group.description,
                    group.created_at
                ],
            )
            .map(|_| ())?;
        Ok(group)
    }

    /// 改用户组：名字 / 描述。`None` = 不改。
    pub fn update_group(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
    ) -> Result<UserGroup, StoreError> {
        let mut group = self
            .group(id)
            .ok_or_else(|| StoreError::NotFound(format!("用户组 {id} 不存在")))?;

        if let Some(name) = name {
            let name = name.trim();
            if name.is_empty() {
                return Err(StoreError::Rejected("用户组名不能为空".into()));
            }
            self.ensure_unique_group_name(&group.workspace_id, name, Some(&group.id))?;
            group.name = name.to_string();
        }
        if let Some(description) = description {
            group.description = description.to_string();
        }

        self.conn()
            .execute(
                "UPDATE groups SET name = ?2, description = ?3 WHERE id = ?1",
                rusqlite::params![group.id, group.name, group.description],
            )
            .map(|_| ())?;
        Ok(group)
    }

    /// 删用户组（只删自己，没有级联）。成员不受影响。
    pub fn delete_group(&self, id: &str) -> Result<(), StoreError> {
        let group = self
            .group(id)
            .ok_or_else(|| StoreError::NotFound(format!("用户组 {id} 不存在")))?;
        self.conn()
            .execute("DELETE FROM group_members WHERE group_id = ?1", [group.id.as_str()])
            .map(|_| ())?;
        self.conn()
            .execute("DELETE FROM groups WHERE id = ?1", [group.id.as_str()])
            .map(|_| ())?;
        Ok(())
    }

    /// 加成员（幂等）。
    pub fn add_group_member(&self, group_id: &str, member_id: &str) -> Result<(), StoreError> {
        let group = self
            .group(group_id)
            .ok_or_else(|| StoreError::NotFound(format!("用户组 {group_id} 不存在")))?;
        let member = self
            .member(member_id)
            .ok_or_else(|| StoreError::NotFound(format!("成员 {member_id} 不存在")))?;
        if member.workspace_id != group.workspace_id {
            return Err(StoreError::Rejected("成员不属于本组织".into()));
        }
        self.conn()
            .execute(
                "INSERT OR IGNORE INTO group_members (group_id, member_id, created_at) \
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![group_id, member_id, now_millis()],
            )
            .map(|_| ())?;
        Ok(())
    }

    /// 移成员（幂等）。
    pub fn remove_group_member(
        &self,
        group_id: &str,
        member_id: &str,
    ) -> Result<(), StoreError> {
        self.conn()
            .execute(
                "DELETE FROM group_members WHERE group_id = ?1 AND member_id = ?2",
                rusqlite::params![group_id, member_id],
            )
            .map(|_| ())?;
        Ok(())
    }

    // ───────────────── 内部 ─────────────────

    fn ensure_unique_group_name(
        &self,
        workspace_id: &str,
        name: &str,
        exclude: Option<&str>,
    ) -> Result<(), StoreError> {
        let existing: Option<String> = self.query_one(
            "SELECT id FROM groups WHERE workspace_id = ?1 AND name = ?2",
            rusqlite::params![workspace_id, name],
            |row| Ok(row.get(0)?),
        )?;
        match existing {
            Some(id) if Some(id.as_str()) == exclude => Ok(()),
            Some(_) => Err(StoreError::Conflict(format!(
                "已经有一个叫「{name}」的用户组"
            ))),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Member, Role, Workspace};

    fn setup() -> (Store, String, String) {
        let store = Store::in_memory();
        let mut owner = Member::new_human("admin", "管理员");
        let workspace: Workspace = store.create_workspace("测试组织", &owner.id).expect("建组织");
        owner.workspace_id = workspace.id.clone();
        owner.role = Role::Owner;
        store.add_member(&owner).expect("插成员");
        (store, workspace.id, owner.id)
    }

    #[test]
    fn 建组与列组() {
        let (store, ws, _) = setup();
        let a = store.create_group(&ws, "值班组").expect("a");
        let b = store.create_group(&ws, "决策组").expect("b");
        let names: Vec<String> = store.groups_of(&ws).into_iter().map(|g| g.name).collect();
        assert_eq!(names, vec![a.name, b.name]);
    }

    #[test]
    fn 全组织不重名() {
        let (store, ws, _) = setup();
        let group = store.create_group(&ws, "值班组").expect("建");
        // 与团队不同：用户组没有层级，所以任何重名都是冲突
        let err = store.create_group(&ws, "值班组").unwrap_err();
        assert!(matches!(err, StoreError::Conflict(_)), "{err:?}");
        // 改成自己的原名不算冲突
        store.update_group(&group.id, Some("值班组"), None).expect("改名到原名");
    }

    #[test]
    fn 成员多组归属且删组不动人() {
        let (store, ws, owner) = setup();
        let oncall = store.create_group(&ws, "值班组").expect("值班");
        let core = store.create_group(&ws, "核心组").expect("核心");

        store.add_group_member(&oncall.id, &owner).expect("加1");
        store.add_group_member(&core.id, &owner).expect("加2");
        store.add_group_member(&oncall.id, &owner).expect("重复加");

        assert_eq!(store.group_member_ids(&oncall.id), vec![owner.clone()], "幂等");
        let mut mine = store.groups_of_member(&owner);
        mine.sort();
        let mut expected = vec![oncall.id.clone(), core.id.clone()];
        expected.sort();
        assert_eq!(mine, expected);

        let counts = store.group_member_counts(&ws);
        assert_eq!(
            counts.iter().find(|c| c.group_id == oncall.id).map(|c| c.members),
            Some(1)
        );

        store.delete_group(&oncall.id).expect("删组");
        assert!(store.member(&owner).is_some(), "删组不能删人");
        assert_eq!(store.groups_of_member(&owner), vec![core.id]);
    }

    #[test]
    fn 跨组织拒绝() {
        let (store, ws, _) = setup();
        let mut outsider = Member::new_human("eve", "外部");
        let other = store.create_workspace("另一家", &outsider.id).expect("建");
        outsider.workspace_id = other.id.clone();
        store.add_member(&outsider).expect("插");

        let ours = store.create_group(&ws, "我们的").expect("建");
        let err = store.add_group_member(&ours.id, &outsider.id).unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)), "{err:?}");
    }

    #[test]
    fn 空名拒绝() {
        let (store, ws, _) = setup();
        assert!(store.create_group(&ws, "   ").is_err());
    }
}
