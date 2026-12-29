//! 团队的读写：树形结构、成员多归属、负责人。
//!
//! # 三条不变量（都在这里守，不指望调用方）
//!
//! **一、不能成环。** `parent_id` 是自引用外键，SQLite 拦不住"A 的父是 B、
//! B 的父是 A"。成了环之后任何一次递归（列子树、判祖先、渲染面板）都会
//! 无限循环——而 SQLite 不会报错，只会让调用方卡死。所以 `update_team` 在
//! 改 `parent_id` 时先走一遍祖先链。
//!
//! **二、不能跨组织。** 父团队、负责人、被加进团队的成员，都必须与团队同属
//! 一个 `workspace_id`。外键只保证"这个 id 存在"，不保证"属于这家公司"——
//! 而跨组织的团队引用等于把两个租户的组织结构缝在一起。
//!
//! **三、同级不重名。** 飞书允许不同部门同名（不同上级下重名很正常），但在
//! 同一层里重名会让人无法在界面上指认"你说的是哪个研发组"。所以约束是
//! `(workspace_id, parent_id, name)` 唯一，由代码显式检查（不用 UNIQUE 索引：
//! NULL 的 parent 在 SQLite 里互不相等，顶层团队的重名会漏过去）。
//!
//! # 删除是级联的
//!
//! 删一个团队会删掉它整棵子树（与飞书一致）。**成员本身不删**，只删关联。
//! 返回被删的团队数，让调用方能如实告诉用户"连带删了 3 个子团队"。

use std::collections::HashSet;

use rusqlite::Row;

use crate::id::now_millis;
use crate::model::Team;

use super::{Store, StoreError};

/// 团队行 + 成员数。
///
/// 成员数单独查一次而不是存在 `teams` 表里：它随成员的进出变化，存进去就是
/// 第二个真值，迟早与 `team_members` 对不上。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberCount {
    pub team_id: String,
    /// **直接**成员数（不含子团队的成员）。飞书的部门人数默认也是"本部门"。
    pub direct: usize,
}

const TEAM_COLS: &str =
    "id, workspace_id, parent_id, name, description, lead_id, avatar, position, created_at";

fn map_team(row: &Row<'_>) -> Result<Team, StoreError> {
    Ok(Team {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        parent_id: row.get(2)?,
        name: row.get(3)?,
        description: row.get(4)?,
        lead_id: row.get(5)?,
        avatar: row.get(6)?,
        position: row.get::<_, i64>(7)? as i32,
        created_at: row.get(8)?,
    })
}

impl Store {
    // ───────────────── 读 ─────────────────

    /// 组织里全部团队（扁平，按 `position` 再按 `created_at` 排）。
    ///
    /// 返回扁平而不是嵌套：客户端渲染树时本来就要按 `parent_id` 建映射，
    /// 服务端再嵌一层只是把同样的工作做两遍，还让"只取某个子树"变难。
    pub fn teams_of(&self, workspace_id: &str) -> Vec<Team> {
        self.query_all(
            &format!(
                "SELECT {TEAM_COLS} FROM teams WHERE workspace_id = ?1 \
                 ORDER BY position ASC, created_at ASC"
            ),
            [workspace_id],
            map_team,
        )
        .unwrap_or_default()
    }

    pub fn team(&self, id: &str) -> Option<Team> {
        self.query_one(
            &format!("SELECT {TEAM_COLS} FROM teams WHERE id = ?1"),
            [id],
            map_team,
        )
        .ok()
        .flatten()
    }

    /// 某团队的直接成员 id（不含子团队）。
    pub fn team_member_ids(&self, team_id: &str) -> Vec<String> {
        self.query_all(
            "SELECT member_id FROM team_members WHERE team_id = ?1 ORDER BY created_at ASC",
            [team_id],
            |row| Ok(row.get(0)?),
        )
        .unwrap_or_default()
    }

    /// 某成员所属的团队 id（多归属）。
    pub fn teams_of_member(&self, member_id: &str) -> Vec<String> {
        self.query_all(
            "SELECT team_id FROM team_members WHERE member_id = ?1 ORDER BY created_at ASC",
            [member_id],
            |row| Ok(row.get(0)?),
        )
        .unwrap_or_default()
    }

    /// 整个组织的团队 → 直接成员数。
    ///
    /// 一次查完而不是逐个 `team_member_ids().len()`：面板一次要显示全部团队，
    /// N+1 次查询在团队多的时候会明显拖慢首屏。
    pub fn team_member_counts(&self, workspace_id: &str) -> Vec<MemberCount> {
        self.query_all(
            "SELECT t.id, COUNT(tm.member_id) FROM teams t \
             LEFT JOIN team_members tm ON tm.team_id = t.id \
             WHERE t.workspace_id = ?1 GROUP BY t.id",
            [workspace_id],
            |row| {
                Ok(MemberCount {
                    team_id: row.get(0)?,
                    direct: row.get::<_, i64>(1)? as usize,
                })
            },
        )
        .unwrap_or_default()
    }

    /// `team` 的全部后代 id（不含自己）。
    ///
    /// 用迭代而不是递归：树的深度由用户决定，递归写法的栈深度就成了攻击面。
    pub fn team_descendants(&self, team_id: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut frontier: Vec<String> = vec![team_id.to_string()];
        while let Some(current) = frontier.pop() {
            let children: Vec<String> = self
                .query_all(
                    "SELECT id FROM teams WHERE parent_id = ?1",
                    [current.as_str()],
                    |row| Ok(row.get(0)?),
                )
                .unwrap_or_default();
            for child in children {
                // `seen` 是防御性的：万一库里已经存在环（手工改库 / 老版本写入），
                // 这里会停下来而不是无限展开。
                if seen.insert(child.clone()) {
                    out.push(child.clone());
                    frontier.push(child);
                }
            }
        }
        out
    }

    /// `team_id` 是不是 `candidate_parent` 的祖先（含自己），用于成环检测。
    fn is_ancestor_or_self(&self, candidate_parent: &str, team_id: &str) -> bool {
        if candidate_parent == team_id {
            return true;
        }
        let mut cursor = Some(candidate_parent.to_string());
        let mut guard = 0usize;
        while let Some(current) = cursor {
            if current == team_id {
                return true;
            }
            guard += 1;
            if guard > 10_000 {
                // 库里已经有环：与其死循环，不如当作"是祖先"拒绝这次修改
                return true;
            }
            cursor = self.team(&current).and_then(|team| team.parent_id);
        }
        false
    }

    // ───────────────── 写 ─────────────────

    /// 建团队。`parent_id` 必须存在且同组织。
    pub fn create_team(
        &self,
        workspace_id: &str,
        name: &str,
        parent_id: Option<&str>,
    ) -> Result<Team, StoreError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(StoreError::Rejected("团队名不能为空".into()));
        }
        if let Some(parent) = parent_id {
            let parent = self
                .team(parent)
                .ok_or_else(|| StoreError::NotFound(format!("上级团队 {parent} 不存在")))?;
            if parent.workspace_id != workspace_id {
                return Err(StoreError::Rejected("上级团队不属于本组织".into()));
            }
        }
        self.ensure_unique_name(workspace_id, parent_id, name, None)?;

        let mut team = Team::new(workspace_id, name, parent_id.map(str::to_string));
        // 同级排序：追加到末尾（同级现有最大值 + 1）。这样新建的团队总在
        // 兄弟的最后，不会因为默认 0 而插到最前面打乱既有顺序。
        team.position = self.next_position(workspace_id, parent_id)?;
        self.conn().execute(
            "INSERT INTO teams (id, workspace_id, parent_id, name, description, lead_id, position, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                team.id,
                team.workspace_id,
                team.parent_id,
                team.name,
                team.description,
                team.lead_id,
                team.position,
                team.created_at
            ],
        )?;
        Ok(team)
    }

    /// 改团队：名字 / 描述 / 负责人 / 上级。
    ///
    /// 每个字段都是 `Option<Option<T>>` 之外的形状：用 `TeamPatch` 表达"改"
    /// 与"不改"的区别，避免 `null` 同时被解释成"清空"和"没提供"。
    pub fn update_team(&self, patch: TeamPatch<'_>) -> Result<Team, StoreError> {
        let mut team = self
            .team(patch.id)
            .ok_or_else(|| StoreError::NotFound(format!("团队 {} 不存在", patch.id)))?;

        if let Some(name) = patch.name {
            let name = name.trim();
            if name.is_empty() {
                return Err(StoreError::Rejected("团队名不能为空".into()));
            }
            self.ensure_unique_name(&team.workspace_id, team.parent_id.as_deref(), name, Some(&team.id))?;
            team.name = name.to_string();
        }
        if let Some(description) = patch.description {
            team.description = description.to_string();
        }
        if let Some(avatar) = patch.avatar {
            // 空串 / 全空白 = 清掉头像（与 `Member.avatar` 的 PATCH 约定一致）
            team.avatar = if avatar.trim().is_empty() {
                None
            } else {
                Some(avatar.to_string())
            };
        }
        if let Some(lead) = patch.lead {
            if let Some(lead_id) = lead {
                let member = self
                    .member(lead_id)
                    .ok_or_else(|| StoreError::NotFound(format!("成员 {lead_id} 不存在")))?;
                if member.workspace_id != team.workspace_id {
                    return Err(StoreError::Rejected("负责人不属于本组织".into()));
                }
            }
            team.lead_id = lead.map(str::to_string);
        }
        if let Some(parent) = patch.parent {
            // `Some(None)` = 移到顶层
            if let Some(parent_id) = parent {
                let parent_team = self
                    .team(parent_id)
                    .ok_or_else(|| StoreError::NotFound(format!("上级团队 {parent_id} 不存在")))?;
                if parent_team.workspace_id != team.workspace_id {
                    return Err(StoreError::Rejected("上级团队不属于本组织".into()));
                }
                // 成环检测：新上级不能是自己或自己的后代
                if self.is_ancestor_or_self(parent_id, &team.id) {
                    return Err(StoreError::Rejected(
                        "不能把团队移动到它自己或它的子团队下面".into(),
                    ));
                }
            }
            // 改名到新层级后可能与本层重名
            self.ensure_unique_name(
                &team.workspace_id,
                parent,
                &team.name,
                Some(&team.id),
            )?;
            team.parent_id = parent.map(str::to_string);
        }

        self.conn().execute(
            "UPDATE teams SET parent_id = ?2, name = ?3, description = ?4, lead_id = ?5, \
             avatar = ?6, position = ?7 WHERE id = ?1",
            rusqlite::params![
                team.id,
                team.parent_id,
                team.name,
                team.description,
                team.lead_id,
                team.avatar,
                team.position
            ],
        ).map(|_| ())?;
        Ok(team)
    }

    /// 删团队（级联删子团队），返回删掉的团队数。
    ///
    /// 成员不删，只删关联——"解散部门"和"开除员工"是两件事。
    pub fn delete_team(&self, id: &str) -> Result<usize, StoreError> {
        let team = self
            .team(id)
            .ok_or_else(|| StoreError::NotFound(format!("团队 {id} 不存在")))?;
        // `team_descendants` 是广度优先（父在前），删除必须反过来——子先父后。
        // 否则 `parent_id` 的外键会挡住：删 B 时 C 还引用着它。
        let mut victims = self.team_descendants(&team.id);
        victims.reverse();
        victims.push(team.id.clone());

        for victim in &victims {
            // 文档空间跟着团队一起消失（否则会留下指向已删团队的孤儿文档）
            self.conn()
                .execute("DELETE FROM team_docs WHERE team_id = ?1", [victim.as_str()])
                .map(|_| ())?;
            self.conn()
                .execute("DELETE FROM team_members WHERE team_id = ?1", [victim.as_str()])
                .map(|_| ())?;
            self.conn()
                .execute("DELETE FROM teams WHERE id = ?1", [victim.as_str()])
                .map(|_| ())?;
        }
        // 负责人指向被删团队的成员不需要清理：`lead_id` 只是成员引用，
        // 团队本身都没了，那条引用自然跟着行一起消失。
        Ok(victims.len())
    }

    /// 把成员加进团队（幂等：已在里面时视为成功，不重复插）。
    pub fn add_team_member(&self, team_id: &str, member_id: &str) -> Result<(), StoreError> {
        let team = self
            .team(team_id)
            .ok_or_else(|| StoreError::NotFound(format!("团队 {team_id} 不存在")))?;
        let member = self
            .member(member_id)
            .ok_or_else(|| StoreError::NotFound(format!("成员 {member_id} 不存在")))?;
        if member.workspace_id != team.workspace_id {
            return Err(StoreError::Rejected("成员不属于本组织".into()));
        }
        self.conn().execute(
            "INSERT OR IGNORE INTO team_members (team_id, member_id, created_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![team_id, member_id, now_millis()],
        )
        .map(|_| ())
        .map_err(StoreError::from)
    }

    /// 从团队移除成员（幂等）。若此人正是该团队的负责人，一并清掉——
    /// 否则会出现"负责人不在这条产线上，却还是它的负责人"的悬空状态。
    pub fn remove_team_member(&self, team_id: &str, member_id: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM team_members WHERE team_id = ?1 AND member_id = ?2",
            rusqlite::params![team_id, member_id],
        ).map(|_| ())?;
        let lead_is_leaving = self
            .team(team_id)
            .map(|team| team.lead_id.as_deref() == Some(member_id))
            .unwrap_or(false);
        if lead_is_leaving {
            self.conn()
                .execute("UPDATE teams SET lead_id = NULL WHERE id = ?1", [team_id])
                .map(|_| ())?;
        }
        Ok(())
    }

    // ───────────────── 内部 ─────────────────

    fn next_position(&self, workspace_id: &str, parent_id: Option<&str>) -> Result<i32, StoreError> {
        let next: i64 = self.query_one(
            "SELECT COALESCE(MAX(position), -1) + 1 FROM teams \
             WHERE workspace_id = ?1 AND \
             ((?2 IS NULL AND parent_id IS NULL) OR parent_id = ?2)",
            rusqlite::params![workspace_id, parent_id],
            |row| Ok(row.get(0)?),
        )?
        .unwrap_or(0);
        Ok(next as i32)
    }

    /// 同级不重名。
    ///
    /// `exclude` 是"改自己"的场景：不排除的话改名到自己原名会被自己挡住。
    fn ensure_unique_name(
        &self,
        workspace_id: &str,
        parent_id: Option<&str>,
        name: &str,
        exclude: Option<&str>,
    ) -> Result<(), StoreError> {
        let existing: Option<String> = self.query_one(
            "SELECT id FROM teams WHERE workspace_id = ?1 AND \
             ((?2 IS NULL AND parent_id IS NULL) OR parent_id = ?2) AND name = ?3",
            rusqlite::params![workspace_id, parent_id, name],
            |row| Ok(row.get(0)?),
        )?;
        match existing {
            Some(id) if Some(id.as_str()) == exclude => Ok(()),
            Some(_) => Err(StoreError::Conflict(format!(
                "同一层已经有叫「{name}」的团队"
            ))),
            None => Ok(()),
        }
    }
}

/// 一次团队修改。每个字段 `None` = 不改；`Some` = 改成这个值。
///
/// `parent` 是两层 `Option`：`None` 不动，`Some(None)` 移到顶层，
/// `Some(Some(id))` 挂到 id 下面。用一层 `Option` 表达不了这三种状态。
pub struct TeamPatch<'a> {
    pub id: &'a str,
    pub name: Option<&'a str>,
    pub description: Option<&'a str>,
    /// 头像：`None` = 不改；`Some("")`（空白）= 清掉；其它 = 设成它。
    /// 用空串表达"清空"与 `UpdateMeRequest.avatar` 同一约定（客户端传空串最省事）。
    pub avatar: Option<&'a str>,
    pub lead: Option<Option<&'a str>>,
    pub parent: Option<Option<&'a str>>,
}

impl<'a> TeamPatch<'a> {
    pub fn new(id: &'a str) -> Self {
        Self {
            id,
            name: None,
            description: None,
            avatar: None,
            lead: None,
            parent: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Member, Role, Workspace};

    /// 建一个组织 + 一个成员，返回 `(store, workspace_id, member_id)`。
    fn setup() -> (Store, String, String) {
        let store = Store::in_memory();
        let mut owner = Member::new_human("admin", "管理员");
        let workspace: Workspace = store
            .create_workspace("测试组织", &owner.id)
            .expect("建组织");
        owner.workspace_id = workspace.id.clone();
        owner.role = Role::Owner;
        store.add_member(&owner).expect("插成员");
        (store, workspace.id, owner.id)
    }

    #[test]
    fn 建树与列子树() {
        let (store, ws, _) = setup();
        let root = store.create_team(&ws, "研发中心", None).expect("根");
        let backend = store
            .create_team(&ws, "后端组", Some(&root.id))
            .expect("一级");
        let infra = store
            .create_team(&ws, "基础设施", Some(&backend.id))
            .expect("二级");

        assert_eq!(store.teams_of(&ws).len(), 3);
        assert!(root.is_root());
        assert_eq!(backend.parent_id.as_deref(), Some(root.id.as_str()));

        let mut descendants = store.team_descendants(&root.id);
        descendants.sort();
        let mut expected = vec![backend.id.clone(), infra.id.clone()];
        expected.sort();
        assert_eq!(descendants, expected);

        // 叶子没有后代
        assert!(store.team_descendants(&infra.id).is_empty());
    }

    #[test]
    fn 同级不重名但跨层可以重名() {
        let (store, ws, _) = setup();
        let a = store.create_team(&ws, "研发", None).expect("a");
        let b = store.create_team(&ws, "市场", None).expect("b");

        // 同层重名 → 冲突
        let err = store.create_team(&ws, "研发", None).unwrap_err();
        assert!(matches!(err, StoreError::Conflict(_)), "{err:?}");

        // 不同层重名 → 允许（飞书的常规做法）
        store
            .create_team(&ws, "研发", Some(&a.id))
            .expect("子层可以有同名部门");
        store
            .create_team(&ws, "研发", Some(&b.id))
            .expect("另一个父下也可以");
    }

    #[test]
    fn 不能把团队移到自己的后代下面() {
        let (store, ws, _) = setup();
        let root = store.create_team(&ws, "A", None).expect("A");
        let child = store.create_team(&ws, "B", Some(&root.id)).expect("B");
        let grandchild = store.create_team(&ws, "C", Some(&child.id)).expect("C");

        // 移到自己下面
        let err = store
            .update_team(TeamPatch {
                parent: Some(Some(&root.id)),
                ..TeamPatch::new(&root.id)
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)), "{err:?}");

        // 移到孙子下面（更隐蔽的环）
        let err = store
            .update_team(TeamPatch {
                parent: Some(Some(&grandchild.id)),
                ..TeamPatch::new(&root.id)
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)), "{err:?}");

        // 正常的移动仍然可以：把孙子提升到根下面（脱离 B，不构成环）
        store
            .update_team(TeamPatch {
                parent: Some(Some(&root.id)),
                ..TeamPatch::new(&grandchild.id)
            })
            .expect("C 提升到 A 下面应该成功");
        // 移到顶层也可以
        store
            .update_team(TeamPatch {
                parent: Some(None),
                ..TeamPatch::new(&child.id)
            })
            .expect("B 提到顶层应该成功");
    }

    #[test]
    fn 删除级联并返回数量() {
        let (store, ws, _) = setup();
        let root = store.create_team(&ws, "A", None).expect("A");
        let b = store.create_team(&ws, "B", Some(&root.id)).expect("B");
        let c = store.create_team(&ws, "C", Some(&b.id)).expect("C");
        let other = store.create_team(&ws, "旁支", None).expect("旁支");

        let removed = store.delete_team(&root.id).expect("删");
        assert_eq!(removed, 3, "A/B/C 三个一起走");

        let left: Vec<String> = store.teams_of(&ws).into_iter().map(|t| t.id).collect();
        assert_eq!(left, vec![other.id]);
        assert!(store.team(&c.id).is_none());
    }

    #[test]
    fn 成员多归属且删团队不动人() {
        let (store, ws, owner) = setup();
        let mut second = Member::new_human("bob", "鲍勃");
        second.workspace_id = ws.clone();
        store.add_member(&second).expect("插第二个成员");

        let frontend = store.create_team(&ws, "前端组", None).expect("前端");
        let platform = store.create_team(&ws, "平台组", None).expect("平台");

        store.add_team_member(&frontend.id, &owner).expect("加人1");
        store.add_team_member(&platform.id, &owner).expect("加人2");
        // 幂等：再加一次不报错也不重复
        store.add_team_member(&platform.id, &owner).expect("重复加");

        assert_eq!(store.team_member_ids(&frontend.id), vec![owner.clone()]);
        assert_eq!(store.team_member_ids(&platform.id), vec![owner.clone()], "不该重复");
        let mut mine = store.teams_of_member(&owner);
        mine.sort();
        let mut expected = vec![frontend.id.clone(), platform.id.clone()];
        expected.sort();
        assert_eq!(mine, expected, "一个人可以同时在多个团队");

        let counts = store.team_member_counts(&ws);
        assert_eq!(counts.iter().find(|c| c.team_id == frontend.id).map(|c| c.direct), Some(1));

        // 删团队：成员还在
        store.delete_team(&frontend.id).expect("删");
        assert!(store.member(&owner).is_some(), "删团队不能删人");
        assert_eq!(store.teams_of_member(&owner), vec![platform.id]);
    }

    #[test]
    fn 负责人被移出团队时一并清空() {
        let (store, ws, owner) = setup();
        let team = store.create_team(&ws, "值班组", None).expect("建");
        store.add_team_member(&team.id, &owner).expect("加人");
        store
            .update_team(TeamPatch {
                lead: Some(Some(&owner)),
                ..TeamPatch::new(&team.id)
            })
            .expect("设负责人");

        assert_eq!(
            store.team(&team.id).and_then(|t| t.lead_id),
            Some(owner.clone())
        );

        store.remove_team_member(&team.id, &owner).expect("移出");
        assert_eq!(
            store.team(&team.id).unwrap().lead_id,
            None,
            "负责人不在了，引用必须跟着清掉"
        );
    }

    #[test]
    fn 跨组织一律拒绝() {
        let (store, ws, owner) = setup();
        // 第二个组织（同一个库里另一家公司）
        let mut outsider = Member::new_human("eve", "外部");
        let other_ws = store.create_workspace("另一家", &outsider.id).expect("建");
        outsider.workspace_id = other_ws.id.clone();
        store.add_member(&outsider).expect("插");

        // 用别家的团队当上级
        let foreign = store.create_team(&other_ws.id, "外部团队", None).expect("建");
        let err = store.create_team(&ws, "我们的", Some(&foreign.id)).unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)), "{err:?}");

        // 把别家的人加进我们的团队
        let ours = store.create_team(&ws, "我们的", None).expect("建");
        let err = store.add_team_member(&ours.id, &outsider.id).unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)), "{err:?}");

        // 让别家的人当我们的负责人
        let err = store
            .update_team(TeamPatch {
                lead: Some(Some(&outsider.id)),
                ..TeamPatch::new(&ours.id)
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::Rejected(_)), "{err:?}");

        // 自己的成员照常
        store.add_team_member(&ours.id, &owner).expect("自己人可以");
    }

    #[test]
    fn 新建团队排在兄弟末尾() {
        let (store, ws, _) = setup();
        let a = store.create_team(&ws, "a", None).expect("a");
        let b = store.create_team(&ws, "b", None).expect("b");
        let c = store.create_team(&ws, "c", None).expect("c");
        let positions: Vec<i32> = store.teams_of(&ws).iter().map(|t| t.position).collect();
        assert_eq!(positions, vec![a.position, b.position, c.position]);
        assert!(a.position < b.position && b.position < c.position);
    }

    #[test]
    fn 改名到自己原名不算重名() {
        let (store, ws, _) = setup();
        let team = store.create_team(&ws, "同名", None).expect("建");
        store
            .update_team(TeamPatch {
                name: Some("同名"),
                ..TeamPatch::new(&team.id)
            })
            .expect("改成原名应该成功");
    }

    #[test]
    fn 团队头像可以设置与清空() {
        let (store, ws, _) = setup();
        let team = store.create_team(&ws, "研发中心", None).expect("建");
        assert!(team.avatar.is_none(), "新建默认没有头像");

        let updated = store
            .update_team(TeamPatch {
                avatar: Some("data:image/png;base64,AAAA"),
                ..TeamPatch::new(&team.id)
            })
            .expect("设头像");
        assert_eq!(updated.avatar.as_deref(), Some("data:image/png;base64,AAAA"));

        // 再读一次：落库了（不是只改了返回值）
        let reread = store.team(&team.id).expect("再读");
        assert_eq!(reread.avatar.as_deref(), Some("data:image/png;base64,AAAA"));

        // 空串 = 清空
        let cleared = store
            .update_team(TeamPatch {
                avatar: Some("   "),
                ..TeamPatch::new(&team.id)
            })
            .expect("清头像");
        assert!(cleared.avatar.is_none());

        // 只改名字不会碰头像
        let again = store
            .update_team(TeamPatch {
                avatar: Some("x"),
                ..TeamPatch::new(&team.id)
            })
            .expect("再设");
        assert_eq!(again.avatar.as_deref(), Some("x"));
        let renamed = store
            .update_team(TeamPatch {
                name: Some("研发中心2"),
                ..TeamPatch::new(&team.id)
            })
            .expect("改名");
        assert_eq!(renamed.avatar.as_deref(), Some("x"), "改名不该清掉头像");
    }
}
