//! 成员与凭证的读写。
//!
//! 全部按 `workspace_id` 隔离：用户名在工作区内唯一，跨工作区可重名。
//! 这不是"实现简单"的偷懒，而是租户模型的定义——A 公司的 `admin` 和
//! B 公司的 `admin` 是两个身份，令牌也不能互通。

use rusqlite::Row;

use crate::auth::DEFAULT_ITERATIONS;
use crate::id::{mint, now_millis};
use crate::model::{
    AgentCredential, Credential, Member, MemberKind, Presence, Role, Workspace,
};

use super::{json_col, to_json, Store, StoreError};

/// 成员行的列序（所有查询共用，避免 `r.get(3)` 的魔数各处不一致）。
const MEMBER_COLS: &str = "id, workspace_id, username, display_name, kind, presence, avatar, \
                           title, role, disabled, created_at, agent_profile";

fn map_member(row: &Row<'_>) -> Result<Member, StoreError> {
    let kind: String = row.get(4)?;
    let role: String = row.get(8)?;
    let presence: String = row.get(5)?;
    Ok(Member {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        username: row.get(2)?,
        display_name: row.get(3)?,
        kind: match kind.as_str() {
            "agent" => MemberKind::Agent,
            _ => MemberKind::Human,
        },
        presence: match presence.as_str() {
            "online" => Presence::Online,
            "away" => Presence::Away,
            "busy" => Presence::Busy,
            _ => Presence::Offline,
        },
        avatar: row.get(6)?,
        title: row.get(7)?,
        role: Role::parse(&role).unwrap_or_default(),
        disabled: row.get::<_, i64>(9)? != 0,
        created_at: row.get(10)?,
        agent: json_col(row, 11)?,
    })
}

impl Store {
    // ───────────────── 工作区 ─────────────────

    /// 建工作区（并返回它）。所有者由调用方随后插入成员并授 `Owner`。
    pub fn create_workspace(&self, name: &str, owner_id: &str) -> Result<Workspace, StoreError> {
        let workspace = Workspace {
            id: mint("wsp"),
            name: name.to_string(),
            description: String::new(),
            owner_id: owner_id.to_string(),
            created_at: now_millis(),
        };
        self.tx(|tx| {
            tx.execute(
                "INSERT INTO workspaces (id, name, description, owner_id, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    workspace.id,
                    workspace.name,
                    workspace.description,
                    workspace.owner_id,
                    workspace.created_at
                ],
            )?;
            Ok(())
        })?;
        Ok(workspace)
    }

    pub fn workspace(&self, id: &str) -> Option<Workspace> {
        self.query_one(
            "SELECT id, name, description, owner_id, created_at FROM workspaces WHERE id = ?1",
            [id],
            |row| {
                Ok(Workspace {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    description: row.get(2)?,
                    owner_id: row.get(3)?,
                    created_at: row.get(4)?,
                })
            },
        )
        .ok()
        .flatten()
    }

    pub fn workspaces(&self) -> Vec<Workspace> {
        self.query_all(
            "SELECT id, name, description, owner_id, created_at FROM workspaces ORDER BY created_at",
            [],
            |row| {
                Ok(Workspace {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    description: row.get(2)?,
                    owner_id: row.get(3)?,
                    created_at: row.get(4)?,
                })
            },
        )
        .unwrap_or_default()
    }

    /// 某人所在的工作区列表（跨工作区切换用）。
    ///
    /// 判定依据是"这个用户名在该工作区里有成员记录"——同一自然人跨工作区
    /// 有独立身份，所以用 `username` 而不是某个全局 user_id。
    pub fn workspaces_for_username(&self, username: &str) -> Vec<Workspace> {
        self.workspaces()
            .into_iter()
            .filter(|w| {
                self.member_by_username(&w.id, username).is_some()
                    || self
                        .member(&w.owner_id)
                        .map(|m| m.username.eq_ignore_ascii_case(username))
                        .unwrap_or(false)
            })
            .collect()
    }

    // ───────────────── 成员 ─────────────────

    pub fn member(&self, id: &str) -> Option<Member> {
        let r = self.query_one(
            &format!("SELECT {MEMBER_COLS} FROM members WHERE id = ?1"),
            [id],
            map_member,
        );
        #[cfg(debug_assertions)]
        if let Err(e) = &r {
            eprintln!("[store] member({id}) 失败: {e}");
        }
        r.ok().flatten()
    }

    pub fn member_by_username(&self, workspace_id: &str, username: &str) -> Option<Member> {
        self.query_one(
            &format!(
                "SELECT {MEMBER_COLS} FROM members WHERE workspace_id = ?1 AND username = ?2 COLLATE NOCASE"
            ),
            rusqlite::params![workspace_id, username],
            map_member,
        )
        .ok()
        .flatten()
    }

    pub fn members_of(&self, workspace_id: &str, include_agents: bool) -> Vec<Member> {
        let sql = if include_agents {
            format!("SELECT {MEMBER_COLS} FROM members WHERE workspace_id = ?1 ORDER BY created_at")
        } else {
            format!(
                "SELECT {MEMBER_COLS} FROM members WHERE workspace_id = ?1 AND kind = 'human' \
                 ORDER BY created_at"
            )
        };
        self.query_all(&sql, [workspace_id], map_member)
            .unwrap_or_default()
    }

    /// 插入成员。`member.workspace_id` 必须已设置。
    ///
    /// 同时把新成员加进该工作区所有公开频道——读写两侧必须一致，否则
    /// "频道成员列表"会撒谎（M0 的测试就在守这条）。
    pub fn add_member(&self, member: &Member) -> Result<Member, StoreError> {
        if member.workspace_id.is_empty() {
            return Err(StoreError::Rejected("成员缺少 workspace_id".into()));
        }
        let profile = match &member.agent {
            Some(p) => Some(to_json(p)?),
            None => None,
        };
        self.tx(|tx| {
            tx.execute(
                "INSERT INTO members (id, workspace_id, username, display_name, kind, presence, \
                 avatar, title, role, disabled, created_at, agent_profile) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                rusqlite::params![
                    member.id,
                    member.workspace_id,
                    member.username,
                    member.display_name,
                    kind_str(member.kind),
                    presence_str(member.presence),
                    member.avatar,
                    member.title,
                    member.role.as_str(),
                    member.disabled as i64,
                    member.created_at,
                    profile,
                ],
            )?;
            // 公开频道自动纳入
            let now = now_millis();
            tx.execute(
                "INSERT OR IGNORE INTO channel_members (channel_id, member_id, joined_at) \
                 SELECT id, ?1, ?2 FROM channels WHERE workspace_id = ?3 AND kind = 'public'",
                rusqlite::params![member.id, now, member.workspace_id],
            )?;
            Ok(())
        })?;
        Ok(member.clone())
    }

    /// 更新可变字段（显示名 / 头衔 / 头像 / 角色 / 禁用 / 在线状态 / Agent 档案）。
    ///
    /// 刻意不接受 `username`：改用户名会打断 `@提及` 的历史记录，
    /// 那是产品决策而不是普通编辑，需要单独的迁移流程。
    pub fn update_member(&self, member: &Member) -> Result<(), StoreError> {
        let profile = match &member.agent {
            Some(p) => Some(to_json(p)?),
            None => None,
        };
        self.tx(|tx| {
            let changed = tx.execute(
                "UPDATE members SET display_name=?2, avatar=?3, title=?4, role=?5, disabled=?6, \
                 presence=?7, agent_profile=?8 WHERE id=?1",
                rusqlite::params![
                    member.id,
                    member.display_name,
                    member.avatar,
                    member.title,
                    member.role.as_str(),
                    member.disabled as i64,
                    presence_str(member.presence),
                    profile,
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("成员 {}", member.id)));
            }
            Ok(())
        })
    }

    pub fn set_presence(&self, member_id: &str, presence: Presence) -> Option<Presence> {
        let current = self.member(member_id)?;
        if current.presence == presence {
            return None;
        }
        let conn = self.conn();
        conn.execute(
            "UPDATE members SET presence = ?2 WHERE id = ?1",
            rusqlite::params![member_id, presence_str(presence)],
        )
        .ok()?;
        Some(current.presence)
    }

    /// 删除成员：连带清理频道关系、凭证、读游标、推送订阅。
    ///
    /// 消息不删——历史发言仍然可读，但发送者会变成"已离开的成员"。
    pub fn delete_member(&self, member_id: &str) -> Result<bool, StoreError> {
        self.tx(|tx| {
            tx.execute("DELETE FROM channel_members WHERE member_id = ?1", [member_id])?;
            tx.execute("DELETE FROM credentials WHERE member_id = ?1", [member_id])?;
            tx.execute("DELETE FROM agent_credentials WHERE member_id = ?1", [member_id])?;
            tx.execute("DELETE FROM read_cursors WHERE member_id = ?1", [member_id])?;
            tx.execute("DELETE FROM push_subscriptions WHERE member_id = ?1", [member_id])?;
            tx.execute("DELETE FROM channel_keys WHERE member_id = ?1", [member_id])?;
            let changed = tx.execute("DELETE FROM members WHERE id = ?1", [member_id])?;
            Ok(changed > 0)
        })
    }

    /// 转移所有者。旧所有者降为 admin——否则会出现"两个 owner"或"零 owner"。
    pub fn transfer_ownership(&self, workspace_id: &str, new_owner: &str) -> Result<(), StoreError> {
        self.tx(|tx| {
            tx.execute(
                "UPDATE members SET role = 'admin' WHERE workspace_id = ?1 AND role = 'owner'",
                [workspace_id],
            )?;
            let changed = tx.execute(
                "UPDATE members SET role = 'owner' WHERE workspace_id = ?1 AND id = ?2",
                rusqlite::params![workspace_id, new_owner],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("成员 {new_owner}")));
            }
            tx.execute(
                "UPDATE workspaces SET owner_id = ?2 WHERE id = ?1",
                rusqlite::params![workspace_id, new_owner],
            )?;
            Ok(())
        })
    }

    // ───────────────── 凭证 ─────────────────

    pub fn set_password(
        &self,
        member_id: &str,
        salt: &str,
        hash: &str,
        iterations: u32,
    ) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO credentials (member_id, salt, hash, iterations) VALUES (?1,?2,?3,?4) \
             ON CONFLICT(member_id) DO UPDATE SET salt=excluded.salt, hash=excluded.hash, \
             iterations=excluded.iterations",
            rusqlite::params![member_id, salt, hash, iterations],
        )?;
        Ok(())
    }

    pub fn credential(&self, member_id: &str) -> Option<Credential> {
        self.query_one(
            "SELECT member_id, salt, hash, iterations FROM credentials WHERE member_id = ?1",
            [member_id],
            |row| {
                Ok(Credential {
                    member_id: row.get(0)?,
                    salt: row.get(1)?,
                    hash: row.get(2)?,
                    iterations: row.get::<_, i64>(3)? as u32,
                })
            },
        )
        .ok()
        .flatten()
    }

    pub fn set_agent_credential(&self, cred: &AgentCredential) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO agent_credentials (member_id, token_hash, created_at, last_seen_at) \
             VALUES (?1,?2,?3,?4) \
             ON CONFLICT(member_id) DO UPDATE SET token_hash=excluded.token_hash, \
             created_at=excluded.created_at, last_seen_at=excluded.last_seen_at",
            rusqlite::params![
                cred.member_id,
                cred.token_hash,
                cred.created_at,
                cred.last_seen_at
            ],
        )?;
        Ok(())
    }

    /// 按令牌摘要找 Agent 成员。
    ///
    /// 注意列必须带表别名：`members` 与 `agent_credentials` 都有 `created_at`，
    /// 不带前缀会让 SQLite 报歧义——而这个方法的调用方用 `.ok()` 吞错，
    /// 症状是"令牌明明存在却返回 None"。
    pub fn member_by_agent_token(&self, token_hash: &str) -> Option<Member> {
        const JOIN_COLS: &str = "m.id, m.workspace_id, m.username, m.display_name, m.kind, \
                                 m.presence, m.avatar, m.title, m.role, m.disabled, m.created_at, \
                                 m.agent_profile";
        self.query_one(
            &format!(
                "SELECT {JOIN_COLS} FROM members m \
                 JOIN agent_credentials c ON c.member_id = m.id WHERE c.token_hash = ?1"
            ),
            [token_hash],
            map_member,
        )
        .ok()
        .flatten()
    }

    pub fn touch_agent_seen(&self, member_id: &str) {
        let conn = self.conn();
        let _ = conn.execute(
            "UPDATE agent_credentials SET last_seen_at = ?2 WHERE member_id = ?1",
            rusqlite::params![member_id, now_millis()],
        );
    }

    pub fn has_agent_credential(&self, member_id: &str, token_hash: &str) -> bool {
        self.query_one(
            "SELECT 1 FROM agent_credentials WHERE member_id = ?1 AND token_hash = ?2",
            rusqlite::params![member_id, token_hash],
            |row| Ok(row.get::<_, i64>(0)?),
        )
        .ok()
        .flatten()
        .is_some()
    }

    /// 首次初始化的便捷方法：建工作区 + 所有者账号 + 一个公开频道。
    ///
    /// 返回 `(workspace, owner, general_channel)`。密码材料由调用方传入，
    /// 因为哈希是 `auth` 层的职责，store 不该知道 PBKDF 细节。
    pub fn bootstrap_workspace(
        &self,
        name: &str,
        username: &str,
        password: &str,
    ) -> Result<(Workspace, Member, crate::model::Channel), StoreError> {
        let owner = Member::new_human(username, username).with_role(Role::Owner);
        let workspace = self.create_workspace(name, &owner.id)?;
        let owner = owner.in_workspace(&workspace.id);
        self.add_member(&owner)?;
        let (salt, hash, iterations) = crate::auth::hash_password(password);
        self.set_password(&owner.id, &salt, &hash, iterations)?;
        let general = self.create_channel(
            &workspace.id,
            "general",
            crate::model::ChannelKind::Public,
            vec![],
        )?;
        // 兜底：add_member 在建频道之前执行，公开频道的自动纳入没覆盖到它
        self.add_channel_members(&general.id, &[owner.id.clone()])?;
        Ok((workspace, owner, general))
    }

    /// 记录一次登录成功（审计 + last_seen）。
    pub fn mark_login(&self, member_id: &str) {
        let conn = self.conn();
        let _ = conn.execute(
            "UPDATE agent_credentials SET last_seen_at = ?2 WHERE member_id = ?1",
            rusqlite::params![member_id, now_millis()],
        );
    }

    /// 测试/迁移用：确认默认迭代次数常量没被写歪。
    pub fn default_iterations(&self) -> u32 {
        DEFAULT_ITERATIONS
    }
}

pub(crate) fn kind_str(kind: MemberKind) -> &'static str {
    match kind {
        MemberKind::Human => "human",
        MemberKind::Agent => "agent",
    }
}

pub(crate) fn presence_str(presence: Presence) -> &'static str {
    match presence {
        Presence::Online => "online",
        Presence::Away => "away",
        Presence::Busy => "busy",
        Presence::Offline => "offline",
    }
}

