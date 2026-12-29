//! 组织文档（文档空间）的读写。
//!
//! # 归属模型
//!
//! 一份文档挂在**团队**（组织 / 子组织）下面：`team_id` 指向 `teams` 的一个节点。
//! 顶层组织就是 `parent_id IS NULL` 的那条团队——所以「组织」和「子组织」不需要
//! 两套表、两套接口：它们都是团队节点，文档空间对每个节点一视同仁。
//!
//! # 为什么正文是一整段文本
//!
//! 文档是 Markdown 原文。除了列表/权限用到的 `title` / `team_id` / `workspace_id`，
//! 其余查询都不碰正文——把正文当 `TEXT` 存比拆块简单得多，也离编辑器的形状最近
//! （编辑器读什么就存什么，保存不会丢格式）。
//!
//! 删除是硬删（和消息的软删不同）：文档没有"撤回后还要留 seq"的语义，
//! 删掉就是删掉了；删团队时连带删掉它名下的文档（见 `teams.rs::delete_team`）。

use rusqlite::Row;

use crate::id::now_millis;
use crate::model::{TeamDoc, TeamDocSummary};

use super::{Store, StoreError};

const DOC_COLS: &str =
    "id, workspace_id, team_id, title, body, created_by, updated_by, created_at, updated_at";

fn map_doc(row: &Row<'_>) -> Result<TeamDoc, StoreError> {
    Ok(TeamDoc {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        team_id: row.get(2)?,
        title: row.get(3)?,
        body: row.get(4)?,
        created_by: row.get(5)?,
        updated_by: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn map_summary(row: &Row<'_>) -> Result<TeamDocSummary, StoreError> {
    Ok(TeamDocSummary {
        id: row.get(0)?,
        team_id: row.get(1)?,
        title: row.get(2)?,
        created_by: row.get(3)?,
        updated_by: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

impl Store {
    // ───────────────── 读 ─────────────────

    /// 某个团队（组织 / 子组织）名下的文档：最近编辑的在前。
    ///
    /// 只回摘要（没有 `body`）——列表视图只需要标题与时间。
    pub fn team_docs(&self, team_id: &str) -> Vec<TeamDocSummary> {
        self.query_all(
            "SELECT id, team_id, title, created_by, updated_by, created_at, updated_at \
               FROM team_docs WHERE team_id = ?1 ORDER BY updated_at DESC, id DESC",
            [team_id],
            map_summary,
        )
        .unwrap_or_default()
    }

    pub fn doc(&self, id: &str) -> Option<TeamDoc> {
        self.query_one(
            &format!("SELECT {DOC_COLS} FROM team_docs WHERE id = ?1"),
            [id],
            map_doc,
        )
        .ok()
        .flatten()
    }

    // ───────────────── 写 ─────────────────

    pub fn create_doc(
        &self,
        workspace_id: &str,
        team_id: &str,
        title: &str,
        body: &str,
        author: &str,
    ) -> Result<TeamDoc, StoreError> {
        let doc = TeamDoc::new(workspace_id, team_id, title, body, author);
        self.conn().execute(
            "INSERT INTO team_docs (id, workspace_id, team_id, title, body, created_by, \
             updated_by, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            rusqlite::params![
                doc.id,
                doc.workspace_id,
                doc.team_id,
                doc.title,
                doc.body,
                doc.created_by,
                doc.updated_by,
                doc.created_at,
                doc.updated_at,
            ],
        )?;
        Ok(doc)
    }

    /// 改标题 / 正文。`None` 的字段不动；`updated_by` / `updated_at` 总刷新。
    pub fn update_doc(
        &self,
        id: &str,
        title: Option<&str>,
        body: Option<&str>,
        editor: &str,
    ) -> Result<TeamDoc, StoreError> {
        let mut doc = self
            .doc(id)
            .ok_or_else(|| StoreError::NotFound(format!("文档 {id} 不存在")))?;
        if let Some(title) = title {
            doc.title = title.to_string();
        }
        if let Some(body) = body {
            doc.body = body.to_string();
        }
        doc.updated_by = editor.to_string();
        doc.updated_at = now_millis();
        let changed = self.conn().execute(
            "UPDATE team_docs SET title=?2, body=?3, updated_by=?4, updated_at=?5 WHERE id=?1",
            rusqlite::params![doc.id, doc.title, doc.body, doc.updated_by, doc.updated_at],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("文档 {id} 不存在")));
        }
        Ok(doc)
    }

    pub fn delete_doc(&self, id: &str) -> Result<bool, StoreError> {
        let changed = self
            .conn()
            .execute("DELETE FROM team_docs WHERE id = ?1", [id])?;
        Ok(changed > 0)
    }

    /// 删团队时连带清掉它名下的文档（在 `teams.rs::delete_team` 里逐节点调用）。
    pub fn delete_docs_of_team(&self, team_id: &str) -> Result<usize, StoreError> {
        let changed = self
            .conn()
            .execute("DELETE FROM team_docs WHERE team_id = ?1", [team_id])?;
        Ok(changed)
    }
}
