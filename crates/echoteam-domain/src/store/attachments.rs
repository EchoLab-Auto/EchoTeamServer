//! 附件元数据（M1）。
//!
//! 文件本体存在磁盘（`data/uploads/<前缀>/<id>`），这张表只记元信息。
//! 分开的理由：数据库备份应该小到能每秒跑一次，而附件是几百 MB 级的冷数据，
//! 备份策略完全不同（后者靠对象存储的版本化）。把 BLOB 塞进 SQLite 会让
//! 备份变成"要么全量拖走一切、要么丢掉所有图片"的二选一。

use crate::id::{mint, now_millis};

use super::{Store, StoreError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRecord {
    pub id: String,
    pub workspace_id: String,
    pub channel_id: Option<String>,
    pub message_id: Option<String>,
    pub uploader_id: String,
    pub filename: String,
    pub mime: String,
    pub size: i64,
    pub sha256: String,
    /// 相对 `uploads/` 的路径（不存绝对路径：迁移数据目录时不必改库）。
    pub storage_path: String,
    pub created_at: i64,
}

impl AttachmentRecord {
    pub fn new(
        workspace_id: &str,
        channel_id: Option<&str>,
        uploader_id: &str,
        filename: &str,
        mime: &str,
        size: i64,
        sha256: &str,
        storage_path: &str,
    ) -> Self {
        Self {
            id: mint("att"),
            workspace_id: workspace_id.to_string(),
            channel_id: channel_id.map(str::to_string),
            message_id: None,
            uploader_id: uploader_id.to_string(),
            filename: filename.to_string(),
            mime: mime.to_string(),
            size,
            sha256: sha256.to_string(),
            storage_path: storage_path.to_string(),
            created_at: now_millis(),
        }
    }
}

impl Store {
    pub fn insert_attachment(&self, record: &AttachmentRecord) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO attachments (id, workspace_id, channel_id, message_id, uploader_id, \
             filename, mime, size, sha256, storage_path, created_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            rusqlite::params![
                record.id,
                record.workspace_id,
                record.channel_id,
                record.message_id,
                record.uploader_id,
                record.filename,
                record.mime,
                record.size,
                record.sha256,
                record.storage_path,
                record.created_at
            ],
        )?;
        Ok(())
    }

    pub fn attachment(&self, id: &str) -> Option<AttachmentRecord> {
        self.query_one(
            "SELECT id, workspace_id, channel_id, message_id, uploader_id, filename, mime, size, \
             sha256, storage_path, created_at FROM attachments WHERE id = ?1",
            [id],
            map_attachment,
        )
        .ok()
        .flatten()
    }

    /// 把附件绑定到某条消息（发送消息时带上附件 id 后调用）。
    pub fn bind_attachments(&self, message_id: &str, attachment_ids: &[String]) -> usize {
        let conn = self.conn();
        let mut bound = 0;
        for id in attachment_ids {
            bound += conn
                .execute(
                    "UPDATE attachments SET message_id = ?2 WHERE id = ?1 AND message_id IS NULL",
                    rusqlite::params![id, message_id],
                )
                .unwrap_or(0);
        }
        bound
    }

    pub fn attachments_of_message(&self, message_id: &str) -> Vec<AttachmentRecord> {
        self.query_all(
            "SELECT id, workspace_id, channel_id, message_id, uploader_id, filename, mime, size, \
             sha256, storage_path, created_at FROM attachments WHERE message_id = ?1 \
             ORDER BY created_at",
            [message_id],
            map_attachment,
        )
        .unwrap_or_default()
    }

    /// 工作区已用字节数（配额判定）。
    pub fn workspace_storage_used(&self, workspace_id: &str) -> i64 {
        self.query_one(
            "SELECT COALESCE(SUM(size), 0) FROM attachments WHERE workspace_id = ?1",
            [workspace_id],
            |row| Ok(row.get(0)?),
        )
        .ok()
        .flatten()
        .unwrap_or(0)
    }

    pub fn delete_attachment(&self, id: &str) -> Option<AttachmentRecord> {
        let record = self.attachment(id)?;
        let conn = self.conn();
        let _ = conn.execute("DELETE FROM attachments WHERE id = ?1", [id]);
        Some(record)
    }
}

fn map_attachment(row: &rusqlite::Row<'_>) -> Result<AttachmentRecord, StoreError> {
    Ok(AttachmentRecord {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        channel_id: row.get(2)?,
        message_id: row.get(3)?,
        uploader_id: row.get(4)?,
        filename: row.get(5)?,
        mime: row.get(6)?,
        size: row.get(7)?,
        sha256: row.get(8)?,
        storage_path: row.get(9)?,
        created_at: row.get(10)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachment_quota_and_binding() {
        let store = Store::in_memory();
        let (ws, owner, _general) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let record = AttachmentRecord::new(
            &ws.id,
            None,
            &owner.id,
            "设计稿.png",
            "image/png",
            2048,
            "abc",
            "aa/att_1",
        );
        store.insert_attachment(&record).unwrap();
        assert_eq!(store.workspace_storage_used(&ws.id), 2048);
        assert_eq!(store.attachment(&record.id).unwrap().filename, "设计稿.png");

        assert_eq!(store.bind_attachments("msg_1", std::slice::from_ref(&record.id)), 1);
        assert_eq!(store.bind_attachments("msg_2", std::slice::from_ref(&record.id)), 0, "已绑定不应被抢");
        assert_eq!(store.attachments_of_message("msg_1").len(), 1);

        store.delete_attachment(&record.id).unwrap();
        assert_eq!(store.workspace_storage_used(&ws.id), 0);
    }
}
