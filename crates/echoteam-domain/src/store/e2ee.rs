//! E2EE 频道的密钥分发（M4）。
//!
//! ## 模型
//!
//! 每个加密频道有一个 **32 字节频道密钥**（由创建者用浏览器 WebCrypto 生成）。
//! 服务端**从不接触明文密钥**，它只存"被每个成员的公钥封装过的密钥"：
//!
//! ```text
//! 成员 A 生成 ECDH P-256 密钥对 → 公钥上传（member.agent 旁边的 profile 不动，
//!                                单独走 /api/e2ee/identity）
//! 频道创建 → 客户端生成 channelKey(32B)
//!          → 对每个成员：ECDH(发送方私钥, 成员公钥) → HKDF → AES-KW/AES-GCM 包住 channelKey
//!          → 上传 wrapped blob（服务端只存 bytes）
//! 成员 B 拉取 → 拿自己的私钥解包 → 得到 channelKey → 解消息正文
//! ```
//!
//! ## 为什么服务端存得下"密文"却仍然有意义
//!
//! 服务端持有的是 **每成员一份** 的封装结果，没有私钥就解不开。它做的是
//! "密钥信箱"而不是"密钥托管"。
//!
//! ## 代价（必须明说）
//!
//! 1. **Agent 不能加入加密频道**：Agent 要理解内容就得有明文，而服务端没有
//!    私钥。这不是实现偷懒，是协议约束。
//! 2. **新成员加入需要有人在线重新封装**：加人时由任一在场成员用自己私钥
//!    解出 channelKey、再加新成员的封装。若所有成员都不在线，加人操作会
//!    处于"待分发密钥"状态（`missing_members`），消息对该成员不可读。
//! 3. **设备丢失 = 该成员历史不可读**：私钥在浏览器 IndexedDB 里，换设备要
//!    重新从其他成员那里取密钥（M5 的密钥备份）。

use crate::id::now_millis;

use super::{Store, StoreError};

/// 一份被封装过的频道密钥。
///
/// `wrapped_key` 是不透明字节（base64 串）：服务端只搬运，不解密也不校验
/// 内部结构——校验会诱导它去理解密钥格式，那是把加密逻辑泄漏到服务端。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKey {
    pub channel_id: String,
    pub member_id: String,
    pub wrapped_key: String,
    pub created_at: i64,
}

impl Store {
    /// 某工作区内**已上传公钥**的成员：`(member_id, public_key, updated_at)`。
    ///
    /// 一次 JOIN 查完而不是"先列成员、再逐个问公钥"——后者是 O(成员数) 条 SQL，
    /// 而这个端点在客户端启动时就会调。
    ///
    /// 这张表由 `ensure_table` 在启动时补建，而不是写进 `SCHEMA`：它是
    /// "可选能力"（不启用 E2EE 的部署根本不需要它），放进主 schema 会让
    /// 只想跑 IM 的人也多一张空表。表不存在时这里返回空列表（与"没人上传过"
    /// 同义）。
    pub fn e2ee_identities(&self, workspace_id: &str) -> Vec<(String, String, i64)> {
        self.query_all(
            "SELECT i.member_id, i.public_key, i.updated_at \
             FROM e2ee_identities i JOIN members m ON m.id = i.member_id \
             WHERE m.workspace_id = ?1 ORDER BY m.created_at",
            [workspace_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap_or_default()
    }

    pub fn put_e2ee_identity(&self, member_id: &str, public_key: &str) -> Result<i64, StoreError> {
        let now = now_millis();
        let conn = self.conn();
        conn.execute(
            "INSERT INTO e2ee_identities (member_id, public_key, updated_at) VALUES (?1,?2,?3) \
             ON CONFLICT(member_id) DO UPDATE SET public_key = excluded.public_key, \
             updated_at = excluded.updated_at",
            rusqlite::params![member_id, public_key, now],
        )?;
        Ok(now)
    }

    /// 幂等建表（给"可选能力"的侧表用）。
    pub fn ensure_table(&self, ddl: &str) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute_batch(ddl)?;
        Ok(())
    }

    /// 存一批成员的封装密钥（覆盖写：重新分发时以最新一份为准）。
    pub fn put_channel_keys(
        &self,
        channel_id: &str,
        keys: &[(String, String)],
    ) -> Result<usize, StoreError> {
        let now = now_millis();
        self.tx(|tx| {
            let mut written = 0;
            for (member_id, wrapped) in keys {
                written += tx.execute(
                    "INSERT INTO channel_keys (channel_id, member_id, wrapped_key, created_at) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT(channel_id, member_id) DO UPDATE SET wrapped_key = excluded.wrapped_key, \
                     created_at = excluded.created_at",
                    rusqlite::params![channel_id, member_id, wrapped, now],
                )?;
            }
            Ok(written)
        })
    }

    /// 取某成员在某频道的封装密钥。
    pub fn channel_key_for(&self, channel_id: &str, member_id: &str) -> Option<WrappedKey> {
        self.query_one(
            "SELECT channel_id, member_id, wrapped_key, created_at FROM channel_keys \
             WHERE channel_id = ?1 AND member_id = ?2",
            rusqlite::params![channel_id, member_id],
            |row| {
                Ok(WrappedKey {
                    channel_id: row.get(0)?,
                    member_id: row.get(1)?,
                    wrapped_key: row.get(2)?,
                    created_at: row.get(3)?,
                })
            },
        )
        .ok()
        .flatten()
    }

    /// 频道内所有成员的密钥信封（前端一次拉全，自己挑属于自己那份）。
    pub fn channel_keys_of(&self, channel_id: &str) -> Vec<WrappedKey> {
        self.query_all(
            "SELECT channel_id, member_id, wrapped_key, created_at FROM channel_keys \
             WHERE channel_id = ?1",
            [channel_id],
            |row| {
                Ok(WrappedKey {
                    channel_id: row.get(0)?,
                    member_id: row.get(1)?,
                    wrapped_key: row.get(2)?,
                    created_at: row.get(3)?,
                })
            },
        )
        .unwrap_or_default()
    }

    /// 频道成员里**还没有密钥信封**的人（前端据此提示"需要一名在线成员补发密钥"）。
    pub fn members_missing_keys(&self, channel_id: &str) -> Vec<String> {
        self.query_all(
            "SELECT m.member_id FROM channel_members m \
             WHERE m.channel_id = ?1 AND NOT EXISTS ( \
               SELECT 1 FROM channel_keys k WHERE k.channel_id = m.channel_id \
                 AND k.member_id = m.member_id)",
            [channel_id],
            |row| Ok(row.get(0)?),
        )
        .unwrap_or_default()
    }

    pub fn delete_channel_key(&self, channel_id: &str, member_id: &str) -> bool {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM channel_keys WHERE channel_id = ?1 AND member_id = ?2",
            rusqlite::params![channel_id, member_id],
        )
        .unwrap_or(0)
            > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_keys_are_per_member_and_report_missing() {
        let store = Store::in_memory();
        let (ws, owner, general) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let bob = crate::model::Member::new_human("bob", "Bob").in_workspace(&ws.id);
        store.add_member(&bob).unwrap();
        let channel = store
            .create_channel(&ws.id, "secret", crate::model::ChannelKind::Private, vec![owner.id.clone(), bob.id.clone()])
            .unwrap();
        let _ = general;

        assert_eq!(
            store.members_missing_keys(&channel.id).len(),
            2,
            "刚建的频道两人都缺密钥"
        );
        store
            .put_channel_keys(&channel.id, &[(owner.id.clone(), "b64-for-owner".into())])
            .unwrap();
        assert_eq!(store.members_missing_keys(&channel.id), vec![bob.id.clone()]);
        assert_eq!(
            store.channel_key_for(&channel.id, &owner.id).unwrap().wrapped_key,
            "b64-for-owner"
        );
        // 覆盖写不会产生第二条
        store
            .put_channel_keys(&channel.id, &[(owner.id.clone(), "rotated".into())])
            .unwrap();
        assert_eq!(store.channel_keys_of(&channel.id).len(), 1);
        assert_eq!(
            store.channel_key_for(&channel.id, &owner.id).unwrap().wrapped_key,
            "rotated"
        );
    }
}
