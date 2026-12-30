//! agent_tasks 自身就是事务 outbox：pending 部分索引只包含未尝试投递的任务。
//! 先持久化 dispatching 再触碰 Hub；哪怕在两步之间退出也宁可中断，不重放。
use super::{Store, StoreError};
use crate::id::{mint, now_millis};
use rusqlite::params;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS agent_tasks (
 task_id TEXT PRIMARY KEY,
 trigger_message_id TEXT NOT NULL,
 agent_id TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('pending','dispatching','accepted','running','completed','failed','interrupted')),
 created_at INTEGER NOT NULL,
 updated_at INTEGER NOT NULL,
 UNIQUE(trigger_message_id,agent_id)
);
CREATE INDEX IF NOT EXISTS agent_dispatch_outbox ON agent_tasks(created_at) WHERE status='pending';
";

pub struct PendingTask {
    pub task_id: String,
    pub trigger_message_id: String,
    pub agent_id: String,
}

pub(super) fn enqueue(
    tx: &rusqlite::Transaction<'_>,
    message_id: &str,
    agent_id: &str,
) -> Result<(), StoreError> {
    tx.execute("INSERT INTO agent_tasks(task_id,trigger_message_id,agent_id,status,created_at,updated_at) VALUES (?1,?2,?3,'pending',?4,?4)",params![mint("tsk"),message_id,agent_id,now_millis()])?;
    Ok(())
}

impl Store {
    /// 仅在独占服务启动、接收连接之前调用一次，避免后台扫描抢占实时派发。
    pub fn recover_tasks(&self) -> Result<Vec<PendingTask>, StoreError> {
        self.tx(|tx| {
            tx.execute("UPDATE agent_tasks SET status='interrupted',updated_at=?1 WHERE status IN ('dispatching','accepted','running')",[now_millis()])?;
            let mut stmt=tx.prepare("SELECT task_id,trigger_message_id,agent_id FROM agent_tasks WHERE status='pending' ORDER BY created_at,rowid")?;
            let rows=stmt.query_map([],|r|Ok(PendingTask{task_id:r.get(0)?,trigger_message_id:r.get(1)?,agent_id:r.get(2)?}))?;
            Ok(rows.collect::<Result<_,_>>()?)
        })
    }

    /// 人类路径只能认领提交时已选中的目标；Agent 链式触发直接记为开始派发。
    pub fn begin_dispatch(
        &self,
        message_id: &str,
        agent_id: &str,
        human: bool,
    ) -> Result<Option<String>, StoreError> {
        use rusqlite::OptionalExtension;
        // RETURNING 的首行不代表提交成功；显式事务确认 COMMIT 后才能向 Hub 投递。
        self.tx(|tx| {
            let now = now_millis();
            if human {
                Ok(tx.query_row(
                    "UPDATE agent_tasks SET status='dispatching', updated_at=?3
                     WHERE trigger_message_id=?1 AND agent_id=?2 AND status='pending'
                     RETURNING task_id",
                    params![message_id, agent_id, now], |r| r.get(0),
                ).optional()?)
            } else {
                let id = mint("tsk");
                let n = tx.execute(
                    "INSERT INTO agent_tasks(task_id,trigger_message_id,agent_id,status,created_at,updated_at)
                     VALUES (?1,?2,?3,'dispatching',?4,?4) ON CONFLICT(trigger_message_id,agent_id) DO NOTHING",
                    params![id, message_id, agent_id, now],
                )?;
                Ok((n == 1).then_some(id))
            }
        })
    }

    pub fn discard_pending(&self, message_id: &str, agent_id: &str) -> Result<(), StoreError> {
        self.conn().execute("UPDATE agent_tasks SET status='failed',updated_at=?3 WHERE trigger_message_id=?1 AND agent_id=?2 AND status='pending'",params![message_id,agent_id,now_millis()])?;
        Ok(())
    }

    /// 允许旧 Agent 跳过确认；迟到帧不得回退状态或覆盖终态。
    pub fn set_task_status(&self, task_id: &str, status: &str) -> Result<(), StoreError> {
        if !matches!(
            status,
            "accepted" | "running" | "completed" | "failed" | "interrupted"
        ) {
            return Err(StoreError::Rejected(format!("未知任务状态 {status}")));
        }
        self.conn().execute(
            "UPDATE agent_tasks SET status=?2,updated_at=?3 WHERE task_id=?1 AND
            (status='dispatching' OR (status='accepted' AND ?2!='accepted') OR
            (status='running' AND ?2 IN ('completed','failed','interrupted')))",
            params![task_id, status, now_millis()],
        )?;
        Ok(())
    }

    /// 按触发消息序号倒序。只读元数据，不反序列化正文，也不推进已读。
    pub fn channel_tasks(&self, channel: &str, limit: usize) -> Result<Vec<TaskSummary>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT t.task_id,t.trigger_message_id,t.agent_id,t.status,t.created_at,t.updated_at
             FROM messages m JOIN agent_tasks t ON t.trigger_message_id=m.id
             WHERE m.channel_id=?1 AND m.deleted_at IS NULL
             ORDER BY m.seq DESC,t.agent_id LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![channel, limit.clamp(1, 100)], |r| {
            Ok(TaskSummary {
                task_id: r.get(0)?,
                trigger_message_id: r.get(1)?,
                agent_id: r.get(2)?,
                status: r.get(3)?,
                created_at: r.get(4)?,
                updated_at: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[derive(serde::Serialize)]
pub struct TaskSummary {
    pub task_id: String,
    pub trigger_message_id: String,
    pub agent_id: String,
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Block, MessageMeta, MessageState};
    use crate::store::NewMessage;

    #[test]
    fn restart_only_recovers_unclaimed_targets() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::open(Some(dir.path().join("tasks.db"))).unwrap();
        let store = open();
        let (ws, owner, ch) = store.bootstrap_workspace("T", "admin", "pw").unwrap();
        let insert = |targets: &[String]| {
            store.insert_with_dispatch(
                &ws.id,
                &ch.id,
                &owner.id,
                vec![Block::text("hi")],
                MessageState::Final,
                NewMessage {
                    meta: MessageMeta {
                        client_msg_id: Some("one".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                &[],
                targets,
            )
        };
        // 第二个目标违反唯一约束，消息、seq 和第一个意图一起回滚。
        assert!(insert(&["a".into(), "a".into()]).is_err());
        let targets = ["a", "b", "c", "d", "e"].map(String::from);
        let write = insert(&targets).unwrap();
        assert!(write.inserted);
        assert_eq!(write.message.seq, 1);
        assert!(!insert(&["new".into()]).unwrap().inserted);
        store
            .insert_message_once(
                &ws.id,
                &ch.id,
                &owner.id,
                vec![Block::text("no intent")],
                MessageState::Final,
                Default::default(),
            )
            .unwrap();
        let mid = write.message.id;
        for (agent, status) in [
            ("a", None),
            ("b", Some("accepted")),
            ("c", Some("running")),
            ("d", Some("completed")),
        ] {
            let id = store.begin_dispatch(&mid, agent, true).unwrap().unwrap();
            assert!(store.begin_dispatch(&mid, agent, true).unwrap().is_none());
            if let Some(value) = status {
                store.set_task_status(&id, value).unwrap();
            }
            if agent == "d" {
                store.set_task_status(&id, "failed").unwrap();
            }
        }
        drop(store);
        let store = open();
        let pending = store.recover_tasks().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].agent_id, "e");
        assert_eq!(
            store.begin_dispatch(&mid, "e", true).unwrap().unwrap(),
            pending[0].task_id
        );
        assert!(store.recover_tasks().unwrap().is_empty());
        for agent in targets {
            let status: String = store
                .conn()
                .query_row(
                    "SELECT status FROM agent_tasks WHERE agent_id=?1",
                    [&agent],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                status,
                if agent == "d" {
                    "completed"
                } else {
                    "interrupted"
                }
            );
        }
    }
}
