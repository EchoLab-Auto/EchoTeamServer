//! 每条连接只保留一个连续段。所有非增量帧都是顺序屏障。
use super::AgentInbound as Frame;
use tokio::time::{Duration, Instant};

const LIMIT: usize = 128;
const WINDOW: Duration = Duration::from_millis(40);

#[derive(Default)]
pub(super) struct Buffer {
    last: Option<(String, usize)>,
    pending: Option<(Instant, Frame)>,
}

impl Buffer {
    pub fn cancel(&mut self, id: &str) {
        if self.last.as_ref().is_some_and(|(task, _)| task == id) {
            self.last = None;
            self.pending = None;
        }
    }

    pub fn flush(&mut self) -> Option<Frame> {
        self.pending.take().map(|(_, frame)| frame)
    }

    pub async fn deadline(&self) {
        match &self.pending {
            Some((until, _)) => tokio::time::sleep_until(*until).await,
            None => std::future::pending().await,
        }
    }

    pub fn push(&mut self, frame: Frame) -> [Option<Frame>; 2] {
        let Frame::Delta {
            task_id,
            block_index,
            delta,
        } = &frame
        else {
            self.last = None;
            return [self.flush(), Some(frame)];
        };
        if !self
            .last
            .as_ref()
            .is_some_and(|(id, i)| id == task_id && i == block_index)
        {
            self.last = Some((task_id.clone(), *block_index));
            return [self.flush(), Some(frame)];
        }
        let now = Instant::now();
        if let Some((until, Frame::Delta { delta: text, .. })) = &mut self.pending {
            if now >= *until || text.len() + delta.len() > LIMIT {
                return [self.flush(), Some(frame)];
            }
            text.push_str(delta);
            if text.len() == LIMIT {
                return [self.flush(), None];
            }
        } else if delta.len() >= LIMIT {
            return [Some(frame), None];
        } else {
            self.pending = Some((now + WINDOW, frame));
        }
        [None, None]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn d(i: usize, text: &str) -> Frame {
        Frame::Delta {
            task_id: "a".into(),
            block_index: i,
            delta: text.into(),
        }
    }
    #[test]
    fn boundaries() {
        let mut b = Buffer::default();
        assert_eq!(b.push(d(0, "首")), [None, Some(d(0, "首"))]);
        b.push(d(0, "中"));
        b.push(d(0, "文"));
        assert_eq!(b.push(d(1, "新")), [Some(d(0, "中文")), Some(d(1, "新"))]);
        b.push(d(1, "尾"));
        let end = Frame::End {
            task_id: "a".into(),
        };
        assert_eq!(b.push(end.clone()), [Some(d(1, "尾")), Some(end)]);
        b.push(d(0, "x"));
        b.push(d(0, "y"));
        b.cancel("a");
        assert!(b.flush().is_none());
    }
    #[tokio::test]
    async fn idle_flush_and_limit() {
        let mut b = Buffer::default();
        b.push(d(0, "first"));
        b.push(d(0, "slow"));
        tokio::time::timeout(Duration::from_secs(1), b.deadline())
            .await
            .unwrap();
        assert_eq!(b.flush(), Some(d(0, "slow")));
        b.push(d(0, &"x".repeat(64)));
        assert_eq!(
            b.push(d(0, &"x".repeat(64)))[0],
            Some(d(0, &"x".repeat(128)))
        );
    }
}
