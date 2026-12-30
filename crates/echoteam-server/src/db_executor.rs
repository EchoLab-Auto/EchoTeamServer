//! 单连接 Store 的异步准入层。许可证跟随阻塞任务，不能随请求取消提前释放。
use std::sync::{
    atomic::{AtomicU64, Ordering::Relaxed},
    Arc,
};
use tokio::{
    sync::Semaphore,
    time::{Duration, Instant},
};

#[derive(Debug)]
pub enum ExecError {
    Busy,
    Worker,
}
impl ExecError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Busy => "db_busy",
            Self::Worker => "db_worker",
        }
    }
    pub fn message(&self) -> &'static str {
        match self {
            Self::Busy => "数据库繁忙，未执行请求",
            Self::Worker => "数据库任务异常，结果未知",
        }
    }
}

pub struct Executor {
    enabled: bool,
    slots: Arc<Semaphore>,
    worker: Arc<Semaphore>,
    started: AtomicU64,
    rejected: AtomicU64,
    wait_ns: AtomicU64,
    ticks: AtomicU64,
    lag_ns: AtomicU64,
    slow_ticks: AtomicU64,
}

impl Executor {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            slots: Arc::new(Semaphore::new(64)),
            worker: Arc::new(Semaphore::new(1)),
            started: AtomicU64::default(),
            rejected: AtomicU64::default(),
            wait_ns: AtomicU64::default(),
            ticks: AtomicU64::default(),
            lag_ns: AtomicU64::default(),
            slow_ticks: AtomicU64::default(),
        }
    }

    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, ExecError> {
        if !self.enabled {
            return Ok(f());
        }
        let start = Instant::now();
        let slot = self.slots.clone().try_acquire_owned().map_err(|_| {
            self.rejected.fetch_add(1, Relaxed);
            ExecError::Busy
        })?;
        let worker = self
            .worker
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ExecError::Worker)?;
        self.wait_ns
            .fetch_add(start.elapsed().as_nanos() as u64, Relaxed);
        self.started.fetch_add(1, Relaxed);
        tokio::task::spawn_blocking(move || {
            let _permits = (slot, worker);
            f()
        })
        .await
        .map_err(|error| {
            tracing::error!(%error, "数据库阻塞任务异常");
            ExecError::Worker
        })
    }

    pub fn monitor(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let deadline = Instant::now() + Duration::from_millis(10);
                tokio::time::sleep_until(deadline).await;
                let Some(db) = weak.upgrade() else { break };
                let lag = deadline.elapsed();
                db.ticks.fetch_add(1, Relaxed);
                db.lag_ns.fetch_add(lag.as_nanos() as u64, Relaxed);
                if lag >= Duration::from_millis(5) {
                    db.slow_ticks.fetch_add(1, Relaxed);
                }
            }
        });
    }

    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({"enabled": self.enabled,"started":self.started.load(Relaxed),
            "rejected": self.rejected.load(Relaxed),"wait_ns":self.wait_ns.load(Relaxed),
            "ticks":self.ticks.load(Relaxed),"lag_ns":self.lag_ns.load(Relaxed),"slow_ticks":self.slow_ticks.load(Relaxed)})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancellation_does_not_free_running_slot() {
        let db = Arc::new(Executor::new(true));
        let (ready, started) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let copy = db.clone();
        let job = tokio::spawn(async move {
            copy.run(move || {
                ready.send(()).unwrap();
                wait.recv_timeout(std::time::Duration::from_secs(3))
                    .unwrap();
            })
            .await
        });
        started.await.unwrap();
        job.abort();
        let _ = job.await;
        assert_eq!(db.worker.available_permits(), 0);
        let held = db.slots.try_acquire_many(63).unwrap();
        assert!(matches!(
            db.run(|| panic!("must not execute")).await,
            Err(ExecError::Busy)
        ));
        drop(held);
        release.send(()).unwrap();
        assert_eq!(db.run(|| 42).await.unwrap(), 42);
    }
}
