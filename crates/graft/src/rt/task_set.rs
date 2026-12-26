//! Ownership of the runtime's background tasks.

use std::{sync::Arc, time::Duration};

use tokio::{runtime::Handle, sync::Mutex, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

/// How long a shutdown waits for tasks to return before it aborts them.
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// The background tasks of one runtime, and the token that stops them.
///
/// Dropping it cancels the tasks without waiting for them.
#[derive(Debug)]
pub struct TaskSet {
    cancel: CancellationToken,
    /// Locked for the whole of a shutdown, so that a second one waits for the
    /// tasks as well.
    tasks: Arc<Mutex<JoinSet<()>>>,
}

impl TaskSet {
    pub fn new(cancel: CancellationToken) -> Self {
        Self { cancel, tasks: Arc::default() }
    }

    /// Spawns `task` on the runtime behind `handle`. It must return promptly
    /// once the token of this set is cancelled.
    ///
    /// All tasks are spawned before the runtime is handed out, hence `&mut`.
    pub fn spawn_on<F>(&mut self, handle: &Handle, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        Arc::get_mut(&mut self.tasks)
            .expect("BUG: a task is spawned while the set shuts down")
            .get_mut()
            .spawn_on(task, handle);
    }

    /// Tells the tasks to return.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Cancels the tasks when polled and waits until all have returned. Those
    /// that have not after [`SHUTDOWN_TIMEOUT`] are aborted, which takes
    /// effect at their next await point and is not waited for.
    pub fn shutdown(&self) -> impl Future<Output = ()> + Send + 'static {
        let (cancel, tasks) = (self.cancel.clone(), self.tasks.clone());
        async move {
            cancel.cancel();
            let mut tasks = tasks.lock().await;
            // Without tasks no timer is needed, which the Tokio runtime of an
            // embedder may not have.
            if tasks.is_empty() {
                return;
            }
            let join_all = async {
                while let Some(result) = tasks.join_next().await {
                    if let Err(err) = result {
                        tracing::error!("background task failed: {err}");
                    }
                }
            };
            if timeout(SHUTDOWN_TIMEOUT, join_all).await.is_err() {
                tracing::warn!(
                    "{} background tasks did not stop in time; aborting them",
                    tasks.len()
                );
                tasks.abort_all();
                tasks.detach_all();
            }
        }
    }
}

impl Drop for TaskSet {
    fn drop(&mut self) {
        self.cancel.cancel();
        // A `JoinSet` aborts its tasks when dropped. Let them return by
        // themselves instead.
        if let Ok(mut tasks) = self.tasks.try_lock() {
            tasks.detach_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{sync::oneshot, time::Instant};

    #[tokio::test(start_paused = true)]
    async fn shutdown_waits_for_tasks_then_aborts_them() {
        let cancel = CancellationToken::new();
        let mut set = TaskSet::new(cancel.clone());
        let (done_tx, mut done_rx) = oneshot::channel();
        set.spawn_on(&Handle::current(), async move {
            cancel.cancelled().await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            done_tx.send(()).unwrap();
        });
        // Ignores the token. Its sender is dropped with it.
        let (stuck_tx, stuck_rx) = oneshot::channel::<()>();
        set.spawn_on(&Handle::current(), async move {
            let _stuck_tx = stuck_tx;
            std::future::pending().await
        });

        let start = Instant::now();
        set.shutdown().await;
        assert_eq!(start.elapsed(), SHUTDOWN_TIMEOUT);
        done_rx.try_recv().expect("the cooperative task returned");
        assert!(stuck_rx.await.is_err(), "the stuck task was aborted");

        // Nothing is left to wait for.
        let start = Instant::now();
        set.shutdown().await;
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn drop_cancels_without_aborting() {
        let cancel = CancellationToken::new();
        let mut set = TaskSet::new(cancel.clone());
        let (done_tx, done_rx) = oneshot::channel();
        set.spawn_on(&Handle::current(), async move {
            cancel.cancelled().await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            done_tx.send(()).unwrap();
        });
        drop(set);
        done_rx.await.expect("the task ran to its end");
    }
}
