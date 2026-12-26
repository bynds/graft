use std::fmt::Debug;
use tracing::Instrument;

use crate::{GraftErr, rt::ctx::RtCtx};

pub mod autosync;

pub type Result<T> = std::result::Result<T, GraftErr>;

/// A long running stateful async background task.
pub trait Task: Debug {
    const NAME: &'static str;

    /// Run the task. When the runtime shuts down, the future is dropped at its
    /// next await point.
    fn run(&mut self, ctx: &RtCtx) -> impl Future<Output = Result<()>> + Send;

    /// Decide whether or not to restart the task on error.
    #[allow(unused_variables)]
    fn should_restart(&self, err: &GraftErr) -> bool {
        true
    }
}

/// Supervise a long running task.
/// If the task completes, this function will also complete.
/// If the task fails, `T::should_restart` is consulted.
/// If the runtime shuts down, the task is dropped and this function returns.
pub async fn supervise<T: Task>(ctx: &RtCtx, task: T) -> Result<()> {
    ctx.cancel
        .run_until_cancelled(run_with_restarts(ctx, task))
        .await
        .unwrap_or(Ok(()))
}

async fn run_with_restarts<T: Task>(ctx: &RtCtx, mut task: T) -> Result<()> {
    for restarts in 0usize.. {
        let span = tracing::debug_span!("task", t = T::NAME, r = restarts);
        match task.run(ctx).instrument(span).await {
            Ok(()) => {
                tracing::debug!("task {:?} completed without error; shutting down", task);
                break;
            }
            Err(err) => {
                tracing::error!("task {:?} failed: {:?}", task, err);
                if !task.should_restart(&err) {
                    return Err(err);
                }
            }
        }
        tracing::debug!("restarting task {:?}", task);
    }
    Ok(())
}
