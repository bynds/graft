//! Work that blocks its thread: file I/O and segment building.

/// Runs `work` without holding up the other tasks of the Tokio runtime, where
/// there is a thread to run it on.
///
/// Natively it runs on Tokio's blocking pool, and keeps running if the
/// returned future is dropped. A wasm target has one thread, so there it runs
/// inside this call; nothing else could make progress meanwhile.
///
/// A panic in `work` is resumed on the caller's thread.
pub(crate) async fn run_blocking<T, F>(work: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    #[cfg(target_family = "wasm")]
    return work();
    #[cfg(not(target_family = "wasm"))]
    match tokio::task::spawn_blocking(work).await {
        Ok(output) => output,
        Err(err) => match err.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // Only a task that never started is cancelled, when the runtime
            // shuts down; this future is then dropped as well.
            Err(err) => panic!("blocking task was cancelled: {err}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn returns_the_result() {
        assert_eq!(run_blocking(|| 6 * 7).await, 42);
    }

    #[cfg(panic = "unwind")]
    #[tokio::test]
    #[should_panic = "work failed"]
    async fn resumes_a_panic() {
        run_blocking(|| panic!("work failed")).await
    }
}
