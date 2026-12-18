use std::{collections::HashSet, fmt::Debug, sync::Arc};

use crate::core::{VolumeId, lsn::LSN};
use futures::stream::FuturesUnordered;
use tokio::time::Interval;
use tokio_stream::StreamExt;
use tryiter::TryIteratorExt;

use crate::{
    GraftErr,
    local::fjall_storage::FjallStorage,
    remote::Remote,
    rt::{
        action::{Action, FetchLog, RemoteCommit},
        task::{Result, Task},
    },
};

pub struct AutosyncTask {
    ticker: Interval,
    require_leaf_hashes: bool,
}

impl AutosyncTask {
    pub fn new(ticker: Interval, require_leaf_hashes: bool) -> Self {
        Self { ticker, require_leaf_hashes }
    }
}

impl Debug for AutosyncTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutosyncTask")
            .field("interval", &self.ticker.period())
            .finish()
    }
}

impl Task for AutosyncTask {
    const NAME: &'static str = "autosync";

    async fn run(&mut self, storage: Arc<FjallStorage>, remote: Arc<Remote>) -> Result<()> {
        loop {
            // wait for the next tick
            self.ticker.tick().await;

            enum Subtask {
                Push { vid: VolumeId },
                Pull { vid: VolumeId },
            }

            let mut fetches = HashSet::new();
            // a set of actions to execute
            let mut actions = vec![];

            // collect actions
            {
                let reader = storage.read();
                let mut volumes = reader.iter_volumes().map_err(GraftErr::from);
                while let Some(volume) = volumes.try_next()? {
                    let latest_local = reader.latest_lsn(&volume.local)?;
                    let latest_remote = reader.latest_lsn(&volume.remote)?;
                    let local_changes = volume.local_changes(latest_local).is_some();
                    let remote_changes = volume.remote_changes(latest_remote).is_some();

                    if volume.pending_commit().is_some() {
                        // An interrupted push looks like divergence once its
                        // commit has been fetched. Recovery runs first.
                        fetches.insert(volume.remote);
                        actions.push(Subtask::Push { vid: volume.vid })
                    } else if remote_changes && local_changes {
                        // volume has diverged and requires user/app intervention
                    } else if remote_changes {
                        actions.push(Subtask::Pull { vid: volume.vid })
                    } else if local_changes {
                        fetches.insert(volume.remote);
                        actions.push(Subtask::Push { vid: volume.vid })
                    } else {
                        fetches.insert(volume.remote);
                        actions.push(Subtask::Pull { vid: volume.vid });
                    }
                }
            }

            // execute all scheduled fetches
            let require_leaf_hashes = self.require_leaf_hashes;
            let mut futures: FuturesUnordered<_> = fetches
                .into_iter()
                .map(|log| {
                    FetchLog {
                        log,
                        max_lsn: None,
                        leaf_hash_min_lsn: require_leaf_hashes.then_some(LSN::FIRST),
                    }
                    .run(storage.clone(), remote.clone())
                })
                .collect();
            while let Some(result) = futures.next().await {
                if let Err(err) = result {
                    tracing::error!("Autosync fetch failed: {:?}", err);
                }
            }

            // execute all scheduled actions. Each takes its volume's sync
            // lock, as a synchronous push or pull does. A volume whose lock is
            // held (a push or pull in progress) is skipped and retried on the
            // next tick, so one busy volume never delays the others or the
            // next tick.
            let mut futures: FuturesUnordered<_> = actions
                .into_iter()
                .map(|action| async {
                    let vid = match &action {
                        Subtask::Push { vid } | Subtask::Pull { vid } => vid.clone(),
                    };
                    let Ok(sync_guard) = storage.volume_sync_lock(&vid).try_lock_owned() else {
                        tracing::debug!(?vid, "Autosync skipped a busy volume");
                        return Ok(());
                    };
                    match action {
                        Subtask::Push { vid } => {
                            RemoteCommit { vid, require_leaf_hashes }
                                .run_locked(&storage, &remote, sync_guard)
                                .await
                        }
                        Subtask::Pull { vid } => {
                            let result = storage.read_write().sync_remote_to_local(vid);
                            drop(sync_guard);
                            Ok(result?)
                        }
                    }
                })
                .collect();
            while let Some(result) = futures.next().await {
                if let Err(err) = result {
                    tracing::error!("Autosync action failed: {:?}", err);
                }
            }
        }
    }
}
