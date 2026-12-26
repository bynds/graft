use std::{num::NonZero, path::PathBuf, sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    local::fjall_storage::{FjallStorage, FjallStorageErr},
    remote::{RemoteConfig, RemoteErr},
    rt::runtime::{Runtime, RuntimeBuilder},
};

#[derive(Debug, Deserialize, Serialize)]
pub struct GraftConfig {
    /// configuration for the Graft remote
    pub remote: RemoteConfig,

    /// the Graft data directory path
    pub data_dir: PathBuf,

    /// if set, specifies the autosync interval in seconds
    #[serde(default)]
    pub autosync: Option<NonZero<u64>>,

    /// if true, all commits must include leaf hashes — the TOFU grace period is eliminated
    #[serde(default)]
    pub require_leaf_hashes: bool,

    /// if true, only signed logs whose anchor was pinned or that were created
    /// here are fetched, served and written to
    #[serde(default)]
    pub require_signed: bool,
}

#[derive(Debug, Error)]
pub enum InitErr {
    #[error(transparent)]
    IoErr(#[from] std::io::Error),

    #[error(transparent)]
    Storage(#[from] FjallStorageErr),

    #[error(transparent)]
    Remote(#[from] RemoteErr),
}

/// An opinionated but simple setup method. Configures Graft using the
/// provided config, on a Tokio runtime that the returned [`Runtime`] owns and
/// drives on a background thread (see [`Runtime::new`]).
///
/// To run Graft on a Tokio runtime you own, set up the Graft Runtime manually
/// with [`Runtime::new_with_driven_handle`] instead, and keep to its contract.
pub fn setup_graft(config: GraftConfig) -> Result<Runtime, InitErr> {
    let remote = Arc::new(config.remote.build()?);
    let storage = Arc::new(FjallStorage::open(config.data_dir)?);
    let autosync = config.autosync.map(|s| Duration::from_secs(s.get()));
    Ok(RuntimeBuilder::new(remote, storage)
        .autosync(autosync)
        .require_leaf_hashes(config.require_leaf_hashes)
        .require_signed(config.require_signed)
        .build()?)
}
