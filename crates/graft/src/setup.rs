use std::{num::NonZero, path::PathBuf, sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(feature = "signer-software")]
use crate::trust::key_file::{KeyFileErr, SecretKeyFile};
use crate::{
    local::fjall_storage::{FjallStorage, FjallStorageErr},
    remote::{RemoteConfig, RemoteErr},
    rt::runtime::{Runtime, RuntimeBuilder},
    trust::{signer::CommitSigner, signing::SigningConfig},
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

    /// if true, local commits are synced to disk before they are acknowledged
    #[serde(default)]
    pub sync_local_commits: bool,

    /// if true, a pull moves a volume whose log was retired to the log that
    /// continues it
    #[serde(default)]
    pub follow_successors: bool,

    /// how this client signs, and whether it creates signed logs
    #[serde(default)]
    pub signing: SigningConfig,
}

#[derive(Debug, Error)]
pub enum InitErr {
    #[error(transparent)]
    IoErr(#[from] std::io::Error),

    #[error(transparent)]
    Storage(#[from] FjallStorageErr),

    #[error(transparent)]
    Remote(#[from] RemoteErr),

    #[cfg(feature = "signer-software")]
    #[error("signing.key_file: {0}")]
    KeyFile(#[from] KeyFileErr),
}

/// An opinionated but simple setup method. Configures Graft using the
/// provided config, on a Tokio runtime that the returned [`Runtime`] owns and
/// drives on a background thread (see [`Runtime::new`]).
///
/// To run Graft on a Tokio runtime you own, set up the Graft Runtime manually
/// with [`Runtime::new_with_driven_handle`] instead, and keep to its contract.
pub fn setup_graft(config: GraftConfig) -> Result<Runtime, InitErr> {
    let signer = load_signer(&config.signing)?;
    let remote = Arc::new(config.remote.build()?);
    let storage = Arc::new(FjallStorage::open(config.data_dir)?);
    let autosync = config.autosync.map(|s| Duration::from_secs(s.get()));
    let mut builder = RuntimeBuilder::new(remote, storage)
        .autosync(autosync)
        .require_leaf_hashes(config.require_leaf_hashes)
        .require_signed(config.require_signed)
        .sync_local_commits(config.sync_local_commits)
        .signing(config.signing);
    if let Some(signer) = signer {
        builder = builder.signer(signer);
    }
    #[cfg(feature = "follow-successors")]
    {
        builder = builder.follow_successors(config.follow_successors);
    }
    #[cfg(not(feature = "follow-successors"))]
    if config.follow_successors {
        let reason = "follow_successors is set, but this build of Graft cannot do that";
        return Err(std::io::Error::new(std::io::ErrorKind::Unsupported, reason).into());
    }
    Ok(builder.build()?)
}

/// Reads the key file, if one is configured.
fn load_signer(signing: &SigningConfig) -> Result<Option<Arc<dyn CommitSigner>>, InitErr> {
    let Some(path) = &signing.key_file else {
        return Ok(None);
    };
    #[cfg(feature = "signer-software")]
    return Ok(Some(Arc::new(SecretKeyFile::load(path)?)));
    #[cfg(not(feature = "signer-software"))]
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "signing.key_file is {}, but this build of Graft cannot sign in software",
            path.display()
        ),
    )
    .into())
}
