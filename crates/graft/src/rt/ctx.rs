//! What actions and background tasks work with.

use std::sync::{Arc, atomic::AtomicBool};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{
    local::fjall_storage::FjallStorage,
    remote::Remote,
    rt::notify::{SyncHint, SyncNotifier},
    trust::{head_source::HeadSource, signer::CommitSigner, signing::SigningConfig},
};

/// Settings of a runtime, fixed when it is built.
#[derive(Debug, Clone, Default)]
pub struct RuntimeConfig {
    /// Every commit must include leaf hashes.
    pub require_leaf_hashes: bool,

    /// Only signed logs with a known anchor are used. The store enforces it:
    /// see `FjallStorage::require_signed`.
    pub require_signed: bool,

    pub signing: SigningConfig,
    #[cfg(any(test, feature = "testutil"))]
    pub(crate) legacy_fixture: bool,
}

impl RuntimeConfig {
    pub(crate) fn legacy_fixture(&self) -> bool {
        #[cfg(any(test, feature = "testutil"))]
        {
            self.legacy_fixture
        }
        #[cfg(not(any(test, feature = "testutil")))]
        {
            false
        }
    }
}

/// Shared by every action and task of one runtime. It does not refer to the
/// runtime itself, so a task that holds it does not keep the runtime alive.
#[derive(Debug)]
#[allow(
    dead_code,
    reason = "notifier, head_source and hints are carried for features to come"
)]
pub struct RtCtx {
    pub storage: Arc<FjallStorage>,
    pub remote: Arc<Remote>,
    pub config: Arc<RuntimeConfig>,
    /// Whether local commits are synced. Not in the config: it can be changed.
    pub sync_local_commits: AtomicBool,
    /// Whether a pull moves a volume to the successor of its log. It can be
    /// changed as well.
    #[cfg(feature = "follow-successors")]
    pub follow_successors: AtomicBool,
    #[cfg(feature = "follow-successors")]
    pub failed_follows: crate::rt::action::FailedFollows,
    /// The volumes on a log that was retired whose newest pages were deleted before
    /// the volume got them. Nothing brings those back.
    pub ends_gone: parking_lot::Mutex<Vec<crate::core::VolumeId>>,
    pub signer: Option<Arc<dyn CommitSigner>>,
    pub notifier: Option<Arc<dyn SyncNotifier>>,
    pub head_source: Option<Arc<dyn HeadSource>>,
    pub hints: mpsc::Sender<SyncHint>,
    /// Fires when the runtime shuts down. Background tasks must then return.
    pub cancel: CancellationToken,
}

#[cfg(test)]
impl RtCtx {
    /// A context for running an action without a runtime.
    pub fn for_test(storage: Arc<FjallStorage>, remote: Arc<Remote>) -> Self {
        Self {
            storage,
            remote,
            config: Arc::default(),
            sync_local_commits: AtomicBool::new(false),
            #[cfg(feature = "follow-successors")]
            follow_successors: AtomicBool::new(false),
            #[cfg(feature = "follow-successors")]
            failed_follows: Default::default(),
            ends_gone: Default::default(),
            signer: None,
            notifier: None,
            head_source: None,
            hints: mpsc::channel(1).0,
            cancel: CancellationToken::new(),
        }
    }
}
