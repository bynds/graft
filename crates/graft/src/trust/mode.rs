//! What a client knows about who may write to a log.

use super::{
    blocked::BlockedSlot,
    head::{HeadFinding, HeadMark},
    key::fingerprint,
    payload::Succession,
    state::TrustState,
};
use crate::core::lsn::LSN;

/// Whether a log is known to be signed. Every remote log is in one of these
/// modes on every client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogMode {
    /// No anchor is known. The log has only unsigned commits so far.
    #[default]
    Unpinned,

    /// The anchor was pinned, but no genesis with this anchor has been
    /// verified yet. Nothing that is stored of the log is shown to anyone.
    Expecting { anchor: [u8; 32] },

    /// The genesis at `genesis_lsn` was verified, and so was every commit
    /// that is stored after it.
    Signed {
        anchor: [u8; 32],
        source: AnchorSource,
        genesis_lsn: LSN,
    },
}

/// Where the anchor of a signed log came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorSource {
    /// Someone pinned it.
    Configured,
    /// The first genesis that was fetched is taken to be the right one.
    FirstUse,
    /// This client created the genesis.
    LocalGenesis,
}

impl LogMode {
    pub fn anchor(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Unpinned => None,
            Self::Expecting { anchor } | Self::Signed { anchor, .. } => Some(anchor),
        }
    }

    pub fn is_signed(&self) -> bool {
        matches!(self, Self::Signed { .. })
    }
}

/// What is known about the keys of a log, and about how long it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogTrustInfo {
    pub mode: LogMode,
    /// The keys and the policy after the newest stored commit. Present if the
    /// log is signed.
    pub state: Option<TrustState>,
    /// Where the log was blocked when it was last fetched, if it was.
    pub blocked: Option<BlockedSlot>,
    /// The commit that the log must turn out to have before anything of it is
    /// shown. Gone once that commit is stored.
    pub pin: Option<HeadMark>,
    /// The newest pinned commit that the log turned out to have. A volume is
    /// not shown until it has been pulled at least that far.
    pub floor: Option<LSN>,
    /// Why the last fetch since the store was opened did not reach `pin`.
    pub finding: Option<HeadFinding>,
    /// The log that continues this one, if this one has ended. Known from its
    /// last commit, or, if it was deleted before that was fetched, from the
    /// deletion record.
    pub retired: Option<Succession>,
}

impl LogTrustInfo {
    /// The form of the anchor that two people compare when one gives the
    /// other access to a log.
    pub fn anchor_fingerprint(&self) -> Option<String> {
        self.mode.anchor().map(fingerprint)
    }

    /// Whether the log is known to have a commit that is not stored yet.
    pub fn is_behind(&self) -> bool {
        self.pin.is_some()
    }

    /// Whether the remote was found to have another commit where the pinned
    /// one belongs. One of the two is wrong, and this client cannot tell which.
    pub fn is_disputed(&self) -> bool {
        self.finding == Some(HeadFinding::Conflict)
    }
}

/// What an audit found out about the signatures of a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAudit {
    pub mode: LogMode,
    /// How many signed commits were verified again, the genesis included.
    pub signed_commits: u64,
    /// The keys that may sign the next commit.
    pub keys_usable: usize,
    pub keys_revoked: usize,
}
