//! Identifies a request to change who may write to a log, so that it can be
//! repeated.

use std::fmt::{self, Debug, Display};

use crate::core::lsn::LSN;

/// Chosen by the caller, or at random. A caller that does not know whether a
/// request was carried out repeats it with the same id, also after a restart.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId([u8; 16]);

impl RequestId {
    pub fn random() -> Self {
        Self(rand::random())
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl From<[u8; 16]> for RequestId {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

/// Lowercase hex.
impl Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestId({self})")
    }
}

/// What a request came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustOutcome {
    pub request_id: RequestId,
    /// The commit that this request wrote. `None` if there was nothing to
    /// change.
    pub committed: Option<LSN>,
    /// The newest commit of the log when the request was done.
    pub head: LSN,
}
