//! The interface through which a host signs commits.

use std::fmt::Debug;

/// Signs commits with a key that Graft itself never holds.
///
/// A placeholder without methods: nothing signs commits yet. It exists so that
/// a signer can be passed to the runtime and its actions.
pub trait CommitSigner: Debug + Send + Sync + 'static {}
