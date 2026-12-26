//! The interface to a service that knows the newest commit of a log.

use std::fmt::Debug;

/// Tells how far a log has come, independently of the store that holds it.
///
/// A placeholder without methods: nothing asks a head source yet. It exists
/// so that one can be passed to the runtime and its actions.
pub trait HeadSource: Debug + Send + Sync + 'static {}
