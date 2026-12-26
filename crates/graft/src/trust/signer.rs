//! The interface through which a host signs commits.

use std::fmt::Debug;

use bytes::Bytes;
use futures::future::BoxFuture;
use thiserror::Error;

use super::key::PublicKeyRecord;

/// Signs commits with a key that Graft itself never holds.
///
/// The key must be made for this and be used for nothing else. Something that
/// signs other messages with it could be made to sign a commit.
///
/// A signature has the form described in [`alg`](super::alg): the ML-DSA-65
/// signature, then the classical one. The P-256 component signs the SHA-256
/// hash of the message. Most platform interfaces compute that hash themselves,
/// so give them the message, not its hash. They return a DER signature, which
/// [`p256_signature_from_der`](super::alg::p256_signature_from_der) converts.
///
/// Graft checks every signature before it uses it.
pub trait CommitSigner: Debug + Send + Sync + 'static {
    /// The public key, which never changes.
    fn public_key(&self) -> PublicKeyRecord;

    /// Signs `message`, which is always the result of
    /// [`commit_message`](super::commit_message).
    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Bytes, SignErr>>;
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SignErr {
    /// The key cannot be used now: the device is locked, or its owner
    /// declined. Trying again can help.
    #[error("the signing key is not available: {0}")]
    Unavailable(String),

    #[error("signing failed: {0}")]
    Failed(String),

    /// The signer was asked and will have the signature later. Nothing waits
    /// for such a signer yet: [`LogicalErr::SignerCannotWait`](crate::LogicalErr).
    #[error("the signature is not there yet")]
    Pending,
}
