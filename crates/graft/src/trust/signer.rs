//! The interface through which a host signs commits.

use std::fmt::Debug;

use bytes::Bytes;
use futures::future::BoxFuture;
use thiserror::Error;

use super::{
    COMMIT_MESSAGE_LEN,
    alg::SigAlg,
    commit_message,
    key::{KeyRecord, PublicKeyRecord},
};
use crate::{
    GraftErr, LogicalErr,
    core::commit::{Commit, CommitSignature, v2_hash_of_preimage},
};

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

    /// Signs `message`. Graft may ask from a background task, and once for each
    /// commit of a push. Nothing is uploaded or recorded before it has the
    /// signature. The message is always the result of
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

/// Names `key` as the signer of a commit that is complete otherwise, and
/// computes its hash, which covers that. The signature is zeros of the right
/// length, so the commit has its final size.
pub(crate) fn seal(mut commit: Commit, key: &KeyRecord) -> Result<Commit, LogicalErr> {
    let not_authorised = || LogicalErr::SignerNotAuthorised { commit: commit.logref() };
    let alg = SigAlg::try_from(key.alg).map_err(|_| not_authorised())?;
    let key_id = key.key_id().map_err(|_| not_authorised())?;
    commit.signature = Some(CommitSignature {
        alg: key.alg,
        key_id: Bytes::copy_from_slice(key_id.as_bytes()),
        sig: vec![0; alg.signature_len()].into(),
    });
    commit.commit_hash = Some(v2_hash_of_preimage(&commit.v2_preimage()?));
    Ok(commit)
}

/// What the signer has to sign for a sealed commit.
fn message_of(commit: &Commit) -> Result<[u8; COMMIT_MESSAGE_LEN], SignErr> {
    let hash = commit
        .commit_hash
        .clone()
        .ok_or_else(|| SignErr::Failed("the commit has no hash".into()))?;
    Ok(commit_message(&hash.into()))
}

/// Puts a signature into a sealed commit, if it is one by `key`.
fn attach(mut commit: Commit, key: &KeyRecord, signature: Bytes) -> Result<Commit, SignErr> {
    if let Some(field) = &mut commit.signature {
        field.sig = signature;
    }
    commit
        .verify_v2_signature(key)
        .map_err(|_| SignErr::Failed("the signer returned a signature that is not valid".into()))?;
    Ok(commit)
}

/// Has a commit signed that was sealed for `key`, and checks the signature.
pub(crate) async fn sign_sealed(
    signer: Option<&dyn CommitSigner>,
    commit: Commit,
    key: &KeyRecord,
) -> Result<Commit, GraftErr> {
    let log = || commit.log.clone();
    let signer = signer.ok_or_else(|| LogicalErr::SignerRequired { log: log() })?;
    let message = message_of(&commit)?;
    let signature = match signer.sign(&message).await {
        Err(SignErr::Pending) => return Err(LogicalErr::SignerCannotWait { log: log() }.into()),
        result => result?,
    };
    Ok(attach(commit, key, signature)?)
}
