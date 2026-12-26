//! Signed commits: keys, algorithms and what they sign.
//!
//! Nothing in the storage engine uses this module yet. It holds the signature
//! algorithms ([`alg`]), the key formats ([`key`]) and, with the feature
//! `signer-software`, the secret key file of the software signer.

pub mod alg;
pub mod head_source;
pub mod key;
#[cfg(feature = "signer-software")]
pub mod key_file;
pub mod signer;

#[cfg(test)]
mod testdata;

/// Separates Graft's commit signatures from anything else a key might sign.
pub const SIG_DOMAIN: [u8; 20] = *b"graft/commit-sig/v1\0";

/// The BLAKE3 key-derivation context of a key id.
pub const CTX_KEY_ID: &str = "graft 2026-12 key id v1";

/// The length of the message that a commit signature covers.
pub const COMMIT_MESSAGE_LEN: usize = SIG_DOMAIN.len() + 32;

/// Returns the message that is signed for a commit: [`SIG_DOMAIN`] followed by
/// the commit hash, including its prefix byte.
pub fn commit_message(commit_hash: &[u8; 32]) -> [u8; COMMIT_MESSAGE_LEN] {
    let mut message = [0; COMMIT_MESSAGE_LEN];
    message[..SIG_DOMAIN.len()].copy_from_slice(&SIG_DOMAIN);
    message[SIG_DOMAIN.len()..].copy_from_slice(commit_hash);
    message
}
