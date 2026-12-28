//! Signed commits: keys, algorithms, what they sign, and who may sign.
//!
//! A log with signed commits starts with a *genesis record*, or gets one when
//! it is upgraded. The record lists the first keys, and its hash, the
//! *anchor*, identifies the log. Later *trust commits* add and revoke keys.
//!
//! - [`alg`]: the signature algorithms.
//! - [`key`]: the key formats.
//! - [`payload`]: the genesis record and the operations of trust commits.
//! - [`state`]: which keys may sign at a point in the log.
//! - [`genesis`]: accepts the genesis of a log.
//! - [`verify`]: accepts the signed commits after it.
//! - [`mode`]: what a client knows about a log and its anchor.
//! - [`blocked`]: what it knows about a log that nobody can add to.
//! - [`locator`]: the text that names a log and its anchor.
//! - [`head`]: names a commit that a log has, so that an old state of the log is
//!   not taken for the current one.
//! - [`signer`]: the interface to whatever holds the key of this client.
//! - [`signing`]: the settings of a client that signs.
//! - `deletion`: the record that is left of a log that was deleted.
//! - [`request`]: identifies a request to change the keys of a log.
//! - `key_file`, with the feature `signer-software`: the secret key file of
//!   the software signer.
//!
//! The fields of a signed commit, its hash and the checks that need nothing
//! else are methods of [`Commit`](crate::core::commit::Commit). The storage
//! engine verifies the signed commits it fetches and keeps the state of each
//! signed log. A client with a signer can create a signed log, change its keys and
//! push to it.

pub mod alg;
pub mod blocked;
#[cfg(any(
    feature = "follow-successors",
    all(feature = "cleaner", not(target_family = "wasm"))
))]
pub(crate) mod deletion;
pub mod genesis;
pub mod head;
pub mod head_source;
pub mod key;
#[cfg(feature = "signer-software")]
pub mod key_file;
pub mod locator;
pub mod mode;
pub mod payload;
pub mod request;
pub mod signer;
pub mod signing;
pub mod state;
pub mod verify;

#[cfg(any(test, feature = "testutil", feature = "fuzzing"))]
pub mod fixtures;

#[cfg(test)]
pub(crate) mod testdata;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

/// Separates Graft's commit signatures from anything else a key might sign.
pub const SIG_DOMAIN: [u8; 20] = *b"graft/commit-sig/v1\0";

/// The BLAKE3 key-derivation context of a key id.
pub const CTX_KEY_ID: &str = "graft 2026-12 key id v1";

/// The length of the message that a commit signature covers.
pub const COMMIT_MESSAGE_LEN: usize = SIG_DOMAIN.len() + 32;

/// Parses 32 bytes in lowercase hex.
pub(crate) fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    let digit = |byte: &u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut bytes = [0; 32];
    if text.len() != 2 * bytes.len() {
        return None;
    }
    for (byte, digits) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        for value in digits {
            *byte = *byte << 4 | digit(value)?;
        }
    }
    Some(bytes)
}

/// Returns the message that is signed for a commit: [`SIG_DOMAIN`] followed by
/// the commit hash, including its prefix byte.
pub fn commit_message(commit_hash: &[u8; 32]) -> [u8; COMMIT_MESSAGE_LEN] {
    let mut message = [0; COMMIT_MESSAGE_LEN];
    message[..SIG_DOMAIN.len()].copy_from_slice(&SIG_DOMAIN);
    message[SIG_DOMAIN.len()..].copy_from_slice(commit_hash);
    message
}
