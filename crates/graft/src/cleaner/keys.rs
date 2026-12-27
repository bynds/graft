//! The keys whose holders may retire a log.

use std::collections::BTreeMap;

use crate::{
    core::commit::Commit,
    trust::key::{KeyErr, KeyId, KeyRecord, PublicKeyRecord, ROLE_ROOT},
};

#[derive(Debug, thiserror::Error)]
pub enum TrustedKeysErr {
    #[error("line {line}: {source}")]
    InvalidKey { line: usize, source: KeyErr },

    #[error(
        "line {line} has a secret key. Only public keys belong here. Remove it, and consider \
         whether someone else could read it"
    )]
    SecretKey { line: usize },

    #[error("there is no key in it")]
    Empty,
}

/// The public keys whose signature a retirement must have. Never empty.
#[derive(Debug, Clone)]
pub struct TrustedKeys(BTreeMap<KeyId, KeyRecord>);

impl TrustedKeys {
    pub fn new(keys: impl IntoIterator<Item = PublicKeyRecord>) -> Result<Self, TrustedKeysErr> {
        let mut trusted = BTreeMap::new();
        for (index, key) in keys.into_iter().enumerate() {
            insert(&mut trusted, index + 1, key)?;
        }
        Self::not_empty(trusted)
    }

    /// Reads one public key per line, in the form `gk1:...`. Empty lines and
    /// lines that start with `#` do not count.
    pub fn parse(text: &str) -> Result<Self, TrustedKeysErr> {
        let mut trusted = BTreeMap::new();
        for (index, content) in text.lines().enumerate() {
            let (line, content) = (index + 1, content.trim());
            if content.is_empty() || content.starts_with('#') {
                continue;
            }
            if content.starts_with("gs1:") {
                return Err(TrustedKeysErr::SecretKey { line });
            }
            let key = content
                .parse()
                .map_err(|source| TrustedKeysErr::InvalidKey { line, source })?;
            insert(&mut trusted, line, key)?;
        }
        Self::not_empty(trusted)
    }

    fn not_empty(trusted: BTreeMap<KeyId, KeyRecord>) -> Result<Self, TrustedKeysErr> {
        if trusted.is_empty() {
            return Err(TrustedKeysErr::Empty);
        }
        Ok(Self(trusted))
    }

    pub fn ids(&self) -> impl Iterator<Item = &KeyId> {
        self.0.keys()
    }

    /// The key that `commit` says it is signed with, if it is one of these.
    /// Does not check the signature.
    pub(super) fn signer_of(&self, commit: &Commit) -> Option<(KeyId, &KeyRecord)> {
        let id = signer_id(commit)?;
        self.0.get(&id).map(|key| (id, key))
    }
}

/// The id of the key that `commit` says it is signed with.
pub(super) fn signer_id(commit: &Commit) -> Option<KeyId> {
    let id: [u8; 32] = commit.signature.as_ref()?.key_id.as_ref().try_into().ok()?;
    Some(id.into())
}

fn insert(
    trusted: &mut BTreeMap<KeyId, KeyRecord>,
    line: usize,
    key: PublicKeyRecord,
) -> Result<(), TrustedKeysErr> {
    let invalid = |source| TrustedKeysErr::InvalidKey { line, source };
    key.validate().map_err(invalid)?;
    let id = key.key_id().map_err(|err| invalid(err.into()))?;
    trusted.insert(id, key.with_roles(ROLE_ROOT));
    Ok(())
}
