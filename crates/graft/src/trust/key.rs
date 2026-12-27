//! Public keys: the records that logs store, key ids, and the text form in
//! which a device hands over its key.

use std::{
    fmt::{self, Debug, Display},
    str::FromStr,
};

use bilrost::{DistinguishedOwnedMessage, Message};
use bytes::Bytes;
use thiserror::Error;

use super::{
    CTX_KEY_ID,
    alg::{self, AlgErr, SigAlg},
};

/// The role of a key that may sign trust commits.
pub const ROLE_ROOT: u32 = 1 << 0;

/// The role of a key that may sign data commits.
pub const ROLE_WRITER: u32 = 1 << 1;

/// The longest label in bytes.
pub const MAX_LABEL_LEN: usize = 64;

const PUBLIC_KEY_PREFIX: &str = "gk1:";

/// More than the longest encoding of a key record has in base58. Decoding
/// base58 takes quadratic time, so longer input is refused first.
pub(super) const MAX_BASE58_LEN: usize = 4096;

/// How many bytes of a digest a fingerprint shows.
const FINGERPRINT_LEN: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeyErr {
    #[error(transparent)]
    Alg(#[from] AlgErr),

    #[error("the policy does not allow signature algorithm {0}")]
    AlgNotAllowed(SigAlg),

    #[error("invalid key roles {0:#x}")]
    InvalidRoles(u32),

    #[error("a key label has at most {MAX_LABEL_LEN} bytes, not {0}")]
    LabelTooLong(usize),

    #[error("a component of the key is also part of key {0}")]
    ComponentReuse(KeyId),

    #[error("the text does not start with `{0}`")]
    MissingPrefix(&'static str),

    #[error("a key id is written as 64 lowercase hexadecimal digits")]
    InvalidKeyId,

    #[error("the roles of a key are `root`, `writer` or `root,writer`")]
    InvalidRoleNames,

    #[error("the text after the prefix is not valid base58")]
    InvalidBase58,

    #[error("the text does not hold a canonically encoded key")]
    InvalidEncoding,
}

/// Identifies a key by a hash of its algorithm and public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId([u8; 32]);

impl KeyId {
    /// Computes the id. The public key is not validated.
    pub fn new(alg: SigAlg, public_key: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(CTX_KEY_ID);
        hasher.update(&alg.to_u16().to_be_bytes());
        hasher.update(public_key);
        Self(hasher.finalize().into())
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The form that two people compare when a key is enrolled.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.0)
    }
}

impl From<[u8; 32]> for KeyId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl FromStr for KeyId {
    type Err = KeyErr;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        super::parse_hex32(text)
            .map(Self)
            .ok_or(KeyErr::InvalidKeyId)
    }
}

/// Lowercase hex.
impl Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// Returns the first 10 bytes of a digest in lowercase base32 (RFC 4648), as
/// four groups of four characters separated by hyphens.
pub fn fingerprint(digest: &[u8; 32]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    const DIGITS: usize = FINGERPRINT_LEN * 8 / 5;

    let mut bits = [0; 16];
    bits[16 - FINGERPRINT_LEN..].copy_from_slice(&digest[..FINGERPRINT_LEN]);
    let bits = u128::from_be_bytes(bits);

    let mut text = String::with_capacity(DIGITS + DIGITS / 4);
    for index in 0..DIGITS {
        if index > 0 && index % 4 == 0 {
            text.push('-');
        }
        let digit = (bits >> (5 * (DIGITS - 1 - index))) & 0x1F;
        text.push(char::from(ALPHABET[digit as usize]));
    }
    text
}

/// The roles of a key in the form in which people write them: `root`,
/// `writer` or `root,writer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Roles(u32);

impl Roles {
    /// Fails unless `bits` has one of the roles, and nothing else.
    pub fn new(bits: u32) -> Result<Self, KeyErr> {
        if bits == 0 || bits & !(ROLE_ROOT | ROLE_WRITER) != 0 {
            return Err(KeyErr::InvalidRoles(bits));
        }
        Ok(Self(bits))
    }

    pub const fn bits(self) -> u32 {
        self.0
    }
}

impl FromStr for Roles {
    type Err = KeyErr;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "root" => Ok(Self(ROLE_ROOT)),
            "writer" => Ok(Self(ROLE_WRITER)),
            "root,writer" => Ok(Self(ROLE_ROOT | ROLE_WRITER)),
            _ => Err(KeyErr::InvalidRoleNames),
        }
    }
}

impl Display for Roles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            ROLE_ROOT => "root",
            ROLE_WRITER => "writer",
            _ => "root,writer",
        })
    }
}

fn check_label(label: &str) -> Result<(), KeyErr> {
    if label.len() > MAX_LABEL_LEN {
        return Err(KeyErr::LabelTooLong(label.len()));
    }
    Ok(())
}

/// A key as a log stores it, in its genesis record or when it is added.
///
/// Decode it with `decode_canonical` only.
#[derive(Debug, Clone, Message, PartialEq, Eq)]
#[bilrost(distinguished)]
pub struct KeyRecord {
    /// The value of a [`SigAlg`].
    #[bilrost(1)]
    pub alg: u32,

    #[bilrost(2)]
    pub public_key: Bytes,

    /// [`ROLE_ROOT`], [`ROLE_WRITER`] or both.
    #[bilrost(3)]
    pub roles: u32,

    /// Chosen by whoever made the key, so not to be trusted. At most
    /// [`MAX_LABEL_LEN`] bytes.
    #[bilrost(4)]
    pub label: String,
}

impl KeyRecord {
    /// Checks everything about the record that does not depend on other keys.
    /// `allowed_algs` comes from the policy of the log.
    pub fn validate(&self, allowed_algs: &[u32]) -> Result<SigAlg, KeyErr> {
        let alg = SigAlg::try_from(self.alg)?;
        if !allowed_algs.contains(&self.alg) {
            return Err(KeyErr::AlgNotAllowed(alg));
        }
        Roles::new(self.roles)?;
        check_label(&self.label)?;
        alg::validate_public_key(alg, &self.public_key)?;
        Ok(alg)
    }

    /// Fails if the algorithm is not implemented.
    pub fn key_id(&self) -> Result<KeyId, AlgErr> {
        Ok(KeyId::new(SigAlg::try_from(self.alg)?, &self.public_key))
    }

    /// Checks that no component of this key is a component of one of `others`.
    ///
    /// A log must check this against every key it has had, revoked or not.
    pub fn check_components_unused<'a>(
        &self,
        others: impl IntoIterator<Item = &'a KeyRecord>,
    ) -> Result<(), KeyErr> {
        let (ml_dsa, classical) = self.components()?;
        for other in others {
            let (other_ml_dsa, other_classical) = other.components()?;
            // Keys of different classical algorithms differ in length.
            if ml_dsa == other_ml_dsa || classical == other_classical {
                return Err(KeyErr::ComponentReuse(other.key_id()?));
            }
        }
        Ok(())
    }

    fn components(&self) -> Result<(&[u8], &[u8]), AlgErr> {
        SigAlg::try_from(self.alg)?.split_public_key(&self.public_key)
    }
}

/// A public key as a device exports it. It has no roles: whoever adds the key
/// to a log chooses them.
///
/// Its text form is `gk1:` followed by the base58 of its encoding.
#[derive(Debug, Clone, Message, PartialEq, Eq)]
#[bilrost(distinguished)]
pub struct PublicKeyRecord {
    /// The value of a [`SigAlg`].
    #[bilrost(1)]
    pub alg: u32,

    #[bilrost(2)]
    pub public_key: Bytes,

    /// See [`KeyRecord::label`].
    #[bilrost(4)]
    pub label: String,
}

impl PublicKeyRecord {
    pub fn validate(&self) -> Result<SigAlg, KeyErr> {
        let alg = SigAlg::try_from(self.alg)?;
        check_label(&self.label)?;
        alg::validate_public_key(alg, &self.public_key)?;
        Ok(alg)
    }

    /// Fails if the algorithm is not implemented.
    pub fn key_id(&self) -> Result<KeyId, AlgErr> {
        Ok(KeyId::new(SigAlg::try_from(self.alg)?, &self.public_key))
    }

    pub fn with_roles(self, roles: u32) -> KeyRecord {
        KeyRecord {
            alg: self.alg,
            public_key: self.public_key,
            roles,
            label: self.label,
        }
    }
}

impl Display for PublicKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode_text(PUBLIC_KEY_PREFIX, self))
    }
}

/// Parses the text form and validates the key.
impl FromStr for PublicKeyRecord {
    type Err = KeyErr;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let record: Self = decode_text(PUBLIC_KEY_PREFIX, text)?;
        record.validate()?;
        Ok(record)
    }
}

pub(super) fn encode_text(prefix: &str, message: &impl Message) -> String {
    let encoded = bs58::encode(message.encode_to_vec()).into_string();
    format!("{prefix}{encoded}")
}

pub(super) fn decode_text<M: DistinguishedOwnedMessage>(
    prefix: &'static str,
    text: &str,
) -> Result<M, KeyErr> {
    let encoded = text
        .strip_prefix(prefix)
        .ok_or(KeyErr::MissingPrefix(prefix))?;
    if encoded.len() > MAX_BASE58_LEN {
        return Err(KeyErr::InvalidEncoding);
    }
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|_| KeyErr::InvalidBase58)?;
    M::decode_canonical(bytes.as_slice()).map_err(|_| KeyErr::InvalidEncoding)
}

#[cfg(test)]
mod tests;
