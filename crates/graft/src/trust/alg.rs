//! Signature algorithms.
//!
//! Every implemented algorithm is a pair of ML-DSA-65 and a classical
//! algorithm. Keys and signatures are the concatenation of the two components,
//! ML-DSA-65 first, and a signature is valid only if both components are.
//!
//! The cryptography comes from a backend that a cargo feature selects. The
//! rules on which libraries differ (high-`s` ECDSA signatures, Ed25519 points
//! of small order and non-canonical encodings) are checked here, before the
//! backend is called, so that every backend accepts the same signatures.

use std::{
    fmt::{self, Display},
    str::FromStr,
};

use thiserror::Error;

#[cfg(not(feature = "crypto-aws-lc"))]
compile_error!("graft needs a cryptography backend: enable the feature `crypto-aws-lc`");

#[cfg(feature = "crypto-aws-lc")]
#[path = "alg/aws_lc.rs"]
mod backend;
mod ecdsa;
mod ed25519;
mod p256;
mod p384;
#[cfg(feature = "signer-software")]
mod software;

pub use p256::{p256_signature_from_der, p256_signature_low_s};
pub use p384::{p384_signature_from_der, p384_signature_low_s};
#[cfg(feature = "signer-software")]
pub use software::{SECRET_LEN, SoftwareKey};

const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// An implemented signature algorithm.
///
/// The registry also reserves these values, which are rejected everywhere:
/// 1 (P-256), 2 (Ed25519), 3 and 4 (ML-DSA-44, ML-DSA-65), 18 and 19
/// (ML-DSA-44 with P-256, with Ed25519) and 48 to 63 (the composites of
/// RFC 10073).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum SigAlg {
    /// ML-DSA-65 and ECDSA P-256 with SHA-256.
    PairMlDsa65P256 = 16,
    /// ML-DSA-65 and Ed25519.
    PairMlDsa65Ed25519 = 17,
    /// ML-DSA-65 and ECDSA P-384 with SHA-384. The default.
    PairMlDsa65P384 = 20,
}

/// One half of a pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    MlDsa65,
    P256,
    Ed25519,
    P384,
}

impl Display for Component {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::P256 => "P-256",
            Self::Ed25519 => "Ed25519",
            Self::P384 => "P-384",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AlgErr {
    #[error("signature algorithm {0} is not implemented")]
    Unsupported(u32),

    #[error("unknown signature algorithm name")]
    UnknownName,

    #[error("a public key for {alg} has {expected} bytes, not {actual}")]
    PublicKeyLength {
        alg: SigAlg,
        expected: usize,
        actual: usize,
    },

    #[error("a signature for {alg} has {expected} bytes, not {actual}")]
    SignatureLength {
        alg: SigAlg,
        expected: usize,
        actual: usize,
    },

    #[error("invalid {0} public key")]
    InvalidPublicKey(Component),

    #[error("invalid {0} signature")]
    InvalidSignature(Component),

    #[error("invalid {0} secret key")]
    InvalidSecretKey(Component),

    #[error("{0} key generation or signing failed")]
    Backend(Component),
}

impl SigAlg {
    /// Every implemented algorithm, in ascending order of its value.
    pub const IMPLEMENTED: [Self; 3] = [
        Self::PairMlDsa65P256,
        Self::PairMlDsa65Ed25519,
        Self::PairMlDsa65P384,
    ];

    /// The algorithm of new keys.
    pub const DEFAULT: Self = Self::PairMlDsa65P384;

    /// The value in the registry.
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::PairMlDsa65P256 => "pair-mldsa65-p256",
            Self::PairMlDsa65Ed25519 => "pair-mldsa65-ed25519",
            Self::PairMlDsa65P384 => "pair-mldsa65-p384",
        }
    }

    /// The length of a public key in bytes.
    pub const fn public_key_len(self) -> usize {
        ML_DSA_65_PUBLIC_KEY_LEN
            + match self {
                Self::PairMlDsa65P256 => p256::PUBLIC_KEY_LEN,
                Self::PairMlDsa65Ed25519 => ed25519::PUBLIC_KEY_LEN,
                Self::PairMlDsa65P384 => p384::PUBLIC_KEY_LEN,
            }
    }

    /// The length of a signature in bytes.
    pub const fn signature_len(self) -> usize {
        ML_DSA_65_SIGNATURE_LEN
            + match self {
                Self::PairMlDsa65P256 => p256::SIGNATURE_LEN,
                Self::PairMlDsa65Ed25519 => ed25519::SIGNATURE_LEN,
                Self::PairMlDsa65P384 => p384::SIGNATURE_LEN,
            }
    }

    /// Splits a public key into its ML-DSA-65 and its classical component.
    /// Checks the length only.
    pub fn split_public_key(self, public_key: &[u8]) -> Result<(&[u8], &[u8]), AlgErr> {
        if public_key.len() != self.public_key_len() {
            return Err(AlgErr::PublicKeyLength {
                alg: self,
                expected: self.public_key_len(),
                actual: public_key.len(),
            });
        }
        Ok(public_key.split_at(ML_DSA_65_PUBLIC_KEY_LEN))
    }

    fn split_signature(self, signature: &[u8]) -> Result<(&[u8], &[u8]), AlgErr> {
        if signature.len() != self.signature_len() {
            return Err(AlgErr::SignatureLength {
                alg: self,
                expected: self.signature_len(),
                actual: signature.len(),
            });
        }
        Ok(signature.split_at(ML_DSA_65_SIGNATURE_LEN))
    }
}

impl Display for SigAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for SigAlg {
    type Err = AlgErr;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::IMPLEMENTED
            .into_iter()
            .find(|alg| alg.name() == name)
            .ok_or(AlgErr::UnknownName)
    }
}

impl From<SigAlg> for u32 {
    fn from(alg: SigAlg) -> Self {
        Self::from(alg.to_u16())
    }
}

/// Reads the value of an algorithm in a record or a signature.
impl TryFrom<u32> for SigAlg {
    type Error = AlgErr;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::IMPLEMENTED
            .into_iter()
            .find(|alg| u32::from(*alg) == value)
            .ok_or(AlgErr::Unsupported(value))
    }
}

/// Checks that both components of `public_key` are usable public keys.
///
/// Any 1,952 bytes are an ML-DSA-65 public key, so for that component this
/// checks no more than the length.
pub fn validate_public_key(alg: SigAlg, public_key: &[u8]) -> Result<(), AlgErr> {
    let (ml_dsa, classical) = alg.split_public_key(public_key)?;
    if !backend::ml_dsa_65_public_key_parses(ml_dsa) {
        return Err(AlgErr::InvalidPublicKey(Component::MlDsa65));
    }
    match alg {
        SigAlg::PairMlDsa65P256 => {
            if !p256::is_uncompressed(classical) || !backend::p256_public_key_parses(classical) {
                return Err(AlgErr::InvalidPublicKey(Component::P256));
            }
        }
        SigAlg::PairMlDsa65Ed25519 => {
            if !ed25519::is_acceptable_public_key(classical) {
                return Err(AlgErr::InvalidPublicKey(Component::Ed25519));
            }
        }
        SigAlg::PairMlDsa65P384 => {
            if !p384::is_uncompressed(classical) || !backend::p384_public_key_parses(classical) {
                return Err(AlgErr::InvalidPublicKey(Component::P384));
            }
        }
    }
    Ok(())
}

/// Verifies `signature` over `message`: both components must be valid.
///
/// A key that [`validate_public_key`] rejects verifies nothing.
pub fn verify(
    alg: SigAlg,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), AlgErr> {
    let (ml_dsa_key, classical_key) = alg.split_public_key(public_key)?;
    let (ml_dsa_signature, classical_signature) = alg.split_signature(signature)?;
    match alg {
        SigAlg::PairMlDsa65P256 => verify_p256(classical_key, message, classical_signature)?,
        SigAlg::PairMlDsa65Ed25519 => verify_ed25519(classical_key, message, classical_signature)?,
        SigAlg::PairMlDsa65P384 => verify_p384(classical_key, message, classical_signature)?,
    }
    if !backend::ml_dsa_65_verify(ml_dsa_key, message, ml_dsa_signature) {
        return Err(AlgErr::InvalidSignature(Component::MlDsa65));
    }
    Ok(())
}

/// Verifies `r || s` over the SHA-256 hash of `message`.
fn verify_p256(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), AlgErr> {
    // The backend also parses compressed and DER encoded keys.
    if !p256::is_uncompressed(public_key) {
        return Err(AlgErr::InvalidPublicKey(Component::P256));
    }
    // The backend accepts a high `s`.
    if !p256::is_canonical_signature(signature)
        || !backend::p256_sha256_verify(public_key, message, signature)
    {
        return Err(AlgErr::InvalidSignature(Component::P256));
    }
    Ok(())
}

/// Verifies `r || s` over the SHA-384 hash of `message`.
fn verify_p384(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), AlgErr> {
    // As for P-256, the backend also parses other forms of a key and accepts a
    // high `s`.
    if !p384::is_uncompressed(public_key) {
        return Err(AlgErr::InvalidPublicKey(Component::P384));
    }
    if !p384::is_canonical_signature(signature)
        || !backend::p384_sha384_verify(public_key, message, signature)
    {
        return Err(AlgErr::InvalidSignature(Component::P384));
    }
    Ok(())
}

fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), AlgErr> {
    // The backend accepts keys of small order and some non-canonical keys.
    if !ed25519::is_acceptable_public_key(public_key) {
        return Err(AlgErr::InvalidPublicKey(Component::Ed25519));
    }
    if !ed25519::has_canonical_scalar(signature)
        || !backend::ed25519_verify(public_key, message, signature)
    {
        return Err(AlgErr::InvalidSignature(Component::Ed25519));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
