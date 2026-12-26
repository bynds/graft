//! Key generation and signing in software.

use std::fmt::{self, Debug};

use bytes::Bytes;

use super::{
    AlgErr, Component, SigAlg, backend, p256, p256::p256_signature_from_der, p384,
    p384::p384_signature_from_der,
};

/// The length of an ML-DSA-65 seed. The secret of a P-256 or an Ed25519 key has
/// the same length, but not that of a P-384 key: see
/// [`SigAlg::classical_secret_len`].
pub const SECRET_LEN: usize = 32;

impl SigAlg {
    /// The length in bytes of the secret of the classical component: a scalar
    /// for P-256 and P-384, a seed for Ed25519.
    pub const fn classical_secret_len(self) -> usize {
        match self {
            Self::PairMlDsa65P256 => p256::SCALAR_LEN,
            Self::PairMlDsa65Ed25519 => SECRET_LEN,
            Self::PairMlDsa65P384 => p384::SCALAR_LEN,
        }
    }
}

/// A key pair held in memory, for servers, tests and recovery keys.
pub struct SoftwareKey {
    alg: SigAlg,
    ml_dsa_seed: [u8; SECRET_LEN],
    classical_secret: Box<[u8]>,
    ml_dsa: backend::MlDsa65Key,
    classical: ClassicalKey,
    public_key: Bytes,
}

enum ClassicalKey {
    P256(backend::P256Key),
    Ed25519(backend::Ed25519Key),
    P384(backend::P384Key),
}

/// Shows the algorithm only.
impl Debug for SoftwareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

/// The secret as an array, if it has the right length.
fn sized<const N: usize>(secret: &[u8]) -> Option<&[u8; N]> {
    secret.try_into().ok()
}

impl SoftwareKey {
    /// Generates both components from the operating system's random numbers.
    pub fn generate(alg: SigAlg) -> Result<Self, AlgErr> {
        let random = |component| {
            let mut seed = [0; SECRET_LEN];
            backend::fill_random(&mut seed)
                .map(|()| seed)
                .ok_or(AlgErr::Backend(component))
        };
        let ml_dsa_seed = random(Component::MlDsa65)?;
        let classical_secret: Box<[u8]> = match alg {
            SigAlg::PairMlDsa65P256 => {
                Box::new(backend::generate_p256_scalar().ok_or(AlgErr::Backend(Component::P256))?)
            }
            SigAlg::PairMlDsa65Ed25519 => Box::new(random(Component::Ed25519)?),
            SigAlg::PairMlDsa65P384 => {
                Box::new(backend::generate_p384_scalar().ok_or(AlgErr::Backend(Component::P384))?)
            }
        };
        Self::from_secret_bytes(alg, &ml_dsa_seed, &classical_secret)
    }

    /// Builds a key from two secrets of 32 bytes, as
    /// [`from_secret_bytes`](Self::from_secret_bytes) does.
    ///
    /// The secret of a P-384 key is longer, so this fails for a pair with
    /// P-384.
    pub fn from_secrets(
        alg: SigAlg,
        ml_dsa_seed: [u8; SECRET_LEN],
        classical_secret: [u8; SECRET_LEN],
    ) -> Result<Self, AlgErr> {
        Self::from_secret_bytes(alg, &ml_dsa_seed, &classical_secret)
    }

    /// Builds a key from its secrets: the FIPS 204 key generation seed, and
    /// the scalar of P-256 or P-384 (big-endian) or the Ed25519 seed. Fails if
    /// one does not have the length that `alg` demands, which is
    /// [`SECRET_LEN`] and [`SigAlg::classical_secret_len`].
    pub fn from_secret_bytes(
        alg: SigAlg,
        ml_dsa_seed: &[u8],
        classical_secret: &[u8],
    ) -> Result<Self, AlgErr> {
        let invalid = AlgErr::InvalidSecretKey(Component::MlDsa65);
        let ml_dsa_seed = ml_dsa_seed.try_into().map_err(|_| invalid.clone())?;
        let ml_dsa = backend::MlDsa65Key::from_seed(&ml_dsa_seed).ok_or(invalid)?;
        let classical = match alg {
            SigAlg::PairMlDsa65P256 => sized(classical_secret)
                .and_then(backend::P256Key::from_scalar)
                .map(ClassicalKey::P256)
                .ok_or(AlgErr::InvalidSecretKey(Component::P256))?,
            SigAlg::PairMlDsa65Ed25519 => sized(classical_secret)
                .and_then(backend::Ed25519Key::from_seed)
                .map(ClassicalKey::Ed25519)
                .ok_or(AlgErr::InvalidSecretKey(Component::Ed25519))?,
            SigAlg::PairMlDsa65P384 => sized(classical_secret)
                .and_then(backend::P384Key::from_scalar)
                .map(ClassicalKey::P384)
                .ok_or(AlgErr::InvalidSecretKey(Component::P384))?,
        };
        let classical_public_key = match &classical {
            ClassicalKey::P256(key) => key.public_key(),
            ClassicalKey::Ed25519(key) => key.public_key(),
            ClassicalKey::P384(key) => key.public_key(),
        };
        let public_key: Bytes = [ml_dsa.public_key(), classical_public_key].concat().into();
        super::validate_public_key(alg, &public_key)?;
        Ok(Self {
            alg,
            ml_dsa_seed,
            classical_secret: classical_secret.into(),
            ml_dsa,
            classical,
            public_key,
        })
    }

    pub fn alg(&self) -> SigAlg {
        self.alg
    }

    pub fn public_key(&self) -> &Bytes {
        &self.public_key
    }

    pub(in crate::trust) fn ml_dsa_seed(&self) -> &[u8; SECRET_LEN] {
        &self.ml_dsa_seed
    }

    pub(in crate::trust) fn classical_secret(&self) -> &[u8] {
        &self.classical_secret
    }

    /// Signs `message` with both components. ML-DSA-65 and ECDSA signatures
    /// are randomized: two signatures of one message differ.
    pub fn sign(&self, message: &[u8]) -> Result<Bytes, AlgErr> {
        let mut signature = self
            .ml_dsa
            .sign(message)
            .ok_or(AlgErr::Backend(Component::MlDsa65))?;
        match &self.classical {
            ClassicalKey::P256(key) => {
                let der = key.sign(message).ok_or(AlgErr::Backend(Component::P256))?;
                signature.extend_from_slice(&p256_signature_from_der(&der)?);
            }
            ClassicalKey::Ed25519(key) => signature.extend_from_slice(
                &key.sign(message)
                    .ok_or(AlgErr::Backend(Component::Ed25519))?,
            ),
            ClassicalKey::P384(key) => {
                let der = key.sign(message).ok_or(AlgErr::Backend(Component::P384))?;
                signature.extend_from_slice(&p384_signature_from_der(&der)?);
            }
        }
        assert_eq!(signature.len(), self.alg.signature_len());
        Ok(signature.into())
    }
}
