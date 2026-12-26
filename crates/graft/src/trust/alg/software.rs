//! Key generation and signing in software.

use std::fmt::{self, Debug};

use bytes::Bytes;

use super::{AlgErr, Component, SigAlg, backend, p256::p256_signature_from_der};

/// The length of the secret of each component: an ML-DSA-65 seed, a P-256
/// scalar or an Ed25519 seed.
pub const SECRET_LEN: usize = 32;

/// A key pair held in memory, for servers, tests and recovery keys.
pub struct SoftwareKey {
    alg: SigAlg,
    ml_dsa_seed: [u8; SECRET_LEN],
    classical_secret: [u8; SECRET_LEN],
    ml_dsa: backend::MlDsa65Key,
    classical: ClassicalKey,
    public_key: Bytes,
}

enum ClassicalKey {
    P256(backend::P256Key),
    Ed25519(backend::Ed25519Key),
}

/// Shows the algorithm only.
impl Debug for SoftwareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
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
        let classical_secret = match alg {
            SigAlg::PairMlDsa65P256 => {
                backend::generate_p256_scalar().ok_or(AlgErr::Backend(Component::P256))?
            }
            SigAlg::PairMlDsa65Ed25519 => random(Component::Ed25519)?,
        };
        Self::from_secrets(alg, ml_dsa_seed, classical_secret)
    }

    /// Builds a key from its secrets: the FIPS 204 key generation seed, and
    /// the P-256 scalar (big-endian) or the Ed25519 seed.
    pub fn from_secrets(
        alg: SigAlg,
        ml_dsa_seed: [u8; SECRET_LEN],
        classical_secret: [u8; SECRET_LEN],
    ) -> Result<Self, AlgErr> {
        let ml_dsa = backend::MlDsa65Key::from_seed(&ml_dsa_seed)
            .ok_or(AlgErr::InvalidSecretKey(Component::MlDsa65))?;
        let classical = match alg {
            SigAlg::PairMlDsa65P256 => backend::P256Key::from_scalar(&classical_secret)
                .map(ClassicalKey::P256)
                .ok_or(AlgErr::InvalidSecretKey(Component::P256))?,
            SigAlg::PairMlDsa65Ed25519 => backend::Ed25519Key::from_seed(&classical_secret)
                .map(ClassicalKey::Ed25519)
                .ok_or(AlgErr::InvalidSecretKey(Component::Ed25519))?,
        };
        let classical_public_key = match &classical {
            ClassicalKey::P256(key) => key.public_key(),
            ClassicalKey::Ed25519(key) => key.public_key(),
        };
        let public_key: Bytes = [ml_dsa.public_key(), classical_public_key].concat().into();
        super::validate_public_key(alg, &public_key)?;
        Ok(Self {
            alg,
            ml_dsa_seed,
            classical_secret,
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

    pub(in crate::trust) fn classical_secret(&self) -> &[u8; SECRET_LEN] {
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
        }
        assert_eq!(signature.len(), self.alg.signature_len());
        Ok(signature.into())
    }
}
