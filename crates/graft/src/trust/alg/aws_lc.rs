//! The backend on AWS-LC, through `aws-lc-rs`.
//!
//! It verifies what it is given. The rules on which libraries differ are
//! checked by the caller (see the parent module).

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, ML_DSA_65, ParsedPublicKey,
    UnparsedPublicKey,
};

/// Whether `public_key` is an ML-DSA-65 public key.
pub fn ml_dsa_65_public_key_parses(public_key: &[u8]) -> bool {
    ParsedPublicKey::new(&ML_DSA_65, public_key).is_ok()
}

/// Whether `public_key` is a point on P-256 other than the identity.
pub fn p256_public_key_parses(public_key: &[u8]) -> bool {
    ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key).is_ok()
}

/// Whether `public_key` is a point on P-384 other than the identity.
pub fn p384_public_key_parses(public_key: &[u8]) -> bool {
    ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public_key).is_ok()
}

/// Pure ML-DSA-65 with an empty context string.
pub fn ml_dsa_65_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(message, signature)
        .is_ok()
}

/// ECDSA over the SHA-256 hash of `message`, which this computes. The
/// signature is `r || s`.
pub fn p256_sha256_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
        .verify(message, signature)
        .is_ok()
}

/// ECDSA over the SHA-384 hash of `message`, which this computes. The
/// signature is `r || s`.
pub fn p384_sha384_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public_key)
        .verify(message, signature)
        .is_ok()
}

/// Pure Ed25519, by the equation without cofactor. The encoding of the
/// recomputed `R` is compared with the bytes in the signature.
pub fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(message, signature)
        .is_ok()
}

#[cfg(feature = "signer-software")]
pub use signer::{
    Ed25519Key, MlDsa65Key, P256Key, P384Key, fill_random, generate_p256_scalar,
    generate_p384_scalar,
};

#[cfg(feature = "signer-software")]
mod signer {
    use aws_lc_rs::{
        encoding::{AsBigEndian, EcPrivateKeyBin},
        rand::SystemRandom,
        signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
            Ed25519KeyPair, KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair,
        },
    };

    pub fn fill_random(bytes: &mut [u8]) -> Option<()> {
        aws_lc_rs::rand::fill(bytes).ok()
    }

    pub fn generate_p256_scalar() -> Option<[u8; 32]> {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).ok()?;
        let scalar: EcPrivateKeyBin<'_> = key.private_key().as_be_bytes().ok()?;
        scalar.as_ref().try_into().ok()
    }

    pub fn generate_p384_scalar() -> Option<[u8; 48]> {
        let key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).ok()?;
        let scalar: EcPrivateKeyBin<'_> = key.private_key().as_be_bytes().ok()?;
        scalar.as_ref().try_into().ok()
    }

    pub struct MlDsa65Key(PqdsaKeyPair);

    impl MlDsa65Key {
        pub fn from_seed(seed: &[u8; 32]) -> Option<Self> {
            PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
                .ok()
                .map(Self)
        }

        pub fn public_key(&self) -> &[u8] {
            self.0.public_key().as_ref()
        }

        /// Hedged signing with an empty context string.
        pub fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
            let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
            let len = self.0.sign(message, &mut signature).ok()?;
            signature.truncate(len);
            Some(signature)
        }
    }

    pub struct P256Key(EcdsaKeyPair);

    impl P256Key {
        /// Fails if `scalar` is zero or not less than the order of the curve.
        pub fn from_scalar(scalar: &[u8; 32]) -> Option<Self> {
            // The library takes a scalar without its public key only as an RFC
            // 5915 `ECPrivateKey`: version 1, the scalar, and the curve's OID.
            const HEAD: [u8; 7] = [0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
            const TAIL: [u8; 12] = [
                0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
            ];
            let der = [HEAD.as_slice(), scalar, &TAIL].concat();
            EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, &der)
                .ok()
                .map(Self)
        }

        /// The uncompressed point.
        pub fn public_key(&self) -> &[u8] {
            self.0.public_key().as_ref()
        }

        /// Signs the SHA-256 hash of `message`, which this computes. The
        /// signature is in DER.
        pub fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
            let signature = self.0.sign(&SystemRandom::new(), message).ok()?;
            Some(signature.as_ref().to_vec())
        }
    }

    pub struct P384Key(EcdsaKeyPair);

    impl P384Key {
        /// Fails if `scalar` is zero or not less than the order of the curve.
        pub fn from_scalar(scalar: &[u8; 48]) -> Option<Self> {
            // An `ECPrivateKey`, as for P-256.
            const HEAD: [u8; 7] = [0x30, 0x3E, 0x02, 0x01, 0x01, 0x04, 0x30];
            const TAIL: [u8; 9] = [0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
            let der = [HEAD.as_slice(), scalar, &TAIL].concat();
            EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, &der)
                .ok()
                .map(Self)
        }

        /// The uncompressed point.
        pub fn public_key(&self) -> &[u8] {
            self.0.public_key().as_ref()
        }

        /// Signs the SHA-384 hash of `message`, which this computes. The
        /// signature is in DER.
        pub fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
            let signature = self.0.sign(&SystemRandom::new(), message).ok()?;
            Some(signature.as_ref().to_vec())
        }
    }

    pub struct Ed25519Key(Ed25519KeyPair);

    impl Ed25519Key {
        pub fn from_seed(seed: &[u8; 32]) -> Option<Self> {
            Ed25519KeyPair::from_seed_unchecked(seed).ok().map(Self)
        }

        pub fn public_key(&self) -> &[u8] {
            self.0.public_key().as_ref()
        }

        pub fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
            let signature = self.0.try_sign(message).ok()?;
            Some(signature.as_ref().to_vec())
        }
    }
}
