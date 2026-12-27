//! Encodings of ECDSA P-256 public keys and signatures.

use super::{
    AlgErr, Component,
    ecdsa::{self, Order, Scalars},
};

/// `0x04 || X || Y`.
pub const PUBLIC_KEY_LEN: usize = 1 + 2 * SCALAR_LEN;

/// `r || s`, 32 bytes each, big-endian.
pub const SIGNATURE_LEN: usize = 2 * SCALAR_LEN;

/// The length of a coordinate, of `r` and `s`, and of a secret key.
pub const SCALAR_LEN: usize = 32;

const ORDER: Order<SCALAR_LEN> = Order {
    order: [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ],
    half: [
        0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31,
        0x92, 0xA8,
    ],
};

/// Whether `public_key` has the form of an uncompressed point. The point is
/// not checked.
pub fn is_uncompressed(public_key: &[u8]) -> bool {
    ecdsa::is_uncompressed::<SCALAR_LEN>(public_key)
}

/// Whether `r` and `s` are in range and `s` is the lower of the two values
/// that are valid for `r`.
pub fn is_canonical_signature(signature: &[u8]) -> bool {
    ORDER.is_canonical_signature(signature)
}

fn join(scalars: Option<Scalars<SCALAR_LEN>>) -> Result<[u8; SIGNATURE_LEN], AlgErr> {
    let (r, s) = scalars.ok_or(AlgErr::InvalidSignature(Component::P256))?;
    let mut signature = [0; SIGNATURE_LEN];
    signature[..SCALAR_LEN].copy_from_slice(&r);
    signature[SCALAR_LEN..].copy_from_slice(&s);
    Ok(signature)
}

/// Brings an ECDSA P-256 signature `r || s` into the form that Graft accepts:
/// replaces `s` with `n - s` if it is the higher of the two.
///
/// For signers whose platform returns this form, such as `WebCrypto`.
pub fn p256_signature_low_s(
    signature: &[u8; SIGNATURE_LEN],
) -> Result<[u8; SIGNATURE_LEN], AlgErr> {
    join(ORDER.low_s(signature))
}

/// Converts an ECDSA P-256 signature from DER, which most platforms return, to
/// the form that Graft accepts: `r || s` with the lower `s`.
pub fn p256_signature_from_der(der: &[u8]) -> Result<[u8; SIGNATURE_LEN], AlgErr> {
    join(ORDER.low_s_from_der(der))
}
