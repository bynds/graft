//! Encodings of ECDSA P-384 public keys and signatures.

use super::{
    AlgErr, Component,
    ecdsa::{self, Order, Scalars},
};

/// `0x04 || X || Y`.
pub const PUBLIC_KEY_LEN: usize = 1 + 2 * SCALAR_LEN;

/// `r || s`, 48 bytes each, big-endian.
pub const SIGNATURE_LEN: usize = 2 * SCALAR_LEN;

/// The length of a coordinate, of `r` and `s`, and of a secret key.
pub const SCALAR_LEN: usize = 48;

const ORDER: Order<SCALAR_LEN> = Order {
    order: [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37,
        0x2D, 0xDF, 0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC,
        0xC5, 0x29, 0x73,
    ],
    half: [
        0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xE3, 0xB1, 0xA6, 0xC0, 0xFA, 0x1B,
        0x96, 0xEF, 0xAC, 0x0D, 0x06, 0xD9, 0x24, 0x58, 0x53, 0xBD, 0x76, 0x76, 0x0C, 0xB5, 0x66,
        0x62, 0x94, 0xB9,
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
    let (r, s) = scalars.ok_or(AlgErr::InvalidSignature(Component::P384))?;
    let mut signature = [0; SIGNATURE_LEN];
    signature[..SCALAR_LEN].copy_from_slice(&r);
    signature[SCALAR_LEN..].copy_from_slice(&s);
    Ok(signature)
}

/// Brings an ECDSA P-384 signature `r || s` into the form that Graft accepts:
/// replaces `s` with `n - s` if it is the higher of the two.
///
/// For signers whose platform returns this form, such as `WebCrypto`.
pub fn p384_signature_low_s(
    signature: &[u8; SIGNATURE_LEN],
) -> Result<[u8; SIGNATURE_LEN], AlgErr> {
    join(ORDER.low_s(signature))
}

/// Converts an ECDSA P-384 signature from DER, which most platforms return, to
/// the form that Graft accepts: `r || s` with the lower `s`.
pub fn p384_signature_from_der(der: &[u8]) -> Result<[u8; SIGNATURE_LEN], AlgErr> {
    join(ORDER.low_s_from_der(der))
}
