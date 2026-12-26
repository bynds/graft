//! Encodings of ECDSA P-256 public keys and signatures.

use super::{AlgErr, Component};

/// `0x04 || X || Y`.
pub const PUBLIC_KEY_LEN: usize = 65;

/// `r || s`, 32 bytes each, big-endian.
pub const SIGNATURE_LEN: usize = 64;

const SCALAR_LEN: usize = 32;

/// The order of the curve, `n`, big-endian.
const ORDER: [u8; SCALAR_LEN] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// `n / 2` rounded down, big-endian.
const HALF_ORDER: [u8; SCALAR_LEN] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

/// Whether `public_key` has the form of an uncompressed point. The point is
/// not checked.
pub fn is_uncompressed(public_key: &[u8]) -> bool {
    public_key.len() == PUBLIC_KEY_LEN && public_key[0] == 0x04
}

/// Whether `scalar`, big-endian, is at least 1 and less than the order.
fn is_in_range(scalar: &[u8; SCALAR_LEN]) -> bool {
    *scalar != [0; SCALAR_LEN] && *scalar < ORDER
}

fn split(signature: &[u8]) -> Option<([u8; SCALAR_LEN], [u8; SCALAR_LEN])> {
    if signature.len() != SIGNATURE_LEN {
        return None;
    }
    let (r, s) = signature.split_at(SCALAR_LEN);
    Some((r.try_into().ok()?, s.try_into().ok()?))
}

/// Whether `r` and `s` are in range and `s` is the lower of the two values
/// that are valid for `r`.
pub fn is_canonical_signature(signature: &[u8]) -> bool {
    split(signature).is_some_and(|(r, s)| is_in_range(&r) && is_in_range(&s) && s <= HALF_ORDER)
}

/// Computes `n - scalar`. `scalar` must be less than `n`.
fn negate(scalar: &[u8; SCALAR_LEN]) -> [u8; SCALAR_LEN] {
    assert!(*scalar < ORDER, "scalar must be reduced");
    let mut result = [0; SCALAR_LEN];
    let mut borrow = false;
    for index in (0..SCALAR_LEN).rev() {
        let (partial, first) = ORDER[index].overflowing_sub(scalar[index]);
        let (byte, second) = partial.overflowing_sub(u8::from(borrow));
        result[index] = byte;
        borrow = first || second;
    }
    result
}

/// Brings an ECDSA P-256 signature `r || s` into the form that Graft accepts:
/// replaces `s` with `n - s` if it is the higher of the two.
///
/// For signers whose platform returns this form, such as `WebCrypto`.
pub fn p256_signature_low_s(
    signature: &[u8; SIGNATURE_LEN],
) -> Result<[u8; SIGNATURE_LEN], AlgErr> {
    let invalid = AlgErr::InvalidSignature(Component::P256);
    let (r, s) = split(signature).ok_or_else(|| invalid.clone())?;
    if !is_in_range(&r) || !is_in_range(&s) {
        return Err(invalid);
    }
    let mut result = *signature;
    if s > HALF_ORDER {
        result[SCALAR_LEN..].copy_from_slice(&negate(&s));
    }
    Ok(result)
}

/// Converts an ECDSA P-256 signature from DER, which most platforms return, to
/// the form that Graft accepts: `r || s` with the lower `s`.
pub fn p256_signature_from_der(der: &[u8]) -> Result<[u8; SIGNATURE_LEN], AlgErr> {
    let signature = parse_der(der).ok_or(AlgErr::InvalidSignature(Component::P256))?;
    p256_signature_low_s(&signature)
}

/// Parses a DER `SEQUENCE` of two `INTEGER`s.
fn parse_der(der: &[u8]) -> Option<[u8; SIGNATURE_LEN]> {
    // Two integers of at most 35 bytes each: lengths always have the short form.
    let [0x30, len, body @ ..] = der else {
        return None;
    };
    if *len >= 0x80 || usize::from(*len) != body.len() {
        return None;
    }
    let (r, rest) = parse_der_scalar(body)?;
    let (s, rest) = parse_der_scalar(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut signature = [0; SIGNATURE_LEN];
    signature[..SCALAR_LEN].copy_from_slice(&r);
    signature[SCALAR_LEN..].copy_from_slice(&s);
    Some(signature)
}

/// Parses a non-negative `INTEGER` of at most 256 bits. Returns it with what
/// follows it.
fn parse_der_scalar(input: &[u8]) -> Option<([u8; SCALAR_LEN], &[u8])> {
    let [0x02, len, rest @ ..] = input else {
        return None;
    };
    if *len >= 0x80 {
        return None;
    }
    let (digits, rest) = rest.split_at_checked(usize::from(*len))?;
    let digits = match digits {
        // A leading zero is there exactly if the number would be negative without.
        [0, tail @ ..] if tail.first().is_some_and(|byte| *byte >= 0x80) => tail,
        [0] => digits,
        [first, ..] if (0x01..0x80).contains(first) => digits,
        _ => return None,
    };
    let padding = SCALAR_LEN.checked_sub(digits.len())?;
    let mut scalar = [0; SCALAR_LEN];
    scalar[padding..].copy_from_slice(digits);
    Some((scalar, rest))
}
