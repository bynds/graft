//! The rules for ECDSA signatures that all curves share.
//!
//! `N` is the length in bytes of a coordinate and of a scalar. All numbers are
//! big-endian.

/// Two scalars: `r` and `s`.
pub type Scalars<const N: usize> = ([u8; N], [u8; N]);

/// The order of a curve.
pub struct Order<const N: usize> {
    /// `n`.
    pub order: [u8; N],

    /// `n / 2`, rounded down.
    pub half: [u8; N],
}

/// Whether `public_key` has the form of an uncompressed point,
/// `0x04 || X || Y`. The point is not checked.
pub fn is_uncompressed<const N: usize>(public_key: &[u8]) -> bool {
    public_key.len() == 1 + 2 * N && public_key[0] == 0x04
}

/// Splits `r || s`. Returns `None` if the length is wrong.
fn split<const N: usize>(signature: &[u8]) -> Option<Scalars<N>> {
    let (r, s) = signature.split_at_checked(N)?;
    Some((r.try_into().ok()?, s.try_into().ok()?))
}

impl<const N: usize> Order<N> {
    /// Whether `scalar` is at least 1 and less than the order.
    fn is_in_range(&self, scalar: &[u8; N]) -> bool {
        *scalar != [0; N] && *scalar < self.order
    }

    /// Whether `signature` is `r || s`, both are in range, and `s` is the lower
    /// of the two values that are valid for `r`.
    pub fn is_canonical_signature(&self, signature: &[u8]) -> bool {
        split(signature)
            .is_some_and(|(r, s)| self.is_in_range(&r) && self.is_in_range(&s) && s <= self.half)
    }

    /// Computes `n - scalar`. `scalar` must be less than `n`.
    fn negate(&self, scalar: &[u8; N]) -> [u8; N] {
        assert!(*scalar < self.order, "scalar must be reduced");
        let mut result = [0; N];
        let mut borrow = false;
        for index in (0..N).rev() {
            let (partial, first) = self.order[index].overflowing_sub(scalar[index]);
            let (byte, second) = partial.overflowing_sub(u8::from(borrow));
            result[index] = byte;
            borrow = first || second;
        }
        result
    }

    /// Reads `r || s` and replaces `s` with `n - s` if it is the higher of the
    /// two. Returns `None` if a number is out of range.
    pub fn low_s(&self, signature: &[u8]) -> Option<Scalars<N>> {
        self.normalize(split(signature)?)
    }

    /// As [`low_s`](Self::low_s), for a signature in DER.
    pub fn low_s_from_der(&self, der: &[u8]) -> Option<Scalars<N>> {
        self.normalize(parse_der(der)?)
    }

    fn normalize(&self, (r, s): Scalars<N>) -> Option<Scalars<N>> {
        if !self.is_in_range(&r) || !self.is_in_range(&s) {
            return None;
        }
        let s = if s > self.half { self.negate(&s) } else { s };
        Some((r, s))
    }
}

/// Parses a DER `SEQUENCE` of two `INTEGER`s.
fn parse_der<const N: usize>(der: &[u8]) -> Option<Scalars<N>> {
    // Two integers of at most N + 3 bytes each: up to N = 60, lengths always
    // have the short form.
    const { assert!(2 * (N + 3) < 0x80) };
    let [0x30, len, body @ ..] = der else {
        return None;
    };
    if *len >= 0x80 || usize::from(*len) != body.len() {
        return None;
    }
    let (r, rest) = parse_der_scalar(body)?;
    let (s, rest) = parse_der_scalar(rest)?;
    rest.is_empty().then_some((r, s))
}

/// Parses a non-negative `INTEGER` of at most `N` bytes. Returns it with what
/// follows it.
fn parse_der_scalar<const N: usize>(input: &[u8]) -> Option<([u8; N], &[u8])> {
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
    let padding = N.checked_sub(digits.len())?;
    let mut scalar = [0; N];
    scalar[padding..].copy_from_slice(digits);
    Some((scalar, rest))
}
