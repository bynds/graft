//! Checks of Ed25519 public keys and signatures on which libraries differ.
//!
//! Everything here is public, so nothing needs to take constant time.

pub const PUBLIC_KEY_LEN: usize = 32;

/// `R || S`.
pub const SIGNATURE_LEN: usize = 64;

/// A number of 256 bits, least significant limb first.
type Limbs = [u64; 4];

/// The prime of the field, `p = 2^255 - 19`.
const PRIME: Limbs = [
    0xFFFF_FFFF_FFFF_FFED,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
];

/// `(p - 1) / 2`.
const HALF_PRIME: Limbs = [
    0xFFFF_FFFF_FFFF_FFF6,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x3FFF_FFFF_FFFF_FFFF,
];

/// The order of the base point, `L = 2^252 + 277...493`.
const GROUP_ORDER: Limbs = [
    0x5812_631A_5CF5_D3ED,
    0x14DE_F9DE_A2F7_9CD6,
    0,
    0x1000_0000_0000_0000,
];

/// The constant of the curve, `d = -121665 / 121666`.
const CURVE_D: Limbs = [
    0x75EB_4DCA_1359_78A3,
    0x0070_0A4D_4141_D8AB,
    0x8CC7_4079_7779_E898,
    0x5203_6CEE_2B6F_FE73,
];

const ZERO: Limbs = [0; 4];
const ONE: Limbs = [1, 0, 0, 0];

/// The `y` coordinates of the eight points of small order: 0 (order 4), 1
/// (the identity), -1 (order 2), and the two of order 8. Apart from 1 and -1,
/// each belongs to two points.
const SMALL_ORDER_Y: [Limbs; 5] = [
    ZERO,
    ONE,
    [
        0xFFFF_FFFF_FFFF_FFEC,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
        0x7FFF_FFFF_FFFF_FFFF,
    ],
    [
        0xB027_B2C2_8F95_E826,
        0xF098_EFF2_89F4_C345,
        0x3933_C6D3_05AC_DFD5,
        0x05FC_536D_8802_38B1,
    ],
    [
        0x4FD8_4D3D_706A_17C7,
        0x0F67_100D_760B_3CBA,
        0xC6CC_392C_FA53_202A,
        0x7A03_AC92_77FD_C74E,
    ],
];

fn limbs_from_le_bytes(bytes: &[u8; 32]) -> Limbs {
    let mut limbs = ZERO;
    for (limb, chunk) in limbs.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *limb = u64::from_le_bytes(*chunk);
    }
    limbs
}

fn is_less(left: &Limbs, right: &Limbs) -> bool {
    left.iter().rev().lt(right.iter().rev())
}

/// Whether `public_key` is the canonical encoding of a point on the curve that
/// is not of small order. A point with a component of small order is accepted.
pub fn is_acceptable_public_key(public_key: &[u8]) -> bool {
    let Ok(bytes) = <&[u8; PUBLIC_KEY_LEN]>::try_from(public_key) else {
        return false;
    };
    let mut y = limbs_from_le_bytes(bytes);
    // The top bit is the sign of `x`. It must be clear if `x` is 0, which is
    // so only for the points with `y` = 1 and `y` = -1. Both have small order
    // and are rejected with either sign.
    y[3] &= u64::MAX >> 1;
    is_less(&y, &PRIME) && !SMALL_ORDER_Y.contains(&y) && has_x_coordinate(&y)
}

/// Whether the scalar `S` in a signature is less than the group order.
pub fn has_canonical_scalar(signature: &[u8]) -> bool {
    let Ok(bytes) = <&[u8; SIGNATURE_LEN]>::try_from(signature) else {
        return false;
    };
    let (_, scalar) = bytes.as_chunks::<32>().0.split_at(1);
    is_less(&limbs_from_le_bytes(&scalar[0]), &GROUP_ORDER)
}

/// Whether the curve `-x^2 + y^2 = 1 + d x^2 y^2` has a point with this `y`,
/// which must be less than the prime.
fn has_x_coordinate(y: &Limbs) -> bool {
    // x^2 = u / v, with u = y^2 - 1 and v = d y^2 + 1. This has a solution
    // exactly if u * v is a square, because v is never 0. By Euler's criterion
    // that is so if (u * v)^((p - 1) / 2) is 0 or 1.
    let y_squared = multiply(y, y);
    let minus_one = SMALL_ORDER_Y[2];
    let u = add(&y_squared, &minus_one);
    let v = add(&multiply(&CURVE_D, &y_squared), &ONE);
    let symbol = power(&multiply(&u, &v), &HALF_PRIME);
    symbol == ZERO || symbol == ONE
}

/// Subtracts the prime until the value is less than it. The input must be
/// less than `2^256`, which is less than three times the prime.
fn reduce(mut value: Limbs) -> Limbs {
    while !is_less(&value, &PRIME) {
        let mut borrow = false;
        for (limb, prime) in value.iter_mut().zip(PRIME) {
            let (partial, first) = limb.overflowing_sub(prime);
            let (difference, second) = partial.overflowing_sub(u64::from(borrow));
            *limb = difference;
            borrow = first || second;
        }
    }
    value
}

/// Adds two numbers less than the prime, so the sum fits.
fn add(left: &Limbs, right: &Limbs) -> Limbs {
    let mut sum = ZERO;
    let mut carry = 0;
    for index in 0..sum.len() {
        let wide = u128::from(left[index]) + u128::from(right[index]) + carry;
        sum[index] = wide as u64;
        carry = wide >> 64;
    }
    assert_eq!(carry, 0, "operands must be reduced");
    reduce(sum)
}

fn multiply(left: &Limbs, right: &Limbs) -> Limbs {
    let mut product = [0u64; 8];
    for (offset, left_limb) in left.iter().enumerate() {
        let mut carry = 0;
        for (index, right_limb) in right.iter().enumerate() {
            let wide = u128::from(*left_limb) * u128::from(*right_limb)
                + u128::from(product[offset + index])
                + carry;
            product[offset + index] = wide as u64;
            carry = wide >> 64;
        }
        product[offset + right.len()] = carry as u64;
    }

    // 2^256 is congruent to 38. Fold the upper half into the lower one, then
    // what carries out of that, which is at most 38, and once more: after a
    // second carry the value is so small that there is no third.
    let mut result = ZERO;
    let mut carry = 0;
    for index in 0..result.len() {
        let wide = u128::from(product[index + 4]) * 38 + u128::from(product[index]) + carry;
        result[index] = wide as u64;
        carry = wide >> 64;
    }
    while carry != 0 {
        carry *= 38;
        for limb in &mut result {
            let wide = u128::from(*limb) + carry;
            *limb = wide as u64;
            carry = wide >> 64;
        }
    }
    reduce(result)
}

fn power(base: &Limbs, exponent: &Limbs) -> Limbs {
    let mut result = ONE;
    for limb in exponent.iter().rev() {
        for bit in (0..u64::BITS).rev() {
            result = multiply(&result, &result);
            if (limb >> bit) & 1 == 1 {
                result = multiply(&result, base);
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limbs(value: u64) -> Limbs {
        [value, 0, 0, 0]
    }

    #[test]
    fn field_arithmetic() {
        let minus_one = SMALL_ORDER_Y[2];
        assert_eq!(add(&minus_one, &ONE), ZERO);
        assert_eq!(multiply(&minus_one, &minus_one), ONE);
        assert_eq!(multiply(&[u64::MAX; 4], &[u64::MAX; 4]), limbs(37 * 37));
        // d * 121666 = -121665
        let product = multiply(&CURVE_D, &limbs(121_666));
        assert_eq!(add(&product, &limbs(121_665)), ZERO);
        // Fermat: a^(p - 1) = 1
        let half = power(&limbs(9), &HALF_PRIME);
        assert_eq!(multiply(&half, &half), ONE);
        assert_eq!(half, ONE, "9 is a square");
        assert_eq!(power(&limbs(2), &HALF_PRIME), minus_one, "2 is not");
    }

    /// The points of order 8 satisfy `d y^4 + 2 y^2 - 1 = 0`.
    #[test]
    fn small_order_table() {
        for y in &SMALL_ORDER_Y[3..] {
            let square = multiply(y, y);
            let quartic = multiply(&CURVE_D, &multiply(&square, &square));
            let sum = add(&quartic, &add(&square, &square));
            assert_eq!(sum, ONE);
            assert!(has_x_coordinate(y));
        }
        assert_eq!(
            add(&SMALL_ORDER_Y[3], &SMALL_ORDER_Y[4]),
            ZERO,
            "the two are negatives of each other"
        );
    }
}
