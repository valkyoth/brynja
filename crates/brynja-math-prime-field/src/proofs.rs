//! Independent two-word model for the production 32-byte field owner.
use super::{Fp25519, Scalar25519};

const TOP: u128 = u128::MAX >> 1;

fn halves(bytes: &[u8; 32]) -> (u128, u128) {
    let (low, high) = bytes.split_at(16);
    (
        u128::from_le_bytes(low.try_into().unwrap()),
        u128::from_le_bytes(high.try_into().unwrap()),
    )
}

fn canonical((lo, hi): (u128, u128)) -> bool {
    hi < TOP || (hi == TOP && lo < u128::MAX - 18)
}

#[kani::proof]
#[kani::unwind(34)]
fn exact_canonical_import() {
    let bytes: [u8; 32] = kani::any();
    let decoded = Fp25519::from_canonical_le(&bytes);
    assert_eq!(decoded.is_some(), canonical(halves(&bytes)));
    if let Some(x) = decoded {
        assert_eq!(x.as_le_bytes(), &bytes);
    }
}

fn inputs() -> (Fp25519, Fp25519) {
    let a: [u8; 32] = kani::any();
    let b: [u8; 32] = kani::any();
    kani::assume(canonical(halves(&a)) && canonical(halves(&b)));
    (Fp25519(a), Fp25519(b))
}

#[kani::proof]
#[kani::unwind(34)]
fn full_width_sum() {
    let (a, b) = inputs();
    let (x, y) = halves(&a.0);
    let (u, v) = halves(&b.0);
    let (lo, carry) = x.overflowing_add(u);
    let hi = y + v + u128::from(carry);
    // a+b >= p exactly when a+b+19 reaches bit 255.
    let (biased, carry) = lo.overflowing_add(19);
    let upper = hi + u128::from(carry);
    let expected = if upper > TOP {
        (biased, upper & TOP)
    } else {
        (lo, hi)
    };
    assert_eq!(halves(&a.add(&b).0), expected);
}

#[kani::proof]
#[kani::unwind(34)]
fn full_width_difference() {
    let (a, b) = inputs();
    let (x, y) = halves(&a.0);
    let (u, v) = halves(&b.0);
    let (lo, borrow) = x.overflowing_sub(u);
    let hi = y.wrapping_sub(v).wrapping_sub(u128::from(borrow));
    // For a negative difference, adding p is subtracting 19 modulo 2^255.
    let expected = if (y, x) < (v, u) {
        let (lo, borrow) = lo.overflowing_sub(19);
        (lo, hi.wrapping_sub(u128::from(borrow)) & TOP)
    } else {
        (lo, hi)
    };
    assert_eq!(halves(&a.sub(&b).0), expected);
}

#[kani::proof]
#[kani::unwind(34)]
fn one_byte_accumulation() {
    let digit: u8 = kani::any();
    let factor: u8 = kani::any();
    let mut unit = Fp25519::zero();
    unit.0[0] = factor;
    let result = Fp25519::accumulate_bits(&[digit], &unit);
    assert_eq!(
        halves(&result.0),
        (u128::from(digit) * u128::from(factor), 0)
    );
}

// High word first for lexicographic comparison, independent of ORDER_LE.
const L: (u128, u128) = (1 << 124, 27742317777372353535851937790883648493);

#[kani::proof]
#[kani::unwind(34)]
fn exact_scalar_import() {
    let bytes: [u8; 32] = kani::any();
    let (lo, hi) = halves(&bytes);
    let scalar = Scalar25519::from_canonical_le(&bytes);
    assert_eq!(scalar.is_some(), (hi, lo) < L);
    if let Some(s) = scalar {
        assert_eq!(s.as_le_bytes(), &bytes);
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn scalar_reduction_bit_step() {
    let bytes: [u8; 32] = kani::any();
    let bit: bool = kani::any();
    let (lo, hi) = halves(&bytes);
    kani::assume((hi, lo) < L);
    let mut scalar = Scalar25519::from_canonical_le(&bytes).unwrap();
    scalar.push_bit(bit);
    let (lo2, carry) = lo.overflowing_add(lo);
    let hi2 = hi + hi + u128::from(carry);
    let lo2 = lo2 | u128::from(bit);
    let expected = if (hi2, lo2) >= L {
        let (low, borrow) = lo2.overflowing_sub(L.1);
        (low, hi2 - L.0 - u128::from(borrow))
    } else {
        (lo2, hi2)
    };
    assert_eq!(halves(scalar.as_le_bytes()), expected);
}
