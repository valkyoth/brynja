use super::{Montgomery, Uint};
use core::mem::ManuallyDrop;

fn words(x: u64) -> Uint<2> {
    let [a, b, c, d, e, f, g, h] = x.to_le_bytes();
    Uint {
        words: [[a, b, c, d], [e, f, g, h]],
    }
}

// Instantiate the real two-row reducer; R² is unused. As in the one-limb
// harness, Drop and the public constructor are outside this proof.
fn redc(m: u64, neg_inv: u32, low: u64, high: u64) -> u64 {
    let ctx = ManuallyDrop::new(Montgomery {
        modulus: words(m),
        neg_inv,
        rr: words(0),
    });
    let mut lo = ManuallyDrop::new(words(low));
    let mut hi = ManuallyDrop::new(words(high));
    let mut out = ManuallyDrop::new(words(0));
    ctx.reduce(&mut lo, &mut hi, &mut out);
    let [[a, b, c, d], [e, f, g, h]] = out.words;
    u64::from_le_bytes([a, b, c, d, e, f, g, h])
}

#[kani::proof]
#[kani::unwind(6)]
fn full_modulus_two_row_carry() {
    let m = u64::MAX;
    let low = if kani::any() { m } else { 1 << 32 };
    let high: u64 = kani::any();
    kani::assume(high < m);
    let sum = u128::from(low) + u128::from(high);
    let bound = u128::from(m);
    // Since R = 1 (mod R-1), REDC agrees with end-around addition.
    assert_eq!(
        u128::from(redc(m, 1, low, high)),
        if sum >= bound { sum - bound } else { sum }
    );
}

#[kani::proof]
#[kani::unwind(6)]
fn variable_modulus_two_row_cancellation() {
    // m has a variable high limb, and its low limb is 1, so -m^-1 mod
    // 2^32 is u32::MAX. For T = hR + (R-m) the correction is exactly m.
    let top: u32 = kani::any();
    kani::assume(top != 0);
    let m = (u64::from(top) << 32) | 1;
    let h: u64 = kani::any();
    kani::assume(h < m);
    let next = h + 1;
    assert_eq!(
        redc(m, u32::MAX, m.wrapping_neg(), h),
        if next == m { 0 } else { next }
    );
}
