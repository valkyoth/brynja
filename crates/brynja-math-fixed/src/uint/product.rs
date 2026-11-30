use super::Uint;

// z + x*y + carry <= (B-1)^2 + 2(B-1) = B^2-1, B = 2^32.
// Write the low limb; the high limb is the carry into the next column.
pub(super) fn mac(z: &mut [u8; 4], x: u32, y: [u8; 4], carry: u32) -> u32 {
    let v = u64::from(x)
        .wrapping_mul(u64::from(u32::from_le_bytes(y)))
        .wrapping_add(u64::from(u32::from_le_bytes(*z)))
        .wrapping_add(u64::from(carry));
    let [a, b, c, d, e, f, g, h] = v.to_le_bytes();
    *z = [a, b, c, d];
    u32::from_le_bytes([e, f, g, h])
}

impl<const N: usize> Uint<N> {
    /// Exact double-width product: self * rhs = high * 2^BITS + low.
    /// Both outputs are overwritten. They must be distinct from one another
    /// and the inputs; both inputs may borrow the same value.
    pub fn mul_wide(&self, rhs: &Self, low: &mut Self, high: &mut Self) {
        low.words.fill([0; 4]);
        high.words.fill([0; 4]);
        for (i, x) in self.words.iter().enumerate() {
            let (_, lo) = low.words.split_at_mut(i);
            let (hi, next) = high.words.split_at_mut(i);
            let mut carry = 0;
            for (z, y) in lo.iter_mut().chain(hi).zip(&rhs.words) {
                carry = mac(z, u32::from_le_bytes(*x), *y, carry);
            }
            // Previous rows ended before this limb; i is always less than N.
            if let [top, ..] = next {
                *top = carry.to_le_bytes();
            }
        }
    }

    /// Exact square, with the same output and aliasing contract as mul_wide.
    pub fn square_wide(&self, low: &mut Self, high: &mut Self) {
        self.mul_wide(self, low, high);
    }
}

#[cfg(kani)]
#[kani::proof]
fn multiply_accumulate_carries_exactly() {
    let x: u32 = kani::any();
    let y: u32 = kani::any();
    let z: u32 = kani::any();
    let incoming: u32 = kani::any();
    let mut low = z.to_le_bytes();
    let carry = mac(&mut low, x, y.to_le_bytes(), incoming);
    // These ordinary additions have overflow checks, unlike the kernel.
    let exact = u64::from(x) * u64::from(y) + u64::from(z) + u64::from(incoming);
    assert_eq!(
        (u64::from(carry) << 32) | u64::from(u32::from_le_bytes(low)),
        exact
    );
}
