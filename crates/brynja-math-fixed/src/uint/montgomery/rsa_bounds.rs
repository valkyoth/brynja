use super::{Montgomery, Uint};

impl<const N: usize> Montgomery<N> {
    /// Check only public RSA component bounds, not key validity or scheme policy.
    ///
    /// The already-odd modulus must occupy the full selected bit width.
    /// The public exponent must be odd and in `3 <= e < n`. RFC 8017 §3.1
    /// also requires distinct prime factors and coprimality with λ(n);
    /// this predicate establishes neither. No key or authority is issued.
    /// Generic Montgomery arithmetic does not impose these restrictions.
    #[must_use]
    pub fn meets_rsa_public_bounds(&self, exponent: &Uint<N>) -> bool {
        let (Some(top), Some(low)) = (self.modulus.words.last(), exponent.words.first()) else {
            return false;
        };
        if u32::from_le_bytes(*top) >> 31 == 0 || u32::from_le_bytes(*low) & 1 == 0 {
            return false;
        }
        // After excluding even values, e > 1 is equivalent to e >= 3.
        let mut one = Uint::zero();
        if let Some(word) = one.words.first_mut() {
            *word = 1u32.to_le_bytes();
        }
        one.ct_lt(exponent)
            .and(exponent.ct_lt(&self.modulus))
            .expose_public()
    }
}
