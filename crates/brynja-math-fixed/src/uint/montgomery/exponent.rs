use super::{Montgomery, MontgomeryError, Residue, Uint};
use brynja_core::ConstantTimeEq;

// Four two-bit windows per byte, high to low. No leading-zero skip.
fn windows(bytes: impl Iterator<Item = u8>) -> impl Iterator<Item = u8> {
    bytes.flat_map(|b| [6, 4, 2, 0].into_iter().map(move |shift| (b >> shift) & 3))
}

// Always visit all four powers; the window is not an array index.
fn select<const N: usize>(powers: &[Uint<N>; 4], digit: u8, out: &mut Uint<N>) {
    for (index, entry) in (0u8..4).zip(powers) {
        out.conditional_assign(entry, digit.ct_eq(&index));
    }
}

impl<const N: usize> Montgomery<N> {
    /// Raise a residue to a public 32-bit exponent using exactly 16 two-bit
    /// windows. Zero returns encoded one, including for base zero. This is
    /// arithmetic, not RSA exponent validation or a private-key API.
    /// A foreign base or destination is rejected before writing the result.
    pub fn pow_public_u32(
        &self,
        base: &Residue<'_, N>,
        exponent: u32,
        out: &mut Residue<'_, N>,
    ) -> Result<(), MontgomeryError> {
        self.pow_windows(base, exponent.to_be_bytes().into_iter(), out)
    }

    /// Raise a residue to a public exponent at the complete storage width.
    /// All bits, including leading zeros, are processed. Operands are
    /// public; fixed work at source level is not timing qualification.
    pub fn pow_public_wide(
        &self,
        base: &Residue<'_, N>,
        exponent: &Uint<N>,
        out: &mut Residue<'_, N>,
    ) -> Result<(), MontgomeryError> {
        let bytes = exponent
            .words
            .iter()
            .rev()
            .flat_map(|word| word.iter().rev().copied());
        self.pow_windows(base, bytes, out)
    }

    fn pow_windows(
        &self,
        base: &Residue<'_, N>,
        bytes: impl Iterator<Item = u8>,
        out: &mut Residue<'_, N>,
    ) -> Result<(), MontgomeryError> {
        self.check_context(base)?;
        self.check_context(out)?;
        self.power_into(base, bytes, &mut out.value);
        Ok(())
    }

    // All factors are canonical. Thus a*b < m*m < mR, and the reduced
    // output is canonical for the next iteration. No admission predicate
    // on either factor or their high product belongs inside this kernel.
    fn power_product(&self, a: &Uint<N>, b: &Uint<N>, out: &mut Uint<N>) {
        let mut lo = Uint::zero();
        let mut hi = Uint::zero();
        a.mul_wide(b, &mut lo, &mut hi);
        self.reduce_bounded(&mut lo, &mut hi, out);
    }

    pub(super) fn power_into(
        &self,
        base: &Residue<'_, N>,
        bytes: impl Iterator<Item = u8>,
        out: &mut Uint<N>,
    ) {
        let mut powers = core::array::from_fn(|_| Uint::zero());
        let [p0, p1, p2, p3] = &mut powers;
        let mut one = Uint::zero();
        if let [first, ..] = &mut one.words[..] {
            *first = 1u32.to_le_bytes();
        }
        self.power_product(&one, &self.rr, p0);
        p1.words.copy_from_slice(&base.value.words);
        self.power_product(p1, p1, p2);
        self.power_product(p1, p2, p3);

        let mut acc = Uint::zero();
        acc.words.copy_from_slice(&p0.words);
        let mut selected = Uint::zero();
        let mut squared = Uint::zero();
        let mut fourth = Uint::zero();
        for digit in windows(bytes) {
            // If acc represents b^k, append two bits: b^(4k + digit).
            self.power_product(&acc, &acc, &mut squared);
            self.power_product(&squared, &squared, &mut fourth);
            select(&powers, digit, &mut selected);
            self.power_product(&fourth, &selected, &mut acc);
        }
        out.words.copy_from_slice(&acc.words);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn windows_do_not_skip_or_reverse_bits() {
        for b in 0..=u8::MAX {
            let mut digits = super::windows([0, b].into_iter());
            for _ in 0..4 {
                assert_eq!(digits.next(), Some(0));
            }
            let mut rebuilt = 0u8;
            for _ in 0..4 {
                let d = digits.next().unwrap_or(u8::MAX);
                assert!(d <= 3);
                rebuilt = (rebuilt << 2) | d;
            }
            assert_eq!(rebuilt, b);
            assert_eq!(digits.next(), None);
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
fn selection_overwrites_a_limb() {
    use core::mem::ManuallyDrop;
    let vals: [u32; 4] = kani::any();
    let digit: u8 = kani::any();
    kani::assume(digit < 4);
    let powers = ManuallyDrop::new(vals.map(|v| Uint {
        words: [v.to_le_bytes()],
    }));
    let mut out = ManuallyDrop::new(Uint {
        words: [kani::any()],
    });
    select(&powers, digit, &mut out);
    let [word] = out.words;
    assert_eq!(u32::from_le_bytes(word), vals[usize::from(digit)]);
}
