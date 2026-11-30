use super::{Uint, product::mac};
use brynja_core::Choice;

mod exponent;
mod rsa_bounds;
#[cfg(feature = "secret-exponent")]
pub(crate) mod secret;

#[cfg(kani)]
mod two_limb_proofs;

/// Arithmetic for a public odd modulus m > 1, with R = 2^BITS. This does
/// not test primality. Residue admission is for public inputs only; the
/// opt-in secret exponent is supplied separately. No timing qualification.
pub struct Montgomery<const N: usize> {
    modulus: Uint<N>,
    neg_inv: u32,
    rr: Uint<N>,
}

/// A canonical encoded value borrowed from exactly one live context.
/// Its integer and context cannot be replaced independently by the caller.
pub struct Residue<'m, const N: usize> {
    context: &'m Montgomery<N>,
    value: Uint<N>,
}

impl<const N: usize> Residue<'_, N> {
    /// Export the public **encoded** representation, not the decoded integer.
    pub fn write_encoded_be_bytes(&self, out: &mut [u8]) -> Result<(), crate::WidthError> {
        self.value.write_be_bytes(out)
    }
}

/// Public input outside the Montgomery arithmetic contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MontgomeryError {
    /// The public modulus was even or less than two.
    InvalidModulus,
    /// An operand was not canonical, or a double-width input was >= mR.
    OutOfRange,
    /// An input or destination belongs to another context instance.
    ContextMismatch,
}

impl core::fmt::Display for MontgomeryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidModulus => "invalid Montgomery modulus",
            Self::OutOfRange => "Montgomery operand out of range",
            Self::ContextMismatch => "Montgomery context mismatch",
        })
    }
}
impl core::error::Error for MontgomeryError {}

impl<const N: usize> Montgomery<N> {
    /// Admit a public modulus without trimming leading zero limbs.
    pub fn new(modulus: Uint<N>) -> Result<Self, MontgomeryError> {
        let mut rr = Uint::zero();
        let [unit, ..] = &mut rr.words[..] else {
            return Err(MontgomeryError::InvalidModulus);
        };
        *unit = 1u32.to_le_bytes();
        let [first, ..] = &modulus.words[..] else {
            return Err(MontgomeryError::InvalidModulus);
        };
        let odd = u32::from_le_bytes(*first);
        if odd & 1 == 0 || !rr.ct_lt(&modulus).expose_public() {
            return Err(MontgomeryError::InvalidModulus);
        }
        // Newton iteration doubles the number of correct low bits each step.
        let mut inv = 1u32;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub(odd.wrapping_mul(inv)));
        }
        let mut tmp = Uint::zero();
        for _ in 0..2 {
            for _ in 0..Uint::<N>::BITS {
                tmp.words.copy_from_slice(&rr.words);
                let carry = rr.add_assign(&tmp);
                subtract_once(&mut rr, carry, &modulus, &mut tmp);
            }
        }
        Ok(Self {
            modulus,
            neg_inv: inv.wrapping_neg(),
            rr,
        })
    }

    fn check(&self, a: &Uint<N>) -> Result<(), MontgomeryError> {
        if a.ct_lt(&self.modulus).expose_public() {
            Ok(())
        } else {
            Err(MontgomeryError::OutOfRange)
        }
    }

    /// Create an encoded zero bound to this instance without allocating.
    ///
    /// ```
    /// use brynja_math_fixed::{Montgomery2048, Uint2048};
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut bytes = [0; Uint2048::BYTES];
    /// bytes[Uint2048::BYTES - 1] = 17;
    /// let ctx = Montgomery2048::new(Uint2048::from_be_bytes(&bytes)?)?;
    /// bytes[Uint2048::BYTES - 1] = 3;
    /// let mut ordinary = Uint2048::from_be_bytes(&bytes)?;
    /// let mut x = ctx.zero_residue();
    /// let mut square = ctx.zero_residue();
    /// ctx.encode(&ordinary, &mut x)?;
    /// ctx.multiply(&x, &x, &mut square)?;
    /// ctx.decode(&square, &mut ordinary)?;
    /// ordinary.write_be_bytes(&mut bytes)?;
    /// assert_eq!(bytes[Uint2048::BYTES - 1], 9);
    /// # Ok(()) }
    /// ```
    pub fn zero_residue(&self) -> Residue<'_, N> {
        Residue {
            context: self,
            value: Uint::zero(),
        }
    }

    fn check_context(&self, r: &Residue<'_, N>) -> Result<(), MontgomeryError> {
        if core::ptr::eq(self, r.context) {
            Ok(())
        } else {
            Err(MontgomeryError::ContextMismatch)
        }
    }

    /// Write aR mod m for 0 <= a < m. Rejection leaves out unchanged.
    pub fn encode(&self, a: &Uint<N>, out: &mut Residue<'_, N>) -> Result<(), MontgomeryError> {
        self.check_context(out)?;
        self.check(a)?;
        self.multiply_canonical(a, &self.rr, &mut out.value);
        Ok(())
    }

    /// Write a/R mod m for a canonical Montgomery residue.
    pub fn decode(&self, a: &Residue<'_, N>, out: &mut Uint<N>) -> Result<(), MontgomeryError> {
        self.check_context(a)?;
        self.reduce_wide(&a.value, &Uint::zero(), out)
    }

    /// Write ab/R mod m for canonical inputs under this context. Outputs
    /// cannot alias inputs. Both inputs may be the same (Montgomery square).
    pub fn multiply(
        &self,
        a: &Residue<'_, N>,
        b: &Residue<'_, N>,
        out: &mut Residue<'_, N>,
    ) -> Result<(), MontgomeryError> {
        self.check_context(a)?;
        self.check_context(b)?;
        self.check_context(out)?;
        self.multiply_canonical(&a.value, &b.value, &mut out.value);
        Ok(())
    }

    fn multiply_canonical(&self, a: &Uint<N>, b: &Uint<N>, out: &mut Uint<N>) {
        let mut lo = Uint::zero();
        let mut hi = Uint::zero();
        a.mul_wide(b, &mut lo, &mut hi);
        self.reduce(&mut lo, &mut hi, out);
    }

    /// Write T/R mod m for T = high*R + low. Requires high < m;
    /// on rejection out is unchanged. Inputs are never mutated.
    pub fn reduce_wide(
        &self,
        low: &Uint<N>,
        high: &Uint<N>,
        out: &mut Uint<N>,
    ) -> Result<(), MontgomeryError> {
        self.check(high)?;
        let mut lo = Uint::zero();
        let mut hi = Uint::zero();
        lo.words.copy_from_slice(&low.words);
        hi.words.copy_from_slice(&high.words);
        self.reduce(&mut lo, &mut hi, out);
        Ok(())
    }

    fn reduce(&self, lo: &mut Uint<N>, hi: &mut Uint<N>, out: &mut Uint<N>) {
        debug_assert!(
            hi.ct_lt(&self.modulus).expose_public(),
            "REDC requires T < mR"
        );
        let extra = self.reduce_bounded(lo, hi, out);
        debug_assert!(extra <= 1);
    }

    // The caller establishes T < mR. Do not branch on limb-derived checks,
    // even in debug builds: powers and their products can depend on an exponent.
    // The public wrapper separately checks the bound and the final carry.
    fn reduce_bounded(&self, lo: &mut Uint<N>, hi: &mut Uint<N>, out: &mut Uint<N>) -> u32 {
        let mut extra = 0u32;
        let mut lower = &mut lo.words[..];
        let mut i = 0usize;
        while let Some((first, tail)) = lower.split_first_mut() {
            let (upper, rest) = hi.words.split_at_mut(i);
            let q = u32::from_le_bytes(*first).wrapping_mul(self.neg_inv);
            let mut carry = 0;
            for (z, m) in core::iter::once(first)
                .chain(tail.iter_mut())
                .chain(upper)
                .zip(&self.modulus.words)
            {
                carry = mac(z, q, *m, carry);
            }
            // Propagate through the entire remaining public width, even
            // for zero carry. Each completed low limb is now zero.
            for z in rest {
                let (v, c) = u32::from_le_bytes(*z).overflowing_add(carry);
                *z = v.to_le_bytes();
                carry = u32::from(c);
            }
            extra = extra.wrapping_add(carry);
            lower = tail;
            i = i.wrapping_add(1);
        }
        // T < mR and the added multiple is at most (R-1)m, so division
        // by R leaves a value < 2m, with at most one bit above the width.
        subtract_once(
            hi,
            Choice::from_lsb(extra.to_le_bytes()[0]),
            &self.modulus,
            lo,
        );
        out.words.copy_from_slice(&hi.words);
        extra
    }
}

fn subtract_once<const N: usize>(lo: &mut Uint<N>, high: Choice, m: &Uint<N>, tmp: &mut Uint<N>) {
    tmp.words.copy_from_slice(&lo.words);
    let borrow = tmp.sub_assign(m);
    lo.conditional_assign(tmp, high.or(borrow.not()));
}

#[cfg(all(test, debug_assertions))]
#[test]
#[should_panic(expected = "REDC requires T < mR")]
fn internal_redc_rejects_high_equal_to_modulus_in_debug() {
    let three = || Uint::<1> {
        words: [3u32.to_le_bytes()],
    };
    let Ok(ctx) = Montgomery::new(three()) else {
        unreachable!()
    };
    ctx.reduce(&mut Uint::zero(), &mut three(), &mut Uint::zero());
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn one_limb_redc_matches_end_around_carry() {
    // For m = 2^32 - 1, R == 1 mod m and -m^-1 == 1 mod R.
    // Exercise the actual cancellation, extra carry and selection for
    // arbitrary admissible high words and the bottom/top 256 low words,
    // not the context constructor or all double-width inputs.
    use core::mem::ManuallyDrop;
    let byte = u32::from(kani::any::<u8>());
    let low = if kani::any() { byte } else { !byte };
    let high: u32 = kani::any();
    kani::assume(high < u32::MAX);
    let word = |x: u32| Uint::<1> {
        words: [x.to_le_bytes()],
    };
    let ctx = ManuallyDrop::new(Montgomery {
        modulus: word(u32::MAX),
        neg_inv: 1,
        rr: word(1),
    });
    let mut lo = ManuallyDrop::new(word(low));
    let mut hi = ManuallyDrop::new(word(high));
    let mut out = ManuallyDrop::new(word(0));
    ctx.reduce(&mut lo, &mut hi, &mut out);
    let sum = u64::from(low) + u64::from(high);
    let m = u64::from(u32::MAX);
    let [result] = out.words;
    assert_eq!(
        u64::from(u32::from_le_bytes(result)),
        if sum >= m { sum - m } else { sum }
    );
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn bounded_final_subtraction_is_canonical() {
    use core::mem::ManuallyDrop;
    let m: u32 = kani::any();
    let low: u32 = kani::any();
    let high: bool = kani::any();
    let value = (u64::from(high) << 32) | u64::from(low);
    kani::assume(m > 1 && value < 2 * u64::from(m));
    let make = |x: u32| {
        ManuallyDrop::new(Uint::<1> {
            words: [x.to_le_bytes()],
        })
    };
    let mut lo = make(low);
    subtract_once(
        &mut lo,
        Choice::from_lsb(u8::from(high)),
        &make(m),
        &mut make(0),
    );
    let [word] = lo.words;
    let result = u32::from_le_bytes(word);
    assert!(result < m);
    assert_eq!(
        u64::from(result),
        if value < u64::from(m) {
            value
        } else {
            value - u64::from(m)
        }
    );
}
