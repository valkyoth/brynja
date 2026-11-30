use super::{Uint, product::mac};
use brynja_core::Choice;

/// Arithmetic for a public odd modulus m > 1, with R = 2^BITS. This does
/// not test primality or admit private inputs. Operands and their admission
/// status are public; no target timing qualification is implied.
pub struct Montgomery<const N: usize> {
    modulus: Uint<N>,
    neg_inv: u32,
    rr: Uint<N>,
}

/// Public input outside the Montgomery arithmetic contract.
#[derive(Debug, PartialEq, Eq)]
pub enum MontgomeryError {
    /// The public modulus was even or less than two.
    InvalidModulus,
    /// An operand was not canonical, or a double-width input was >= mR.
    OutOfRange,
}

impl core::fmt::Display for MontgomeryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidModulus => "invalid Montgomery modulus",
            Self::OutOfRange => "Montgomery operand out of range",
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

    /// Write aR mod m for 0 <= a < m. Rejection leaves out unchanged.
    pub fn encode(&self, a: &Uint<N>, out: &mut Uint<N>) -> Result<(), MontgomeryError> {
        self.multiply(a, &self.rr, out)
    }

    /// Write a/R mod m for a canonical Montgomery residue.
    pub fn decode(&self, a: &Uint<N>, out: &mut Uint<N>) -> Result<(), MontgomeryError> {
        self.check(a)?;
        self.reduce_wide(a, &Uint::zero(), out)
    }

    /// Write ab/R mod m for canonical inputs under this context. Outputs
    /// cannot alias inputs. Both inputs may be the same (Montgomery square).
    pub fn multiply(
        &self,
        a: &Uint<N>,
        b: &Uint<N>,
        out: &mut Uint<N>,
    ) -> Result<(), MontgomeryError> {
        self.check(a)?;
        self.check(b)?;
        let mut lo = Uint::zero();
        let mut hi = Uint::zero();
        a.mul_wide(b, &mut lo, &mut hi);
        self.reduce(&mut lo, &mut hi, out);
        Ok(())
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
        let mut extra = 0u32;
        for i in 0..N {
            let (_, lower) = lo.words.split_at_mut(i);
            let (upper, rest) = hi.words.split_at_mut(i);
            let [first, ..] = &*lower else { unreachable!() };
            let q = u32::from_le_bytes(*first).wrapping_mul(self.neg_inv);
            let mut carry = 0;
            for (z, m) in lower.iter_mut().chain(upper).zip(&self.modulus.words) {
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
    }
}

fn subtract_once<const N: usize>(lo: &mut Uint<N>, high: Choice, m: &Uint<N>, tmp: &mut Uint<N>) {
    tmp.words.copy_from_slice(&lo.words);
    let borrow = tmp.sub_assign(m);
    lo.conditional_assign(tmp, high.or(borrow.not()));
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
