use crate::WidthError;
use brynja_core::{Choice, ConstantTimeEq, clear_owned_region, compiler_barrier};

pub(crate) mod montgomery;
mod product;

/// Little-endian base-2^32 limbs, each stored as four bytes so the entire
/// owned region can be cleared through a safe, contiguous byte borrow.
/// Only concrete width aliases are exported. No Copy, Clone or formatting.
pub struct Uint<const N: usize> {
    words: [[u8; 4]; N],
}

impl<const N: usize> Uint<N> {
    /// Number of 32-bit limbs in the storage type.
    pub const LIMBS: usize = N;
    /// Exact length of an encoding.
    pub const BYTES: usize = core::mem::size_of::<[[u8; 4]; N]>();
    /// Exact capacity in bits.
    pub const BITS: usize = Self::BYTES * 8;

    /// Zero at the selected width. Leading zero limbs are always retained.
    pub const fn zero() -> Self {
        const { assert!(N > 0) };
        Self { words: [[0; 4]; N] }
    }

    /// Import exactly one full-width unsigned big-endian encoding. Leading
    /// zeros are part of this fixed-width encoding, not a DER sign prefix.
    /// For public data: returning by value may copy an entire temporary.
    pub fn from_be_bytes(input: &[u8]) -> Result<Self, WidthError> {
        let chunks = Self::checked_chunks(input)?;
        let mut value = Self::zero();
        value.assign_chunks(chunks);
        Ok(value)
    }

    /// Import into existing storage, without returning a full-width temporary.
    /// Wrong lengths leave the previous value unchanged. This is not a
    /// guarantee against compiler-generated copies, moves or spills.
    pub fn assign_be_bytes(&mut self, input: &[u8]) -> Result<(), WidthError> {
        self.assign_chunks(Self::checked_chunks(input)?);
        Ok(())
    }

    fn checked_chunks(input: &[u8]) -> Result<&[[u8; 4]], WidthError> {
        let (chunks, rest) = input.as_chunks::<4>();
        if chunks.len() != N || !rest.is_empty() {
            return Err(WidthError);
        }
        Ok(chunks)
    }

    fn assign_chunks(&mut self, chunks: &[[u8; 4]]) {
        for (word, chunk) in self.words.iter_mut().zip(chunks.iter().rev()) {
            *word = u32::from_be_bytes(*chunk).to_le_bytes();
        }
    }

    /// Write the full width into caller-owned storage. A width error leaves
    /// the destination unchanged; the caller owns and must protect the copy.
    pub fn write_be_bytes(&self, out: &mut [u8]) -> Result<(), WidthError> {
        let (chunks, rest) = out.as_chunks_mut::<4>();
        if chunks.len() != N || !rest.is_empty() {
            return Err(WidthError);
        }
        for (chunk, word) in chunks.iter_mut().rev().zip(&self.words) {
            *chunk = u32::from_le_bytes(*word).to_be_bytes();
        }
        Ok(())
    }

    /// Add modulo the storage width, returning the final carry.
    pub fn add_assign(&mut self, rhs: &Self) -> Choice {
        let mut carry = 0;
        for (word, other) in self.words.iter_mut().zip(&rhs.words) {
            let (sum, next) = add_word(*word, *other, carry);
            *word = sum.to_le_bytes();
            carry = next;
        }
        Choice::from_lsb(compiler_barrier(carry))
    }

    /// Subtract modulo the storage width, returning the final borrow.
    pub fn sub_assign(&mut self, rhs: &Self) -> Choice {
        let mut borrow = 0;
        for (word, other) in self.words.iter_mut().zip(&rhs.words) {
            let (diff, next) = sub_word(*word, *other, borrow);
            *word = diff.to_le_bytes();
            borrow = next;
        }
        Choice::from_lsb(compiler_barrier(borrow))
    }

    /// Unsigned less-than; traverse all limbs even when the result is known.
    pub fn ct_lt(&self, rhs: &Self) -> Choice {
        let mut borrow = 0;
        for (word, other) in self.words.iter().zip(&rhs.words) {
            borrow = sub_word(*word, *other, borrow).1;
        }
        Choice::from_lsb(compiler_barrier(borrow))
    }

    /// Keep this value when the decision is false, or assign the other
    /// value when true. Visits all limbs without declassifying the choice.
    pub fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        let mask = choice.mask();
        for (a, b) in self.words.iter_mut().zip(&other.words) {
            *a = mask
                .select_u32(u32::from_le_bytes(*a), u32::from_le_bytes(*b))
                .to_le_bytes();
        }
    }

    /// Exchange both values in place only when the opaque decision is true.
    pub fn conditional_swap(&mut self, other: &mut Self, choice: Choice) {
        let mask = choice.mask();
        for (a, b) in self.words.iter_mut().zip(&mut other.words) {
            let x = u32::from_le_bytes(*a);
            let y = u32::from_le_bytes(*b);
            let delta = mask.select_u32(0, x ^ y);
            *a = (x ^ delta).to_le_bytes();
            *b = (y ^ delta).to_le_bytes();
        }
    }

    /// Logical left shift by a **public** bit count. Discard overflow;
    /// shifting by the width or more gives zero, never a masked count.
    pub fn shl_assign(&mut self, bits: usize) {
        let whole = bits / 32;
        if whole >= N {
            self.clear();
            return;
        }
        if whole != 0 {
            // Move live limbs high-to-low so no subsequent source is lost.
            // The displaced low limbs are cleared before the bit shift.
            for (src, dst) in (0..N.wrapping_sub(whole)).zip(whole..N).rev() {
                self.words.swap(src, dst);
            }
        }
        let (zeros, words) = self.words.split_at_mut(whole);
        zeros.fill([0; 4]);
        let part = bits % 32;
        if part != 0 {
            let mut carry = 0;
            for word in words {
                let v = u32::from_le_bytes(*word);
                *word = ((v << part) | carry).to_le_bytes();
                carry = v >> 32_usize.wrapping_sub(part);
            }
        }
    }

    /// Logical right shift by a **public** bit count; zero-fill high bits.
    pub fn shr_assign(&mut self, bits: usize) {
        let whole = bits / 32;
        if whole >= N {
            self.clear();
            return;
        }
        if whole != 0 {
            // For a right shift the safe traversal direction is low-to-high.
            for (dst, src) in (0..N.wrapping_sub(whole)).zip(whole..N) {
                self.words.swap(dst, src);
            }
        }
        let (words, zeros) = self.words.split_at_mut(N.wrapping_sub(whole));
        zeros.fill([0; 4]);
        let part = bits % 32;
        if part != 0 {
            let mut carry = 0;
            for word in words.iter_mut().rev() {
                let v = u32::from_le_bytes(*word);
                *word = ((v >> part) | carry).to_le_bytes();
                carry = v << 32_usize.wrapping_sub(part);
            }
        }
    }

    /// Clear the owned storage. This does not erase caller buffers, compiler
    /// temporaries, registers, or copies made by moving this value.
    pub fn clear(&mut self) {
        let _ = clear_owned_region(self.words.as_flattened_mut());
    }
}

// Incoming and outgoing flags are numeric bits. These widened equations
// avoid boolean decisions, but do not qualify any compiler's emitted code.
fn add_word(a: [u8; 4], b: [u8; 4], carry: u8) -> (u32, u8) {
    let s = u64::from(u32::from_le_bytes(a))
        .wrapping_add(u64::from(u32::from_le_bytes(b)))
        .wrapping_add(u64::from(carry));
    let [a, b, c, d, next, ..] = s.to_le_bytes();
    (u32::from_le_bytes([a, b, c, d]), next)
}

fn sub_word(a: [u8; 4], b: [u8; 4], borrow: u8) -> (u32, u8) {
    let d = u64::from(u32::from_le_bytes(a))
        .wrapping_sub(u64::from(u32::from_le_bytes(b)))
        .wrapping_sub(u64::from(borrow));
    let [a, b, c, d, _, _, _, high] = d.to_le_bytes();
    (u32::from_le_bytes([a, b, c, d]), high >> 7)
}

impl<const N: usize> ConstantTimeEq for Uint<N> {
    fn ct_eq(&self, rhs: &Self) -> Choice {
        let difference = self
            .words
            .iter()
            .zip(&rhs.words)
            .fold(0_u32, |diff, (a, b)| {
                diff | (u32::from_le_bytes(*a) ^ u32::from_le_bytes(*b))
            });
        // A barrier may materialize its operand on the stack. Give it only
        // the normalized equality decision, not the per-bit mismatch pattern.
        compiler_barrier::<Choice>(difference.ct_eq(&0))
    }
}

impl<const N: usize> Drop for Uint<N> {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::Uint;
    use crate::WidthError;

    #[test]
    fn shifts_across_two_limbs() -> Result<(), WidthError> {
        let n = 0x0080_0040_00d0_0000_u64;
        for bits in 0..=64 {
            let mut l = Uint::<2>::from_be_bytes(&n.to_be_bytes())?;
            let mut r = Uint::<2>::from_be_bytes(&n.to_be_bytes())?;
            let mut out = [0; 8];
            l.shl_assign(bits);
            r.shr_assign(bits);
            l.write_be_bytes(&mut out)?;
            assert_eq!(
                u64::from_be_bytes(out),
                if bits < 64 { n << bits } else { 0 }
            );
            r.write_be_bytes(&mut out)?;
            assert_eq!(
                u64::from_be_bytes(out),
                if bits < 64 { n >> bits } else { 0 }
            );
        }
        Ok(())
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
fn two_limb_chain_matches_u64() {
    // Deliberately isolate arithmetic: the platform-specific Drop routine
    // is not part of this proof. No allocation or secret test data here.
    use core::mem::ManuallyDrop;
    fn make(x: u64) -> ManuallyDrop<Uint<2>> {
        let [a, b, c, d, e, f, g, h] = x.to_le_bytes();
        ManuallyDrop::new(Uint {
            words: [[a, b, c, d], [e, f, g, h]],
        })
    }
    fn read(value: &Uint<2>) -> u64 {
        let [[a, b, c, d], [e, f, g, h]] = value.words;
        u64::from_le_bytes([a, b, c, d, e, f, g, h])
    }
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let mut sum = make(a);
    let mut diff = make(a);
    let rhs = make(b);
    assert_eq!(sum.ct_eq(&rhs).expose_public(), a == b);
    assert_eq!(sum.ct_lt(&rhs).expose_public(), a < b);
    let carry = sum.add_assign(&rhs).expose_public();
    let borrow = diff.sub_assign(&rhs).expose_public();
    assert_eq!((read(&sum), carry), a.overflowing_add(b));
    assert_eq!((read(&diff), borrow), a.overflowing_sub(b));
    let mut x = make(a);
    let mut y = make(b);
    let decision = x.ct_lt(&y);
    x.conditional_swap(&mut y, decision);
    assert_eq!((read(&x), read(&y)), (a.max(b), a.min(b)));
    x.conditional_assign(&y, decision);
    assert_eq!(read(&x), a);
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(10)]
fn two_limb_encoding_and_public_shifts() {
    let input: [u8; 8] = kani::any();
    let n = u64::from_be_bytes(input);
    let bits: usize = kani::any();
    let mut left = Uint::<2>::zero();
    let mut right = Uint::<2>::zero();
    assert_eq!(left.assign_be_bytes(&input), Ok(()));
    assert_eq!(right.assign_be_bytes(&input), Ok(()));
    let mut out = [0; 8];
    assert_eq!(left.write_be_bytes(&mut out), Ok(()));
    assert_eq!(out, input);
    left.shl_assign(bits);
    right.shr_assign(bits);
    assert_eq!(left.write_be_bytes(&mut out), Ok(()));
    assert!(
        u64::from_be_bytes(out) == if bits < 64 { n << bits } else { 0 },
        "left shift result"
    );
    assert_eq!(right.write_be_bytes(&mut out), Ok(()));
    assert!(
        u64::from_be_bytes(out) == if bits < 64 { n >> bits } else { 0 },
        "right shift result"
    );
}

#[cfg(kani)]
#[kani::proof]
fn arbitrary_limb_transition() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let bit: bool = kani::any();
    let (sum, carry) = add_word(a.to_le_bytes(), b.to_le_bytes(), u8::from(bit));
    let (diff, borrow) = sub_word(a.to_le_bytes(), b.to_le_bytes(), u8::from(bit));
    assert!(carry <= 1 && borrow <= 1);
    let radix = 1_u64 << 32;
    assert_eq!(
        u64::from(sum) + u64::from(carry) * radix,
        u64::from(a) + u64::from(b) + u64::from(bit)
    );
    assert_eq!(
        u64::from(a) + u64::from(borrow) * radix,
        u64::from(diff) + u64::from(b) + u64::from(bit)
    );
}
