use crate::WidthError;
use brynja_core::{Choice, ConstantTimeEq, clear_owned_region};

/// Little-endian base-2^32 limbs, each stored as four bytes so the entire
/// owned region can be cleared through a safe, contiguous byte borrow.
/// Only concrete width aliases are exported. No Copy, Clone or formatting.
pub struct Uint<const N: usize> {
    words: [[u8; 4]; N],
}

impl<const N: usize> Uint<N> {
    /// Zero at the selected width. Leading zero limbs are always retained.
    pub const fn zero() -> Self {
        Self { words: [[0; 4]; N] }
    }

    /// Import exactly one full-width unsigned big-endian encoding. Leading
    /// zeros are part of this fixed-width encoding, not a DER sign prefix.
    pub fn from_be_bytes(input: &[u8]) -> Result<Self, WidthError> {
        let (chunks, rest) = input.as_chunks::<4>();
        if chunks.len() != N || !rest.is_empty() {
            return Err(WidthError);
        }
        let mut value = Self::zero();
        for (word, chunk) in value.words.iter_mut().zip(chunks.iter().rev()) {
            *word = u32::from_be_bytes(*chunk).to_le_bytes();
        }
        Ok(value)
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
        let mut carry = false;
        for (word, other) in self.words.iter_mut().zip(&rhs.words) {
            let (sum, next) = add_word(*word, *other, carry);
            *word = sum.to_le_bytes();
            carry = next;
        }
        Choice::from_lsb(u8::from(carry))
    }

    /// Subtract modulo the storage width, returning the final borrow.
    pub fn sub_assign(&mut self, rhs: &Self) -> Choice {
        let mut borrow = false;
        for (word, other) in self.words.iter_mut().zip(&rhs.words) {
            let (diff, next) = sub_word(*word, *other, borrow);
            *word = diff.to_le_bytes();
            borrow = next;
        }
        Choice::from_lsb(u8::from(borrow))
    }

    /// Unsigned less-than; traverse all limbs even when the result is known.
    pub fn ct_lt(&self, rhs: &Self) -> Choice {
        let mut borrow = false;
        for (word, other) in self.words.iter().zip(&rhs.words) {
            borrow = sub_word(*word, *other, borrow).1;
        }
        Choice::from_lsb(u8::from(borrow))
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
            self.words.copy_within(..N.wrapping_sub(whole), whole);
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
            self.words.copy_within(whole.., 0);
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

fn add_word(a: [u8; 4], b: [u8; 4], carry: bool) -> (u32, bool) {
    let (s, c1) = u32::from_le_bytes(a).overflowing_add(u32::from_le_bytes(b));
    let (s, c2) = s.overflowing_add(u32::from(carry));
    (s, c1 | c2)
}

fn sub_word(a: [u8; 4], b: [u8; 4], borrow: bool) -> (u32, bool) {
    let (d, b1) = u32::from_le_bytes(a).overflowing_sub(u32::from_le_bytes(b));
    let (d, b2) = d.overflowing_sub(u32::from(borrow));
    (d, b1 | b2)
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
        difference.ct_eq(&0)
    }
}

impl<const N: usize> Drop for Uint<N> {
    fn drop(&mut self) {
        self.clear();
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
}

#[cfg(kani)]
#[kani::proof]
fn arbitrary_limb_transition() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let bit: bool = kani::any();
    let (sum, carry) = add_word(a.to_le_bytes(), b.to_le_bytes(), bit);
    let (diff, borrow) = sub_word(a.to_le_bytes(), b.to_le_bytes(), bit);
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
