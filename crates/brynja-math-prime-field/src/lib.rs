//! Portable prime-field arithmetic for public inputs. No curve or key API.
#![no_std]
#![forbid(unsafe_code)]

use brynja_core::{Choice, ConditionalSelect, ConstantTimeEq, clear_owned_region};

#[cfg(kani)]
mod proofs;

/// An ordinary (not Montgomery-encoded) element of GF(2^255 - 19).
/// The modulus is part of the type; no runtime modulus or RSA residue is accepted.
/// The representation is canonical little-endian. No timing qualification.
pub struct Fp25519([u8; 32]);

impl Fp25519 {
    /// Canonical encoding of the modulus, not a valid field element.
    pub const MODULUS_LE: [u8; 32] = {
        let mut p = [0xff; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        p
    };

    /// Additive identity.
    pub const fn zero() -> Self {
        Self([0; 32])
    }

    /// Multiplicative identity.
    pub const fn one() -> Self {
        let mut bytes = [0; 32];
        bytes[0] = 1;
        Self(bytes)
    }

    /// Import public bytes strictly below the modulus. No top-bit masking
    /// or implicit reduction. This is not an X25519 wire decoder.
    pub fn from_canonical_le(bytes: &[u8; 32]) -> Option<Self> {
        let mut scratch = Self::zero();
        let below = subtract_into(bytes, &Self::MODULUS_LE, &mut scratch.0);
        below.expose_public().then(|| Self(*bytes))
    }

    /// Borrow the canonical little-endian bytes. Callers own any copies.
    pub const fn as_le_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Compare all bytes of two elements of this field.
    pub fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }

    /// Select the second element when the choice is true.
    pub fn select(first: &Self, second: &Self, choice: Choice) -> Self {
        Self(<[u8; 32]>::conditional_select(&first.0, &second.0, choice))
    }

    /// Canonical sum. The unreduced sum is at most 2p-2 < 2^256.
    pub fn add(&self, rhs: &Self) -> Self {
        let mut sum = Self::zero();
        add_into(&self.0, &rhs.0, &mut sum.0);
        let mut reduced = Self::zero();
        let below = subtract_into(&sum.0, &Self::MODULUS_LE, &mut reduced.0);
        Self::select(&reduced, &sum, below)
    }

    /// Canonical difference. On borrow, adding p to the wrapped
    /// difference gives the desired result modulo 2^256.
    pub fn sub(&self, rhs: &Self) -> Self {
        let mut difference = Self::zero();
        let borrow = subtract_into(&self.0, &rhs.0, &mut difference.0);
        let mut corrected = Self::zero();
        add_into(&difference.0, &Self::MODULUS_LE, &mut corrected.0);
        Self::select(&difference, &corrected, borrow)
    }

    /// Portable reference product. Processes all 256 bits; not an accelerated kernel.
    pub fn multiply(&self, rhs: &Self) -> Self {
        Self::accumulate_bits(&rhs.0, self)
    }

    /// Canonical square.
    pub fn square(&self) -> Self {
        self.multiply(self)
    }

    /// Reduce an unsigned 512-bit little-endian integer modulo p. Unlike
    /// canonical decoding, every value of the input width is admitted.
    pub fn reduce_wide_le(bytes: &[u8; 64]) -> Self {
        Self::accumulate_bits(bytes, &Self::one())
    }

    // Prefix invariant: acc = (high bits consumed so far) * unit mod p.
    fn accumulate_bits(bytes: &[u8], unit: &Self) -> Self {
        let mut acc = Self::zero();
        for byte in bytes.iter().rev() {
            for shift in (0..8).rev() {
                let doubled = acc.add(&acc);
                let plus = doubled.add(unit);
                acc = Self::select(&doubled, &plus, Choice::from_lsb(byte >> shift));
            }
        }
        acc
    }
}

impl Drop for Fp25519 {
    fn drop(&mut self) {
        let _ = clear_owned_region(&mut self.0);
    }
}

fn add_into(a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) {
    let mut carry = 0u8;
    for ((a, b), dest) in a.iter().zip(b).zip(out) {
        let sum = u16::from(*a)
            .wrapping_add(u16::from(*b))
            .wrapping_add(u16::from(carry));
        [*dest, carry] = sum.to_le_bytes();
    }
}

fn subtract_into(a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) -> Choice {
    let mut borrow = 0u8;
    for ((a, b), dest) in a.iter().zip(b).zip(out) {
        let diff = u16::from(*a)
            .wrapping_sub(u16::from(*b))
            .wrapping_sub(u16::from(borrow));
        let [low, high] = diff.to_le_bytes();
        *dest = low;
        borrow = high & 1;
    }
    Choice::from_lsb(borrow)
}
