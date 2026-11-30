//! Portable prime-field arithmetic for public inputs. No curve or key API.
#![no_std]
#![forbid(unsafe_code)]

use brynja_core::{Choice, ConditionalSelect, ConstantTimeEq, clear_owned_region};

mod batch;
pub use batch::BatchInvertError;
mod scalar;
pub use scalar::Scalar25519;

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

    /// Return the additive inverse if requested, otherwise the original value.
    pub fn conditional_negate(&self, negate: Choice) -> Self {
        Self::select(self, &Self::zero().sub(self), negate)
    }

    /// Multiplicative inverse of a public field element, or `None` for zero.
    /// All inputs follow the same exponentiation schedule before the zero check.
    /// This is not a machine-code timing guarantee.
    pub fn invert(&self) -> Option<Self> {
        let (t250, x11) = self.power_chain();
        // (2^250 - 1) * 32 + 11 = 2^255 - 21 = p - 2.
        let inverse = t250.squares::<5>().multiply(&x11);
        (!self.ct_eq(&Self::zero()).expose_public()).then_some(inverse)
    }

    /// Return the root with an even canonical encoding, or `None` for a nonsquare.
    /// Zero has root zero. For public inputs only; no timing guarantee.
    pub fn sqrt(&self) -> Option<Self> {
        // 2^((p-1)/4) mod p, little-endian. Its square is -1.
        const SQRT_M1: [u8; 32] = [
            0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18,
            0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f,
            0x80, 0x24, 0x83, 0x2b,
        ];
        let (t250, _) = self.power_chain();
        // (p+3)/8 = 2^252 - 2. For a square x the candidate squares to x or -x.
        let candidate = t250.squares::<2>().multiply(&self.square());
        let adjusted = candidate.multiply(&Self(SQRT_M1));
        let root = Self::select(&adjusted, &candidate, candidate.square().ct_eq(self));
        let valid = root.square().ct_eq(self);
        let even = root.conditional_negate(Choice::from_lsb(root.0[0]));
        valid.expose_public().then_some(even)
    }

    // Shared fixed addition chain: return x^(2^250-1) and x^11.
    fn power_chain(&self) -> (Self, Self) {
        let x2 = self.square();
        let x9 = x2.square().square().multiply(self);
        let x11 = x9.multiply(&x2);
        // tN = x^(2^N - 1). Squaring N times shifts the exponent by N bits.
        let t5 = x11.square().multiply(&x9);
        let t10 = t5.squares::<5>().multiply(&t5);
        let t20 = t10.squares::<10>().multiply(&t10);
        let t40 = t20.squares::<20>().multiply(&t20);
        let t50 = t40.squares::<10>().multiply(&t10);
        let t100 = t50.squares::<50>().multiply(&t50);
        let t200 = t100.squares::<100>().multiply(&t100);
        let t250 = t200.squares::<50>().multiply(&t50);
        (t250, x11)
    }

    fn squares<const N: usize>(&self) -> Self {
        let mut x = Self(self.0);
        for _ in 0..N {
            x = x.square();
        }
        x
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
