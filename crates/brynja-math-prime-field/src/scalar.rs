use crate::subtract_into;
use brynja_core::{ConditionalSelect, clear_owned_region};

/// A public integer modulo the prime order L of the 25519 prime-order subgroup.
///
/// Distinct from a coordinate in GF(2^255 - 19). Zero is a valid residue.
/// Neither constructor clamps bytes or imports private keys.
pub struct Scalar25519([u8; 32]);

impl Scalar25519 {
    /// L = 2^252 + 27742317777372353535851937790883648493 (RFC 8032 §5.1).
    pub const ORDER_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    /// Decode exactly 32 public little-endian bytes. Rejects L and above.
    pub fn from_canonical_le(bytes: &[u8; 32]) -> Option<Self> {
        let mut scratch = Self([0; 32]);
        let below = subtract_into(bytes, &Self::ORDER_LE, &mut scratch.0);
        below.expose_public().then(|| Self(*bytes))
    }

    /// Borrow the canonical little-endian bytes. Callers own any copies.
    pub const fn as_le_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Reduce a public 512-bit little-endian integer modulo L. Never rejects.
    pub fn reduce_wide_le(bytes: &[u8; 64]) -> Self {
        let mut acc = Self([0; 32]);
        for byte in bytes.iter().rev() {
            for shift in (0..8).rev() {
                acc.push_bit(((byte >> shift) & 1) != 0);
            }
        }
        acc
    }

    // Horner step: if acc < L, 2*acc + bit < 2*L < 2^256.
    // Exactly one trial subtraction suffices, including when the sum equals L.
    pub(super) fn push_bit(&mut self, bit: bool) {
        let mut carry = u8::from(bit);
        for byte in &mut self.0 {
            let next = *byte >> 7;
            *byte = (*byte << 1) | carry;
            carry = next;
        }
        let mut reduced = Self([0; 32]);
        let below = subtract_into(&self.0, &Self::ORDER_LE, &mut reduced.0);
        self.0 = <[u8; 32]>::conditional_select(&reduced.0, &self.0, below);
    }
}

impl Drop for Scalar25519 {
    fn drop(&mut self) {
        let _ = clear_owned_region(&mut self.0);
    }
}
