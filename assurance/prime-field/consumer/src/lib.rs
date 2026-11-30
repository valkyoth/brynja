//! Downstream public-input computation against the unpacked field archive.
#![no_std]
#![forbid(unsafe_code)]

use brynja_math_prime_field::Fp25519;

/// Compute (x² + w)x - 1 for a canonical x and an arbitrary wide integer w.
/// A noncanonical x leaves the caller's output unchanged.
pub fn evaluate(x: &[u8; 32], wide: &[u8; 64], out: &mut [u8; 32]) -> Option<()> {
    let x = Fp25519::from_canonical_le(x)?;
    let w = Fp25519::reduce_wide_le(wide);
    let result = x.square().add(&w).multiply(&x).sub(&Fp25519::one());
    out.copy_from_slice(result.as_le_bytes());
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_and_rejects_noncanonical_input() {
        let mut encoded = [0; 32];
        encoded[0] = 3;
        let mut wide = [0; 64];
        wide[32] = 1; // 2^256 == 38 mod p
        let mut out = [0xa5; 32];
        assert_eq!(evaluate(&Fp25519::MODULUS_LE, &wide, &mut out), None);
        assert_eq!(out, [0xa5; 32]);
        assert_eq!(evaluate(&encoded, &wide, &mut out), Some(()));
        let mut expected = [0; 32];
        expected[0] = 140; // (9 + 38) * 3 - 1
        assert_eq!(out, expected);
    }
}
