//! Public subgroup-order import and reduction are distinct from coordinate arithmetic.
use brynja_math_prime_field::{Fp25519, Scalar25519};

#[test]
fn import_is_strict_and_does_not_clamp() {
    let order = Scalar25519::ORDER_LE;
    let mut below = order;
    below[0] -= 1;
    let mut above = order;
    above[0] += 1;
    let mut one = [0; 32];
    one[0] = 1;
    for input in [[0; 32], one, below] {
        assert_eq!(
            Scalar25519::from_canonical_le(&input)
                .as_ref()
                .map(Scalar25519::as_le_bytes),
            Some(&input)
        );
    }
    for input in [order, above, Fp25519::MODULUS_LE, [0xff; 32]] {
        assert!(Scalar25519::from_canonical_le(&input).is_none());
    }
    assert!(Fp25519::from_canonical_le(&order).is_some());
    let mut wide = [0; 64];
    wide[..32].copy_from_slice(&order);
    assert_eq!(Scalar25519::reduce_wide_le(&wide).as_le_bytes(), &[0; 32]);
}

#[test]
fn wide_reduction_matches_integer_oracle() -> Result<(), Box<dyn std::error::Error>> {
    let rows = include_str!("data/scalar25519.txt");
    assert_eq!(rows.lines().count(), 44);
    for row in rows.lines() {
        let (input, expected) = row.split_once(' ').ok_or("missing residue")?;
        let mut wide = [0; 64];
        let (pairs, rest) = input.as_bytes().as_chunks::<2>();
        assert!(rest.is_empty() && pairs.len() == wide.len());
        for (byte, pair) in wide.iter_mut().zip(pairs) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
        }
        let scalar = Scalar25519::reduce_wide_le(&wide);
        assert_eq!(expected.len(), 64);
        for (byte, pair) in scalar
            .as_le_bytes()
            .iter()
            .zip(expected.as_bytes().as_chunks::<2>().0)
        {
            assert_eq!(*byte, u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
        }
        assert!(Scalar25519::from_canonical_le(scalar.as_le_bytes()).is_some());
    }
    Ok(())
}
