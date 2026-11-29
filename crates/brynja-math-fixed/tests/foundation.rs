//! Full-width comparisons with independent byte and bit references.
use brynja_math_fixed::{ConstantTimeEq, RsaWidth, Uint2048, Uint3072, Uint4096, WidthError};

#[test]
fn public_width_is_an_exact_allowlist() {
    let error: &dyn std::error::Error = &WidthError;
    assert_eq!(error.to_string(), "unsupported fixed integer width");
    for (bits, expected) in [
        (2048, RsaWidth::Bits2048),
        (3072, RsaWidth::Bits3072),
        (4096, RsaWidth::Bits4096),
    ] {
        assert_eq!(RsaWidth::from_modulus_bits(bits), Ok(expected));
        assert_eq!(expected.bytes(), bits / 8);
    }
    for bits in [
        0,
        1024,
        2047,
        2049,
        3071,
        3073,
        4095,
        4097,
        8192,
        usize::MAX,
    ] {
        assert_eq!(RsaWidth::from_modulus_bits(bits), Err(WidthError));
    }
}

// Base-256 oracle, independent of the production 32-bit word decomposition.
fn arithmetic(a: &[u8], b: &[u8], subtract: bool) -> (Vec<u8>, bool) {
    let mut out = a.to_vec();
    let mut high = 0_i16;
    for (x, y) in out.iter_mut().rev().zip(b.iter().rev()) {
        let term = if subtract {
            i16::from(*y).wrapping_neg()
        } else {
            i16::from(*y)
        };
        let v = i16::from(*x).wrapping_add(term).wrapping_add(high);
        let [low, _] = v.to_le_bytes();
        *x = low;
        high = v >> 8;
    }
    (out, high != 0)
}

// Route individual bits by their positions, independently of limb boundaries.
fn shift(input: &[u8], bits: usize, left: bool) -> Vec<u8> {
    let mut out = vec![0; input.len()];
    for (i, b) in out.iter_mut().rev().enumerate() {
        for j in 0..8 {
            let dst = i.wrapping_mul(8).wrapping_add(j);
            let src = if left {
                dst.checked_sub(bits)
            } else {
                dst.checked_add(bits)
            };
            if let Some(src) = src {
                let digit = input.iter().rev().nth(src / 8).copied().unwrap_or(0);
                *b |= ((digit >> (src % 8)) & 1) << j;
            }
        }
    }
    out
}

macro_rules! width_suite {
    ($name:ident, $ty:ty, $bytes:expr) => {
        #[test]
        fn $name() -> Result<(), WidthError> {
            let n: usize = $bytes;
            assert_eq!(<$ty>::BYTES, n);
            assert_eq!(<$ty>::LIMBS, n / 4);
            assert_eq!(<$ty>::BITS, n.wrapping_mul(8));
            let mut seed = 17_u32;
            let mut random = || {
                (0..n)
                    .map(|_| {
                        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                        let [hi, ..] = seed.to_be_bytes();
                        hi
                    })
                    .collect::<Vec<_>>()
            };
            let mut one = vec![0; n];
            if let Some(last) = one.last_mut() {
                *last = 1;
            }
            let mut cases = vec![vec![0; n], one, vec![0xff; n], vec![0x80; n]];
            cases.extend((0..8).map(|_| random()));
            let mut out = vec![0; n];
            for a in &cases {
                for b in &cases {
                    let rhs = <$ty>::from_be_bytes(b)?;
                    let mut value = <$ty>::from_be_bytes(a)?;
                    assert_eq!(value.ct_lt(&rhs).expose_public(), a < b);
                    assert_eq!(value.ct_eq(&rhs).expose_public(), a == b);
                    let (sum, carry) = arithmetic(a, b, false);
                    assert_eq!(value.add_assign(&rhs).expose_public(), carry);
                    value.write_be_bytes(&mut out)?;
                    assert_eq!(out, sum);
                    let mut value = <$ty>::from_be_bytes(a)?;
                    let (diff, borrow) = arithmetic(a, b, true);
                    assert_eq!(value.sub_assign(&rhs).expose_public(), borrow);
                    value.write_be_bytes(&mut out)?;
                    assert_eq!(out, diff);
                    // Consume the borrow directly, without declassifying:
                    // restore a on underflow, retain the difference otherwise.
                    let mut x = <$ty>::zero();
                    x.assign_be_bytes(a)?;
                    let mut y = <$ty>::from_be_bytes(b)?;
                    let flag = x.sub_assign(&y);
                    x.conditional_assign(&<$ty>::from_be_bytes(a)?, flag);
                    x.write_be_bytes(&mut out)?;
                    let selected = if borrow { a } else { &diff };
                    assert_eq!(&out, selected);
                    x.conditional_swap(&mut y, flag);
                    x.write_be_bytes(&mut out)?;
                    assert_eq!(&out, if borrow { b } else { selected });
                    y.write_be_bytes(&mut out)?;
                    assert_eq!(&out, if borrow { selected } else { b });
                }
                let width = n.wrapping_mul(8);
                for bits in [
                    0,
                    1,
                    7,
                    8,
                    31,
                    32,
                    33,
                    34,
                    63,
                    64,
                    65,
                    width / 2,
                    (width / 2).wrapping_add(3),
                    width.wrapping_sub(32),
                    width.wrapping_sub(1),
                    width,
                    width.wrapping_add(1),
                    usize::MAX,
                ] {
                    for left in [false, true] {
                        let mut value = <$ty>::from_be_bytes(a)?;
                        if left {
                            value.shl_assign(bits);
                        } else {
                            value.shr_assign(bits);
                        }
                        value.write_be_bytes(&mut out)?;
                        assert_eq!(out, shift(a, bits, left));
                    }
                }
            }
            let mut v = <$ty>::from_be_bytes(&vec![0xff; n])?;
            for wrong in [
                0,
                n.wrapping_sub(4),
                n.wrapping_sub(1),
                n.wrapping_add(1),
                n.wrapping_add(4),
            ] {
                let mut dst = vec![0xa5; wrong];
                assert!(matches!(<$ty>::from_be_bytes(&dst), Err(WidthError)));
                assert_eq!(v.write_be_bytes(&mut dst), Err(WidthError));
                assert!(dst.iter().all(|b| *b == 0xa5));
                assert_eq!(v.assign_be_bytes(&dst), Err(WidthError));
                v.write_be_bytes(&mut out)?;
                assert!(out.iter().all(|&b| b == 0xff));
            }
            // Successful re-import replaces *all* old nonzero limbs, including
            // the high limbs of a small, zero-extended integer.
            let mut small = vec![0; n];
            if let Some(last) = small.last_mut() {
                *last = 7;
            }
            v.assign_be_bytes(&small)?;
            v.write_be_bytes(&mut out)?;
            assert_eq!(out, small);
            v.clear();
            v.write_be_bytes(&mut out)?;
            assert!(out.iter().all(|&b| b == 0));
            Ok(())
        }
    };
}

width_suite!(width_2048, Uint2048, 256);
width_suite!(width_3072, Uint3072, 384);
width_suite!(width_4096, Uint4096, 512);
