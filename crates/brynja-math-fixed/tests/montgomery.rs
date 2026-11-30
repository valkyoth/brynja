//! Differential checks using base-256 multiplication and bitwise long division.
use brynja_math_fixed::{
    Montgomery2048, Montgomery3072, Montgomery4096, MontgomeryError, Residue2048, Residue3072,
    Residue4096, Uint2048, Uint3072, Uint4096,
};

// Test-only, variable-time big-endian oracle. No Montgomery inverse,
// quotient estimate or production limb operations.
fn remainder(input: &[u8], modulus: &[u8]) -> Vec<u8> {
    let mut acc = vec![0u8; modulus.len()];
    for byte in input {
        for bit in (0..8).rev() {
            let mut c = (byte >> bit) & 1;
            for a in acc.iter_mut().rev() {
                let hi = *a >> 7;
                *a = (*a << 1) | c;
                c = hi;
            }
            if c != 0 || &acc[..] >= modulus {
                let mut borrow = false;
                for (a, m) in acc.iter_mut().zip(modulus).rev() {
                    let (diff, b1) = a.overflowing_sub(*m);
                    let (v, b2) = diff.overflowing_sub(u8::from(borrow));
                    *a = v;
                    borrow = b1 || b2;
                }
                assert_eq!(borrow, c != 0);
            }
        }
    }
    acc
}

fn product(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut digits = vec![0u8; a.len().checked_add(b.len()).unwrap_or_default()];
    for (i, x) in a.iter().rev().enumerate() {
        let mut carry = 0u16;
        let (_, row) = digits.split_at_mut(i);
        let (columns, rest) = row.split_at_mut(b.len());
        for (d, y) in columns.iter_mut().zip(b.iter().rev()) {
            let v = u16::from(*x)
                .wrapping_mul(u16::from(*y))
                .wrapping_add(u16::from(*d))
                .wrapping_add(carry);
            let [lo, hi] = v.to_le_bytes();
            *d = lo;
            carry = u16::from(hi);
        }
        if let [next, ..] = rest {
            *next = carry.to_le_bytes()[0];
        }
    }
    digits.reverse();
    digits
}

macro_rules! suite {
    ($test:ident, $uint:ty, $ctx:ty, $res:ty) => {
        #[test]
        fn $test() -> Result<(), Box<dyn std::error::Error>> {
            let n = <$uint>::BYTES;
            let bytes = |v: &$uint| {
                let mut buf = vec![0; n];
                v.write_be_bytes(&mut buf)?;
                Ok::<_, brynja_math_fixed::WidthError>(buf)
            };
            let zero = vec![0; n];
            let encoded = |v: &$res| {
                let mut buf = vec![0; n];
                v.write_encoded_be_bytes(&mut buf)?;
                Ok::<_, brynja_math_fixed::WidthError>(buf)
            };
            let small = |v| {
                let mut a = zero.clone();
                if let Some(x) = a.last_mut() {
                    *x = v;
                }
                a
            };
            let mut seed = 0x12345678u32;
            let mut random = || {
                (0..n)
                    .map(|_| {
                        seed ^= seed << 13;
                        seed ^= seed >> 17;
                        seed ^= seed << 5;
                        seed.to_le_bytes()[0]
                    })
                    .collect::<Vec<_>>()
            };
            for invalid in [small(0), small(1), small(2), vec![0xfe; n]] {
                assert!(matches!(
                    <$ctx>::new(<$uint>::from_be_bytes(&invalid)?),
                    Err(MontgomeryError::InvalidModulus)
                ));
            }
            let mut dense = random();
            if let Some(x) = dense.last_mut() {
                *x |= 1;
            }
            let max = vec![0xff; n];
            // Fixed answers valid at every production width: m=R-59,
            // a=m-2, b=m-3, so encode(a)=R-177 and encode(ab)=354.
            let below_r = |last| {
                let mut v = max.clone();
                if let Some(x) = v.last_mut() {
                    *x = last;
                }
                v
            };
            let known = <$ctx>::new(<$uint>::from_be_bytes(&below_r(0xc5))?)?;
            let mut encoded_a = known.zero_residue();
            let mut encoded_b = known.zero_residue();
            let mut result = known.zero_residue();
            known.encode(&<$uint>::from_be_bytes(&below_r(0xc3))?, &mut encoded_a)?;
            known.encode(&<$uint>::from_be_bytes(&below_r(0xc2))?, &mut encoded_b)?;
            assert_eq!(encoded(&encoded_a)?, below_r(0x4f));
            known.multiply(&encoded_a, &encoded_b, &mut result)?;
            let mut expected = small(0x62);
            if let [.., high, _] = &mut expected[..] {
                *high = 1;
            }
            assert_eq!(encoded(&result)?, expected);
            let mut decoded = <$uint>::zero();
            known.decode(&result, &mut decoded)?;
            assert_eq!(bytes(&decoded)?, small(6));
            // Even an independently constructed context with identical parameters
            // is a different instance. Exercise every borrowed position.
            for foreign_m in [below_r(0xc5), small(251)] {
                let foreign = <$ctx>::new(<$uint>::from_be_bytes(&foreign_m)?)?;
                let mut other = foreign.zero_residue();
                foreign.encode(&<$uint>::from_be_bytes(&small(5))?, &mut other)?;
                let before = encoded(&other)?;
                fn copied<T: Copy>(v: &T) -> T {
                    *v
                }
                let mismatch = Err(copied(&MontgomeryError::ContextMismatch));
                assert_eq!(known.encode(&decoded, &mut other), mismatch);
                assert_eq!(encoded(&other)?, before);
                assert_eq!(known.multiply(&encoded_a, &encoded_b, &mut other), mismatch);
                assert_eq!(encoded(&other)?, before);
                assert_eq!(known.multiply(&other, &encoded_b, &mut result), mismatch);
                assert_eq!(encoded(&result)?, expected);
                assert_eq!(known.multiply(&encoded_a, &other, &mut result), mismatch);
                assert_eq!(encoded(&result)?, expected);
                assert_eq!(known.decode(&other, &mut decoded), mismatch);
                assert_eq!(bytes(&decoded)?, small(6));
            }
            known.multiply(&encoded_a, &encoded_a, &mut result)?;
            known.decode(&result, &mut decoded)?;
            assert_eq!(bytes(&decoded)?, small(4));
            let mut half = dense.clone();
            let (leading, used) = half.split_at_mut(n / 2);
            leading.fill(0);
            if let [top, ..] = used {
                *top |= 0x80;
            }
            let mut thin_top = dense.clone();
            thin_top
                .split_at_mut(4)
                .0
                .copy_from_slice(&1u32.to_be_bytes());
            for m in [small(3), small(251), dense, max.clone(), half, thin_top] {
                let ctx = <$ctx>::new(<$uint>::from_be_bytes(&m)?)?;
                let mut mm1 = m.clone();
                if let Some(x) = mm1.last_mut() {
                    *x = x.wrapping_sub(1);
                }
                let modu = <$uint>::from_be_bytes(&m)?;
                let prior = random();
                let mut out = <$uint>::from_be_bytes(&prior)?;
                let z = <$uint>::zero();
                let unchanged =
                    |result, value: &$uint| -> Result<(), brynja_math_fixed::WidthError> {
                        assert_eq!(result, Err(MontgomeryError::OutOfRange));
                        assert_eq!(bytes(value)?, prior);
                        Ok(())
                    };
                let mut left = ctx.zero_residue();
                let mut right = ctx.zero_residue();
                let mut prod = ctx.zero_residue();
                ctx.encode(&<$uint>::from_be_bytes(&small(1))?, &mut left)?;
                let before = encoded(&left)?;
                assert_eq!(
                    ctx.encode(&modu, &mut left),
                    Err(MontgomeryError::OutOfRange)
                );
                assert_eq!(encoded(&left)?, before);
                unchanged(ctx.reduce_wide(&z, &modu, &mut out), &out)?;
                for (a, b) in [
                    (max.clone(), max.clone()),
                    (random(), random()),
                    (mm1.clone(), mm1.clone()),
                    (zero.clone(), small(1)),
                ] {
                    let x = <$uint>::from_be_bytes(&a)?;
                    let y = <$uint>::from_be_bytes(&b)?;
                    let mut hi = <$uint>::from_be_bytes(&prior)?;
                    let mut lo = <$uint>::from_be_bytes(&prior)?;
                    x.mul_wide(&y, &mut lo, &mut hi);
                    assert_eq!([bytes(&hi)?, bytes(&lo)?].concat(), product(&a, &b));
                    x.square_wide(&mut lo, &mut hi);
                    assert_eq!([bytes(&hi)?, bytes(&lo)?].concat(), product(&a, &a));
                    let aa = remainder(&a, &m);
                    let bb = remainder(&b, &m);
                    let x = <$uint>::from_be_bytes(&aa)?;
                    let y = <$uint>::from_be_bytes(&bb)?;
                    ctx.encode(&x, &mut left)?;
                    assert_eq!(encoded(&left)?, remainder(&[aa, zero.clone()].concat(), &m));
                    ctx.decode(&left, &mut out)?;
                    assert_eq!(bytes(&out)?, bytes(&x)?);
                    ctx.encode(&y, &mut right)?;
                    ctx.multiply(&left, &right, &mut prod)?;
                    ctx.decode(&prod, &mut lo)?;
                    assert_eq!(bytes(&lo)?, remainder(&product(&a, &b), &m));
                    // Includes T=mR-1 (the maximum admissible REDC input).
                    let high = <$uint>::from_be_bytes(&mm1)?;
                    let low = <$uint>::from_be_bytes(&a)?;
                    ctx.reduce_wide(&low, &high, &mut out)?;
                    let actual = bytes(&out)?;
                    assert!(actual < m);
                    assert_eq!(
                        remainder(&[actual, zero.clone()].concat(), &m),
                        remainder(&[mm1.clone(), a].concat(), &m)
                    );
                }
            }
            Ok(())
        }
    };
}
suite!(width_2048, Uint2048, Montgomery2048, Residue2048<'_>);
suite!(width_3072, Uint3072, Montgomery3072, Residue3072<'_>);
suite!(width_4096, Uint4096, Montgomery4096, Residue4096<'_>);
