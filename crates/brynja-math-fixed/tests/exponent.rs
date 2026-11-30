//! Public exponentiation against a small-integer, non-Montgomery oracle.
use brynja_math_fixed::{
    Montgomery2048, Montgomery3072, Montgomery4096, MontgomeryError, Uint2048, Uint3072, Uint4096,
};

fn padded(n: usize, v: u32) -> Vec<u8> {
    let mut bytes = vec![0; n];
    let (_, suffix) = bytes.split_at_mut(n.saturating_sub(4));
    suffix.copy_from_slice(&v.to_be_bytes());
    bytes
}

// Right-to-left binary exponentiation, independent of the production window layout.
fn reference(base: u32, exponent: &[u8]) -> Result<u32, std::num::TryFromIntError> {
    let mut power = u64::from(base);
    let mut result = 1u64;
    for byte in exponent.iter().rev() {
        for bit in 0..8 {
            if (byte >> bit) & 1 != 0 {
                result = result.wrapping_mul(power) % 65521;
            }
            power = power.wrapping_mul(power) % 65521;
        }
    }
    u32::try_from(result)
}

macro_rules! width {
    ($name:ident, $u:ty, $m:ty, $row:literal) => {
        #[test]
        fn $name() -> Result<(), Box<dyn std::error::Error>> {
            let n = <$u>::BYTES;
            let small = |v| <$u>::from_be_bytes(&padded(n, v));
            let ctx = <$m>::new(small(65521)?)?;
            let mut base = ctx.zero_residue();
            let mut result = ctx.zero_residue();
            let mut decoded = <$u>::zero();
            let mut bytes = vec![0u8; n];
            for (v, e) in [
                (0, 0),
                (0, 1),
                (46713, 2),
                (46713, 3),
                (46713, 65537),
                (46713, u32::MAX),
            ] {
                ctx.encode(&small(v)?, &mut base)?;
                ctx.pow_public_u32(&base, e, &mut result)?;
                ctx.decode(&result, &mut decoded)?;
                decoded.write_be_bytes(&mut bytes)?;
                assert_eq!(bytes, padded(n, reference(v, &e.to_be_bytes())?));
            }
            let exp: Vec<_> = (0u8..=255)
                .cycle()
                .map(|i| i.wrapping_mul(73).wrapping_add(137))
                .take(n)
                .collect();
            let wide = <$u>::from_be_bytes(&exp)?;
            ctx.pow_public_wide(&base, &wide, &mut result)?;
            ctx.decode(&result, &mut decoded)?;
            decoded.write_be_bytes(&mut bytes)?;
            assert_eq!(bytes, padded(n, reference(46713, &exp)?));

            // Same numeric modulus but a different context. Neither destination may change.
            let foreign = <$m>::new(small(65521)?)?;
            let mut other = foreign.zero_residue();
            foreign.encode(&small(42)?, &mut other)?;
            let mut before = vec![0; n];
            result.write_encoded_be_bytes(&mut before)?;
            let mismatch = Err(MontgomeryError::ContextMismatch);
            assert_eq!(ctx.pow_public_u32(&other, 0, &mut result), mismatch);
            assert_eq!(ctx.pow_public_wide(&other, &wide, &mut result), mismatch);
            result.write_encoded_be_bytes(&mut bytes)?;
            assert_eq!(bytes, before);
            other.write_encoded_be_bytes(&mut before)?;
            assert_eq!(ctx.pow_public_u32(&base, 1, &mut other), mismatch);
            assert_eq!(ctx.pow_public_wide(&base, &wide, &mut other), mismatch);
            other.write_encoded_be_bytes(&mut bytes)?;
            assert_eq!(bytes, before);

            // At the capacity boundary, R = 2^BITS is 59 mod (R-59).
            let mut modulus = vec![0xff; n];
            if let Some(last) = modulus.last_mut() {
                *last = 0xc5;
            }
            let big = <$m>::new(<$u>::from_be_bytes(&modulus)?)?;
            let mut two = big.zero_residue();
            big.encode(&small(2)?, &mut two)?;
            let mut r = big.zero_residue();
            big.pow_public_u32(&two, u32::try_from(<$u>::BITS)?.wrapping_add(1), &mut r)?;
            big.decode(&r, &mut decoded)?;
            decoded.write_be_bytes(&mut bytes)?;
            assert_eq!(bytes, padded(n, 118));

            // Independent Python pow vectors; recipe in the milestone notes.
            let dense: Vec<_> = (0u8..=255)
                .cycle()
                .map(|i| i.wrapping_mul(29).wrapping_add(81))
                .take(n)
                .collect();
            big.encode(&<$u>::from_be_bytes(&dense)?, &mut two)?;
            big.pow_public_wide(&two, &wide, &mut r)?;
            big.decode(&r, &mut decoded)?;
            decoded.write_be_bytes(&mut bytes)?;
            let hex = include_str!("data/public-powers.hex")
                .lines()
                .nth($row)
                .ok_or("missing vector")?;
            let expected = hex
                .as_bytes()
                .chunks_exact(2)
                .map(|s| {
                    Ok::<_, Box<dyn std::error::Error>>(u8::from_str_radix(
                        std::str::from_utf8(s)?,
                        16,
                    )?)
                })
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(hex.len(), n.wrapping_mul(2));
            assert_eq!(bytes, expected);
            Ok(())
        }
    };
}
width!(width_2048, Uint2048, Montgomery2048, 0);
width!(width_3072, Uint3072, Montgomery3072, 1);
width!(width_4096, Uint4096, Montgomery4096, 2);
