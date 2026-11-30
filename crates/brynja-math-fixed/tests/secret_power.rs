//! The secret route is exercised with public reproducible inputs only.
#![cfg(feature = "secret-exponent")]

use brynja_math_fixed::{
    Montgomery2048, Montgomery3072, Montgomery4096, SecretPowerError, Uint2048, Uint3072, Uint4096,
};

macro_rules! suite {
    ($name:ident, $ctx:ty, $u:ty, $row:literal) => {
        #[test]
        fn $name() -> Result<(), Box<dyn std::error::Error>> {
            let n = <$u>::BYTES;
            let mut modulus = vec![0xff; n];
            *modulus.last_mut().ok_or("width")? = 0xc5;
            let ctx = <$ctx>::new(<$u>::from_be_bytes(&modulus)?)?;
            let foreign = <$ctx>::new(<$u>::from_be_bytes(&modulus)?)?;
            let mut base = ctx.zero_residue();
            let mut destination = vec![0xa5; n];
            let zero = vec![0; n];
            for len in [0, n.saturating_sub(1), n.wrapping_add(1)] {
                assert_eq!(
                    ctx.pow_secret_be(&base, &vec![0; len], &mut destination)
                        .err(),
                    Some(SecretPowerError::Width)
                );
                assert_eq!(destination, vec![0xa5; n]);
                let mut wrong = vec![0x5a; len];
                assert_eq!(
                    ctx.pow_secret_be(&base, &zero, &mut wrong).err(),
                    Some(SecretPowerError::Width)
                );
                assert_eq!(wrong, vec![0x5a; len]);
            }
            assert_eq!(
                foreign.pow_secret_be(&base, &zero, &mut destination).err(),
                Some(SecretPowerError::ContextMismatch)
            );
            assert_eq!(destination, vec![0xa5; n]);
            let mut one = zero.clone();
            *one.last_mut().ok_or("width")? = 1;
            {
                let answer = ctx.pow_secret_be(&base, &zero, &mut destination)?;
                assert_eq!(answer.expose(), one);
            }
            assert_eq!(destination, zero);
            let pattern = |a: u8, b: u8| -> Vec<u8> {
                (0u8..=255)
                    .cycle()
                    .map(|i| i.wrapping_mul(a).wrapping_add(b))
                    .take(n)
                    .collect()
            };
            let dense = pattern(29, 81);
            ctx.encode(&<$u>::from_be_bytes(&dense)?, &mut base)?;
            let answer = ctx.pow_secret_be(&base, &one, &mut destination)?;
            assert_eq!(answer.expose(), dense);
            let _ = answer.clear();
            assert_eq!(destination, zero);
            let exp = pattern(73, 137);
            let answer = ctx.pow_secret_be(&base, &exp, &mut destination)?;
            let hex = include_str!("data/public-powers.hex")
                .lines()
                .nth($row)
                .ok_or("missing vector")?;
            assert_eq!(hex.len(), n.wrapping_mul(2));
            for (byte, pair) in answer.expose().iter().zip(hex.as_bytes().chunks_exact(2)) {
                assert_eq!(*byte, u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
            }
            assert_eq!(answer.expose().len(), n);
            drop(answer);
            assert_eq!(destination, zero);
            assert_eq!(exp, pattern(73, 137));
            Ok(())
        }
    };
}
suite!(secret_2048, Montgomery2048, Uint2048, 0);
suite!(secret_3072, Montgomery3072, Uint3072, 1);
suite!(secret_4096, Montgomery4096, Uint4096, 2);
