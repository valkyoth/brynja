//! Public RSA component bounds, deliberately separate from RSA key validation.
use brynja_math_fixed::{
    Montgomery2048, Montgomery3072, Montgomery4096, Uint2048, Uint3072, Uint4096,
};

macro_rules! cases {
    ($name:ident, $ctx:ty, $uint:ty) => {
        #[test]
        fn $name() -> Result<(), Box<dyn std::error::Error>> {
            let n = <$uint>::BYTES;
            let number = |first: u8, last: u32| {
                let mut bytes = vec![0; n];
                if let [top, ..] = bytes.as_mut_slice() {
                    *top = first;
                }
                if let Some(tail) = bytes.last_chunk_mut::<4>() {
                    *tail = last.to_be_bytes();
                }
                <$uint>::from_be_bytes(&bytes)
            };
            let full = <$ctx>::new(number(0x80, 3)?)?;
            for (top, bottom, accepted) in [
                (0, 0, false),
                (0, 1, false),
                (0, 2, false),
                (0, 3, true),
                (0, 4, false),
                (0, 65537, true),
                (0x40, 1, true),
                (0x80, 1, true),
                (0x80, 2, false),
                (0x80, 3, false),
                (0x80, 5, false),
                (0xff, 1, false),
            ] {
                assert_eq!(
                    full.meets_rsa_public_bounds(&number(top, bottom)?),
                    accepted
                );
            }
            // An odd modulus one bit below the selected width remains usable
            // for ordinary arithmetic, but not for this RSA bounds predicate.
            let short = <$ctx>::new(number(0x7f, u32::MAX)?)?;
            assert!(!short.meets_rsa_public_bounds(&number(0, 65537)?));
            Ok(())
        }
    };
}

cases!(bounds_2048, Montgomery2048, Uint2048);
cases!(bounds_3072, Montgomery3072, Uint3072);
cases!(bounds_4096, Montgomery4096, Uint4096);
