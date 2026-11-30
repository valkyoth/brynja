//! Public, deterministic Python pow vectors; no third-party oracle at test time.
use brynja_math_fixed::{
    Montgomery2048, Montgomery3072, Montgomery4096, Uint2048, Uint3072, Uint4096,
};

type Failure = Box<dyn std::error::Error>;
const VECTORS: &str = include_str!("data/moduli.txt");
const CASES: [&str; 6] = [
    "composite",
    "below-top",
    "below-byte",
    "short33",
    "max-zero",
    "max-one",
];

fn bytes(hex: &str, width: usize) -> Result<Vec<u8>, Failure> {
    let digits = width.checked_mul(2).ok_or("invalid width")?;
    if hex.is_empty() || hex.len() > digits || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hexadecimal field".into());
    }
    let padded = format!("{hex:0>digits$}");
    padded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|s| Ok(u8::from_str_radix(std::str::from_utf8(s)?, 16)?))
        .collect()
}

macro_rules! check {
    ($test:ident, $ctx:ty, $uint:ty) => {
        #[test]
        fn $test() -> Result<(), Failure> {
            let n = <$uint>::BYTES;
            let bits = <$uint>::BITS.to_string();
            let mut rows = VECTORS
                .lines()
                .map(str::split_ascii_whitespace)
                .filter(|fields| fields.clone().next() == Some(bits.as_str()));
            for case in CASES {
                let fields: Vec<_> = rows.next().ok_or("missing fixture")?.collect();
                let [_, label, m, b, e, wide_result, short, short_result] = fields.as_slice()
                else {
                    return Err("wrong fixture field count".into());
                };
                assert_eq!(*label, case);
                let ctx = <$ctx>::new(<$uint>::from_be_bytes(&bytes(m, n)?)?)?;
                let mut base = ctx.zero_residue();
                ctx.encode(&<$uint>::from_be_bytes(&bytes(b, n)?)?, &mut base)?;
                let mut result = ctx.zero_residue();
                let mut decoded = <$uint>::zero();
                let mut actual = vec![0; n];
                let exponent = bytes(e, n)?;
                let expected = bytes(wide_result, n)?;
                ctx.pow_public_wide(&base, &<$uint>::from_be_bytes(&exponent)?, &mut result)?;
                ctx.decode(&result, &mut decoded)?;
                decoded.write_be_bytes(&mut actual)?;
                assert_eq!(actual, expected, "{case}: public wide");
                ctx.pow_public_u32(&base, u32::from_str_radix(short, 16)?, &mut result)?;
                ctx.decode(&result, &mut decoded)?;
                decoded.write_be_bytes(&mut actual)?;
                assert_eq!(actual, bytes(short_result, n)?, "{case}: public u32");
                #[cfg(feature = "secret-exponent")]
                {
                    let guard = ctx.pow_secret_be(&base, &exponent, &mut actual)?;
                    assert_eq!(guard.expose(), expected, "{case}: secret wide");
                    drop(guard);
                    assert!(actual.iter().all(|b| *b == 0));
                }
            }
            assert!(rows.next().is_none());
            Ok(())
        }
    };
}

check!(moduli_2048, Montgomery2048, Uint2048);
check!(moduli_3072, Montgomery3072, Uint3072);
check!(moduli_4096, Montgomery4096, Uint4096);
