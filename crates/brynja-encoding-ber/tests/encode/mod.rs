//! Public output fixtures check both staged and short-writing sink paths.
use brynja_encoding_ber::{
    BerLimits, DecodeLimits, EncodeError as Error,
    schema::{Input, Schema, Slot},
};

pub const LIMITS: DecodeLimits = DecodeLimits {
    framing: BerLimits {
        input_bytes: 4096,
        depth: 8,
        nodes: 256,
        work: 8192,
    },
    value_bytes: 2048,
    work: 16384,
};

pub fn check(schema: Schema<'_>, input: Input<'_>, answer: &[u8]) -> Result<(), Error> {
    let len = schema.encoded_len::<8>(input, LIMITS)?;
    assert_eq!(len, answer.len());
    let mut stage = vec![0x5a; len.saturating_add(1)];
    let mut slots = [Slot::EMPTY; 32];
    let mut scratch = [0; 128];
    let value = schema.prepare::<8>(input, LIMITS, &mut stage, &mut slots, &mut scratch)?;
    assert_eq!(value.encoded(), answer);
    for size in [len.saturating_sub(1), len.saturating_add(1)] {
        let mut dst = vec![0x55; size];
        assert_eq!(value.write_exact(&mut dst), Err(Error::DestinationLength));
        assert_eq!(dst, vec![0x55; size]);
    }
    let mut exact = vec![0; len];
    value.write_exact(&mut exact)?;
    assert_eq!(exact, answer);
    assert_eq!(stage.last(), Some(&0x5a));

    let mut output = Vec::new();
    let mut short = |data: &[u8]| {
        assert!(!data.is_empty());
        output.extend(data.first().copied());
        1
    };
    let mut retained = vec![0; len];
    let mut encoder =
        schema.encoder::<8>(&mut short, LIMITS, &mut slots, &mut scratch, &mut retained)?;
    encoder.element(&exact).map_err(|e| e.reason)?;
    assert_eq!(encoder.finish().map_err(|e| e.reason)?, len);
    assert_eq!(output, answer);
    assert_eq!(retained, answer);
    Ok(())
}

pub fn reject(schema: Schema<'_>, input: Input<'_>) {
    assert!(
        schema
            .prepare::<8>(
                input,
                LIMITS,
                &mut [0; 4096],
                &mut [Slot::EMPTY; 32],
                &mut [0; 128]
            )
            .is_err()
    );
}
