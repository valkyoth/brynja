//! Check the same examples through *one* downstream dependency route at a time.
//! Keep the bodies compiled on no_std targets, not just under the host test harness.
#![no_std]
#![forbid(unsafe_code)]
#![cfg(any(feature = "direct", feature = "facade", feature = "facade-secret"))]

#[cfg(any(feature = "facade", feature = "facade-secret"))]
use brynja::ber;
#[cfg(feature = "direct")]
use brynja_encoding_ber as ber;

#[cfg(feature = "facade-secret")]
use brynja::core as regions;
#[cfg(feature = "direct-secret")]
use brynja_core as regions;

use ber::schema::{Document, Input, Schema, Slot};
use ber::{BerLimits, DecodeLimits};

pub mod boundaries;
#[cfg(any(feature = "direct-secret", feature = "facade-secret"))]
pub mod guarded;
pub mod structures;
pub mod values;

const LIMITS: DecodeLimits = DecodeLimits {
    framing: BerLimits {
        input_bytes: 256,
        depth: 6,
        nodes: 32,
        work: 288,
    },
    value_bytes: 128,
    work: 2048,
};

// The received encoding is a fixed answer, not the output of the encoder.
// Exercise every split and confirm that a short prefix cannot complete.
fn receive(schema: Schema<'_>, wire: &[u8], check: impl Fn(&Document<'_, '_, '_>)) {
    let mut slots = [Slot::EMPTY; 16];
    let mut scratch = [0; 128];
    let doc = schema
        .decode_exact::<6>(wire, LIMITS, &mut slots, &mut scratch)
        .unwrap();
    assert_eq!(doc.encoded(), wire);
    check(&doc);
    let mut retained = [0; 256];
    for cut in 0..=wire.len() {
        let (left, right) = wire.split_at(cut);
        let mut reader = schema
            .decoder::<6>(LIMITS, &mut slots, &mut scratch, &mut retained)
            .unwrap();
        reader.feed(left).unwrap();
        reader.feed(&[]).unwrap();
        reader.feed(right).unwrap();
        let doc = reader.finish().unwrap();
        assert_eq!(doc.encoded(), wire);
        check(&doc);
        if !right.is_empty() {
            let mut short = schema
                .decoder::<6>(LIMITS, &mut slots, &mut scratch, &mut retained)
                .unwrap();
            short.feed(left).unwrap();
            assert!(short.finish().is_err());
        }
    }
}

fn pair(schema: Schema<'_>, input: Input<'_>, wire: &[u8], check: impl Fn(&Document<'_, '_, '_>)) {
    receive(schema, wire, &check);
    let n = schema.encoded_len::<6>(input, LIMITS).unwrap();
    assert_eq!(n, wire.len());
    let mut stage = [0; 256];
    let mut slots = [Slot::EMPTY; 16];
    let mut scratch = [0; 128];
    let prepared = schema
        .prepare::<6>(input, LIMITS, &mut stage[..n], &mut slots, &mut scratch)
        .unwrap();
    check(&prepared);
    let mut out = [0xaa; 256];
    assert!(prepared.write_exact(&mut out[..n - 1]).is_err());
    assert_eq!(out, [0xaa; 256]);
    prepared.write_exact(&mut out[..n]).unwrap();
    assert_eq!(&out[..n], wire);
    assert_eq!(out[n], 0xaa);
    // Only public known answers. The optional cross-codec comparison
    // consumes the test harness transcript, never a private destination.
    #[cfg(test)]
    {
        extern crate std;
        std::println!("BER-WIRE {:02x?}", &out[..n]);
    }
}
