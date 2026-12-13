//! Public deterministic records for the independent BER comparison, test-only.
#![forbid(unsafe_code)]

use brynja_encoding_ber::{
    BasicType::{Integer, ObjectIdentifier, OctetString},
    BerLength, BerLimits, DecodeLimits, EncodeError, LengthForm,
    TagClass::Universal,
    schema::{Child, Field, Input, Schema, Segment, Slot},
};
use std::fmt::Write as _;

const LIMITS: DecodeLimits = DecodeLimits {
    framing: BerLimits {
        input_bytes: 4096,
        depth: 2,
        nodes: 1024,
        work: 5120,
    },
    value_bytes: 1024,
    work: 16384,
};

fn staged(schema: Schema<'_>, input: Input<'_>) -> Result<Vec<u8>, EncodeError> {
    let len = schema.encoded_len::<2>(input, LIMITS)?;
    let mut stage = vec![0; len];
    let mut out = vec![0; len];
    schema
        .prepare::<2>(
            input,
            LIMITS,
            &mut stage,
            &mut [Slot::EMPTY; 4],
            &mut [0; 1024],
        )?
        .write_exact(&mut out)?;
    Ok(out)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let integer = Schema::basic(Integer);
    let oid = Schema::basic(ObjectIdentifier);
    let octets = Schema::basic(OctetString);
    let fields = [
        Field::required(integer),
        Field::required(oid),
        Field::required(octets),
    ];
    let record = Schema::sequence(&fields)?;

    for n in (0..=260).chain([511, 512, 513]) {
        let data: Vec<u8> = (0..n)
            .map(|i| u8::try_from(i % 256))
            .collect::<Result<_, _>>()?;
        let x = i32::try_from(n)? - 127;
        let number = staged(integer, Input::signed(&x.to_be_bytes())?)?;
        let ident = staged(
            oid,
            Input::oid(&[2, u64::try_from(n)?, 840, 16384], &mut [0; 12])?,
        )?;
        for width in [1, 7, 128] {
            for definite in [true, false] {
                let form = if definite {
                    LengthForm::Definite
                } else {
                    LengthForm::Indefinite
                };
                let length = |n| {
                    if definite {
                        BerLength::Definite(n)
                    } else {
                        BerLength::Indefinite
                    }
                };
                let parts: Vec<_> = data.chunks(width).map(Segment::Octets).collect();
                let input = if n > width {
                    Input::Segments(form, &parts)
                } else {
                    Input::Primitive(&data)
                };
                let body = staged(octets, input)?;
                let children = [
                    Child::field(0, &number),
                    Child::field(1, &ident),
                    Child::field(2, &body),
                ];
                let answer = staged(record, Input::Children(form, &children))?;
                // The independent encoder must produce this exact input.
                // Project the fields from a fresh read as well as a writer.
                let mut slots = [Slot::EMPTY; 4];
                let mut scratch = [0; 1024];
                let doc = record.decode_exact::<2>(&answer, LIMITS, &mut slots, &mut scratch)?;
                let field = |i| {
                    doc.child(0, i)
                        .and_then(|node| node.value())
                        .ok_or("missing field")
                };
                assert_eq!(field(0)?.integer()?, i128::from(x));
                let arcs = [2, u64::try_from(n)?, 840, 16384];
                assert!(field(1)?.arcs().ok_or("missing arcs")?.eq(arcs.map(Ok)));
                assert_eq!(field(2)?.payload(), data);
                assert_eq!(doc.encoded(), answer);

                let mut out = Vec::new();
                let mut sink = |bytes: &[u8]| {
                    let count = bytes.len().min(3);
                    out.extend(bytes.iter().take(count).copied());
                    count
                };
                let mut slots = [Slot::EMPTY; 4];
                let mut scratch = [0; 1024];
                let mut retained = [0; 4096];
                let mut stream = record.encoder::<2>(
                    &mut sink,
                    LIMITS,
                    &mut slots,
                    &mut scratch,
                    &mut retained,
                )?;
                stream.begin(
                    Universal,
                    16,
                    length(number.len() + ident.len() + body.len()),
                )?;
                stream.element(&number)?;
                stream.element(&ident)?;
                if n > width {
                    let size = data
                        .chunks(width)
                        .map(|p| p.len() + if p.len() < 128 { 2 } else { 3 })
                        .sum();
                    stream.begin(Universal, 4, length(size))?;
                    for part in parts {
                        stream.chunk(part)?;
                    }
                    stream.end()?;
                } else {
                    stream.begin_primitive(Universal, 4, n)?;
                    for piece in data.chunks(3) {
                        stream.data(piece)?;
                    }
                    stream.end()?;
                }
                stream.end()?;
                assert_eq!(stream.finish()?, answer.len());
                assert_eq!(out, answer);

                let mut hex = String::new();
                for b in out {
                    write!(hex, "{b:02x}")?;
                }
                println!("{n}\t{width}\t{}\t{hex}", u8::from(definite));
            }
        }
    }
    Ok(())
}
