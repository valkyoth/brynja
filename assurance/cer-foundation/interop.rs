//! Host-only cross-decoding supplement for the unpacked direct and façade crates.
#![forbid(unsafe_code)]
#[cfg(feature = "facade")]
use brynja::cer;
#[cfg(feature = "direct")]
use brynja_encoding_cer as cer;
use cer::{
    BasicType, CerLimits, DecodeError, DecodeLimits, Real,
    TagClass::ContextSpecific as C,
    schema::{
        Child, Document, External, ExternalEncoding, Field, Identification, Input, Schema, Slot,
        Workspace,
    },
};

const LIMITS: DecodeLimits = DecodeLimits {
    framing: CerLimits {
        input_bytes: 2048,
        depth: 6,
        nodes: 16,
        work: 4096,
    },
    value_bytes: 1024,
    work: 32768,
};

struct Cases(std::env::Args);

impl Cases {
    fn check(
        &mut self,
        label: &str,
        schema: Schema<'_>,
        input: Input<'_>,
        inspect: impl FnOnce(&Document<'_, '_, '_>),
    ) {
        let arg = self.0.next().unwrap();
        let (name, hex) = arg.split_once(':').unwrap();
        assert_eq!(name, label);
        assert!(hex.len().is_multiple_of(2));
        let wire: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut slots = [Slot::EMPTY; 16];
        let mut scratch = [0; 1024];
        let decoded = schema
            .decode_exact::<6>(&wire, LIMITS, &mut slots, &mut scratch)
            .unwrap();
        inspect(&decoded);

        let len = schema.encoded_len::<6>(input, LIMITS).unwrap();
        let mut stage = vec![0; len];
        let mut out = vec![0; len];
        schema
            .prepare::<6>(
                input,
                LIMITS,
                &mut stage,
                Workspace {
                    slots: &mut slots,
                    scratch: &mut scratch,
                    order: &mut [0; 4],
                },
            )
            .unwrap()
            .write_exact(&mut out)
            .unwrap();
        assert_eq!(out, wire, "{label}");
        print!("{label} ");
        for b in out {
            print!("{b:02x}");
        }
        println!();
    }
}

// Fixed pyasn1 0.6.5 outputs. Keep these controls even if its encoder changes.
fn reject_noncanonical(data: &[u8]) {
    // X.690 §9.2: 1000 data octets plus the unused-bit count exceed
    // the contents limit, both standalone and as the first fragment.
    let mut flat = vec![3, 0x82, 3, 0xe9, 0];
    flat.extend_from_slice(&data[..1000]);
    let mut split = vec![0x23, 0x80];
    split.extend_from_slice(&flat);
    split.extend_from_slice(&[3, 2, 0, data[1000], 0, 0]);
    for (name, wire) in [("bits-1000", flat), ("bits-1001", split)] {
        assert_eq!(
            BasicType::BitString
                .decode_exact::<6>(&wire, LIMITS, &mut [0; 1024])
                .err(),
            Some(DecodeError::Fragment),
            "{name}"
        );
    }
    // X.690 §11.3.2: 75E-2 lacks the decimal point in 75.E-2.
    assert_eq!(
        BasicType::Real
            .decode_exact::<6>(b"\x09\x06\x0375E-2", LIMITS, &mut [])
            .err(),
        Some(DecodeError::Contents),
        "nr3"
    );
}

fn main() {
    let mut cases = Cases(std::env::args());
    cases.0.next();
    let data: Vec<u8> = (0..=250).cycle().take(1001).collect();
    reject_noncanonical(&data);
    for n in [999, 1000, 1001] {
        cases.check(
            &format!("bits-{n}"),
            Schema::basic(BasicType::BitString),
            Input::bits(&data[..n], 0).unwrap(),
            |doc| {
                let bits = doc.node(0).unwrap().value().unwrap().bits().unwrap();
                assert_eq!(bits.bytes(), &data[..n]);
                assert_eq!(bits.len_bits().unwrap(), n * 8);
            },
        );
    }
    cases.check(
        "named",
        Schema::named_bits(16),
        Input::named_bits(&[128, 128, 0]).unwrap(),
        |doc| {
            let bits = doc.node(0).unwrap().value().unwrap().bits().unwrap();
            assert_eq!(bits.bytes(), &[128, 128]);
            assert_eq!(bits.len_bits().unwrap(), 9);
        },
    );
    cases.check(
        "implicit",
        Schema::basic(BasicType::OctetString)
            .implicit(C, 0)
            .unwrap(),
        Input::Primitive(&data),
        |doc| assert_eq!(doc.node(0).unwrap().value().unwrap().payload(), data),
    );
    for (name, real) in [
        (
            "binary",
            Real::Binary {
                negative: false,
                magnitude: &[1],
                exponent: &[253],
            },
        ),
        (
            "nr3",
            Real::Decimal {
                negative: false,
                coefficient: b"75",
                exponent: b"-2",
            },
        ),
    ] {
        cases.check(
            name,
            Schema::basic(BasicType::Real),
            real.encode(&mut [0; 16]).unwrap(),
            |doc| assert!(doc.node(0).unwrap().value().unwrap().real() == Some(real)),
        );
    }
    let int = Schema::basic(BasicType::Integer);
    let mut slots = [Slot::EMPTY];
    let default = Schema::basic(BasicType::Boolean)
        .decode_exact::<6>(&[1, 1, 0], LIMITS, &mut slots, &mut [])
        .unwrap();
    let fields = [Field::required(int), Field::defaulted(&default)];
    for (name, byte) in [("default", 0), ("changed", 255)] {
        cases.check(
            name,
            Schema::sequence(&fields).unwrap(),
            Input::Children(&[Child::field(0, &[2, 1, 5]), Child::field(1, &[1, 1, byte])]),
            |doc| {
                assert_eq!(doc.child(0, 0).unwrap().value().unwrap().payload(), &[5]);
                assert_eq!(
                    doc.child(0, 1)
                        .map(|n| n.value().unwrap().boolean().unwrap()),
                    (byte != 0).then_some(true)
                );
            },
        );
    }
    let alternatives = [int.implicit(C, 0).unwrap(), int.implicit(C, 2).unwrap()];
    let fields = [
        Field::required(int.implicit(C, 1).unwrap()),
        Field::required(Schema::choice(&alternatives).unwrap()),
    ];
    cases.check(
        "choice",
        Schema::set(&fields).unwrap(),
        Input::Children(&[
            Child::field(0, &[0x81, 1, 8]),
            Child::field(1, &[0x82, 1, 7]),
        ]),
        |doc| {
            assert_eq!(doc.node(1).unwrap().choice(), Some(1));
            assert_eq!(doc.node(1).unwrap().field(), 1);
            assert_eq!(doc.node(2).unwrap().field(), 0);
        },
    );
    let external = External::new(Some(&[42, 3]), None, false, ExternalEncoding::Octets).unwrap();
    let pdv = Identification::Syntax(&[42, 3]).embedded_pdv().unwrap();
    for (name, schema, id, transfer) in [
        (
            "external",
            external.schema().unwrap(),
            &[6, 2, 42, 3][..],
            b"\x81\x03abc",
        ),
        (
            "pdv",
            pdv,
            &[0xa0, 128, 0x81, 2, 42, 3, 0, 0],
            b"\x82\x03abc",
        ),
    ] {
        cases.check(
            name,
            schema,
            Input::Children(&[Child::field(0, id), Child::field(1, transfer)]),
            |doc| {
                assert_eq!(doc.child(0, 0).unwrap().encoded(), id);
                assert_eq!(doc.child(0, 1).unwrap().value().unwrap().payload(), b"abc");
            },
        );
    }
    assert!(cases.0.next().is_none());
}
