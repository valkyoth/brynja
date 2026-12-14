//! Ordered public streams do not need whole-document storage.
use brynja_encoding_cer::{
    BasicType::*,
    CerError, CerLimit, CerLimits, DecodeError as D, DecodeLimits, EncodeError as E,
    TagClass::ContextSpecific,
    schema::{Child, Field, Schema, Slot},
    stream::StreamError,
};
const LIMITS: DecodeLimits = DecodeLimits {
    framing: CerLimits {
        input_bytes: 13,
        depth: 1,
        nodes: 4,
        work: 17,
    },
    work: 9,
    value_bytes: 1,
};

#[test]
fn one_slot_reused_under_exact_and_short_budgets() -> Result<(), Box<dyn std::error::Error>> {
    let n = Schema::basic(Integer);
    let list = n.sequence_of(3, 3)?;
    let f = LIMITS.framing;
    for (limits, reason) in [
        (LIMITS, None),
        (
            DecodeLimits { work: 8, ..LIMITS },
            Some(E::Validation(D::Work)),
        ),
        (
            DecodeLimits {
                framing: CerLimits { nodes: 3, ..f },
                ..LIMITS
            },
            Some(E::Framing(CerError::Limit(CerLimit::Nodes))),
        ),
        (
            DecodeLimits {
                framing: CerLimits { work: 16, ..f },
                ..LIMITS
            },
            Some(E::Framing(CerError::Limit(CerLimit::Work))),
        ),
        (
            DecodeLimits {
                framing: CerLimits {
                    input_bytes: 12,
                    ..f
                },
                ..LIMITS
            },
            Some(E::Framing(CerError::Limit(CerLimit::InputBytes))),
        ),
    ] {
        let mut wire = Vec::new();
        let mut sink = |bytes: &[u8]| {
            wire.extend_from_slice(bytes);
            bytes.len()
        };
        let mut slots = [Slot::EMPTY];
        let mut writer = list.sequence_writer::<1>(&mut sink, limits, &mut slots, &mut [])?;
        writer.push(Child::item(&[2, 1, 9]))?;
        writer.push(Child::item(&[2, 1, 8]))?;
        assert_eq!(writer.written(), 8);
        let result = writer.push(Child::item(&[2, 1, 7]));
        if let Some(reason) = reason {
            assert_eq!(result, Err(StreamError { written: 8, reason }));
            assert_eq!(writer.finish().err().map(|e| e.reason), Some(E::State));
            assert_eq!(wire, [48, 128, 2, 1, 9, 2, 1, 8]);
        } else {
            result?;
            assert_eq!(writer.finish()?, 13);
            assert_eq!(writer.finish().err().map(|e| e.reason), Some(E::State));
            assert_eq!(wire, [48, 128, 2, 1, 9, 2, 1, 8, 2, 1, 7, 0, 0]);
        }
    }
    Ok(())
}

#[test]
fn skips_defaults_but_never_skips_required_fields() -> Result<(), Box<dyn std::error::Error>> {
    let mut store = [Slot::EMPTY];
    let default =
        Schema::basic(Boolean).decode_exact::<1>(&[1, 1, 255], LIMITS, &mut store, &mut [])?;
    let fields = [
        Field::defaulted(&default),
        Field::required(Schema::basic(Integer)),
    ];
    let schema = Schema::sequence(&fields)?;
    let limits = DecodeLimits { work: 20, ..LIMITS };
    for same in [false, true] {
        let mut wire = Vec::new();
        let mut sink = |bytes: &[u8]| {
            wire.extend_from_slice(bytes);
            bytes.len()
        };
        let mut slots = [Slot::EMPTY];
        let mut writer = schema.sequence_writer::<1>(&mut sink, limits, &mut slots, &mut [])?;
        if same {
            writer.push(Child::field(0, &[1, 1, 255]))?;
        }
        writer.push(Child::field(1, &[2, 1, 42]))?;
        assert_eq!(writer.finish()?, 7);
        assert_eq!(wire, [48, 128, 2, 1, 42, 0, 0]);
    }
    for repeat in [false, true] {
        let mut sink = |b: &[u8]| b.len();
        let mut slots = [Slot::EMPTY];
        let mut writer = schema.sequence_writer::<1>(&mut sink, limits, &mut slots, &mut [])?;
        let child = Child::field(0, &[1, 1, 255]);
        writer.push(child)?;
        let result = if repeat {
            writer.push(child)
        } else {
            writer.finish().map(|_| ())
        };
        assert_eq!(
            result,
            Err(StreamError {
                written: 2,
                reason: E::Validation(D::Membership)
            })
        );
    }
    Ok(())
}

#[test]
fn explicit_wrapper_and_interrupted_terminator() -> Result<(), Box<dyn std::error::Error>> {
    let n = Schema::basic(Null);
    let explicit = n.explicit(ContextSpecific, 31)?;
    let mut dst = Vec::new();
    let mut sink = |b: &[u8]| {
        let room = 6usize.saturating_sub(dst.len());
        let next = b.get(..room).unwrap_or(b);
        dst.extend_from_slice(next);
        next.len()
    };
    let mut slots = [Slot::EMPTY];
    let mut writer = explicit.sequence_writer::<1>(&mut sink, LIMITS, &mut slots, &mut [])?;
    writer.push(Child::item(&[5, 0]))?;
    assert_eq!(
        writer.finish(),
        Err(StreamError {
            written: 6,
            reason: E::Sink
        })
    );
    assert_eq!(writer.finish().err().map(|e| e.reason), Some(E::State));
    assert_eq!(dst, [191, 31, 128, 5, 0, 0]);
    Ok(())
}

#[test]
fn unordered_containers_and_malformed_members_do_not_stream()
-> Result<(), Box<dyn std::error::Error>> {
    let n = Schema::basic(Null);
    let mut sink = |b: &[u8]| b.len();
    let mut slots = [Slot::EMPTY; 2];
    for s in [n.set_of(0, 2)?, Schema::set(&[])?, n] {
        assert_eq!(
            s.sequence_writer::<1>(&mut sink, LIMITS, &mut slots, &mut [])
                .err(),
            Some(StreamError {
                written: 0,
                reason: E::Validation(D::Schema)
            })
        );
    }
    let list = n.sequence_of(1, 2)?;
    for bytes in [&[5, 0, 5, 0][..], &[5, 1, 1], &[5], &[1, 1, 255]] {
        let mut writer = list.sequence_writer::<1>(&mut sink, LIMITS, &mut slots, &mut [])?;
        assert!(writer.push(Child::item(bytes)).is_err());
        assert_eq!(writer.written(), 2);
        assert!(writer.finish().is_err());
    }
    Ok(())
}
