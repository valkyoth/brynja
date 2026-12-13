//! End-of-input, retained ranges and typed limits are independent of chunk boundaries.
use brynja_encoding_ber::{
    BasicType::*,
    BerError, BerLimit, BerLimits, DecodeError as Error, DecodeLimits, TagClass,
    schema::{Document, Field, Schema, Slot},
};

const LIMITS: DecodeLimits = DecodeLimits {
    framing: BerLimits {
        input_bytes: 4096,
        depth: 8,
        nodes: 256,
        work: 8192,
    },
    value_bytes: 2048,
    work: 16384,
};

const WIRE: &[u8] = &[
    0x30, 128, 0xbf, 31, 128, 0x24, 128, 4, 129, 1, 65, 4, 1, 66, 0, 0, 0, 0, 0x23, 4, 3, 2, 4,
    127, 2, 129, 1, 255, 0, 0,
];
fn fields() -> Result<[Field<'static>; 3], Error> {
    Ok([
        Field::required(Schema::basic(OctetString).implicit(TagClass::ContextSpecific, 31)?),
        Field::required(Schema::basic(BitString)),
        Field::required(Schema::basic(Integer)),
    ])
}

fn validate(doc: &Document<'_, '_, '_>) -> Result<(), Error> {
    assert_eq!(doc.encoded(), WIRE);
    assert_eq!(doc.node_count(), 4);
    assert_eq!(doc.assembled_bytes(), 3);
    for (i, (encoding, contents)) in [
        (0..30, 2..28),
        (2..18, 5..16),
        (18..24, 20..24),
        (24..28, 27..28),
    ]
    .into_iter()
    .enumerate()
    {
        let n = doc.node(i).ok_or(Error::Workspace)?;
        assert_eq!(n.frame().encoded(), encoding);
        assert_eq!(n.frame().contents(), contents);
        assert_eq!(Some(n.encoded()), WIRE.get(encoding));
        assert_eq!(n.parent(), (i != 0).then_some(0));
    }
    let item = |field| {
        doc.child(0, field)
            .and_then(|n| n.value())
            .ok_or(Error::Schema)
    };
    assert_eq!(item(0)?.payload(), b"AB");
    assert_eq!(Some(item(0)?.encoded()), WIRE.get(2..18));
    assert_eq!(item(1)?.payload(), [127]);
    assert_eq!(item(1)?.bits().ok_or(Error::Schema)?.len_bits()?, 4);
    assert_eq!(item(2)?.integer()?, -1);
    assert!(doc.node(4).is_none());
    assert!(doc.node(usize::MAX).is_none());
    Ok(())
}

#[test]
fn every_split_and_bytewise_preserve_exact_ranges() -> Result<(), Error> {
    let spec = fields()?;
    let schema = Schema::sequence(&spec)?;
    let mut slots = [Slot::EMPTY; 4];
    let mut scratch = [0; 3];
    let mut retained = [0xee; 31];
    validate(&schema.decode_exact::<8>(WIRE, LIMITS, &mut slots, &mut scratch)?)?;
    for split in 0..=WIRE.len() {
        let (a, b) = WIRE.split_at(split);
        let mut decoder = schema.decoder::<8>(LIMITS, &mut slots, &mut scratch, &mut retained)?;
        decoder.feed(a)?;
        decoder.feed(&[])?;
        decoder.feed(b)?;
        decoder.feed(&[])?;
        validate(&decoder.finish()?)?;
    }
    let mut decoder = schema.decoder::<8>(LIMITS, &mut slots, &mut scratch, &mut retained)?;
    for octet in WIRE.chunks(1) {
        decoder.feed(octet)?;
    }
    validate(&decoder.finish()?)?;
    assert_eq!(retained.last(), Some(&0xee));
    assert_eq!(scratch, [65, 66, 127]);
    Ok(())
}

#[test]
fn truncation_trailing_data_and_terminal_errors() -> Result<(), Error> {
    let spec = fields()?;
    let schema = Schema::sequence(&spec)?;
    let mut slots = [Slot::EMPTY; 4];
    let mut scratch = [0; 3];
    let mut retained = [0; 31];
    for n in 0..WIRE.len() {
        let fragment = WIRE.get(..n).ok_or(Error::Range)?;
        let mut d = schema.decoder::<8>(LIMITS, &mut slots, &mut scratch, &mut retained)?;
        d.feed(fragment)?;
        let incomplete = Some(Error::Framing(BerError::Incomplete));
        assert_eq!(d.finish().err(), incomplete);
        assert_eq!(
            schema
                .decode_exact::<8>(fragment, LIMITS, &mut slots, &mut scratch)
                .err(),
            incomplete
        );
    }
    let mut d = schema.decoder::<8>(LIMITS, &mut slots, &mut scratch, &mut retained)?;
    d.feed(WIRE)?;
    assert_eq!(d.feed(&[0]), Err(Error::Framing(BerError::TrailingData)));
    assert_eq!(d.feed(WIRE), Err(Error::Framing(BerError::TrailingData)));
    assert_eq!(
        d.finish().err(),
        Some(Error::Framing(BerError::TrailingData))
    );
    let mut d = schema.decoder::<8>(LIMITS, &mut slots, &mut scratch, &mut retained)?;
    assert_eq!(d.feed(&[0x30, 128, 5, 0]), Err(Error::Membership));
    assert_eq!(d.feed(&[]), Err(Error::Membership));
    assert_eq!(d.finish().err(), Some(Error::Membership));
    validate(&schema.decode_exact::<8>(WIRE, LIMITS, &mut slots, &mut scratch)?)
}

#[test]
fn no_result_from_short_slots_join_or_retention() -> Result<(), Error> {
    let spec = fields()?;
    let schema = Schema::sequence(&spec)?;
    for (records, bytes, space) in [(0, 3, 30), (3, 3, 30), (4, 2, 30), (4, 3, 29)] {
        let mut slots = vec![Slot::EMPTY; records];
        let mut scratch = vec![0; bytes];
        let mut retained = vec![0; space];
        let mut d = schema.decoder::<8>(LIMITS, &mut slots, &mut scratch, &mut retained)?;
        assert_eq!(d.feed(WIRE), Err(Error::Workspace));
        assert_eq!(d.feed(&[]), Err(Error::Workspace));
        assert_eq!(d.finish().err(), Some(Error::Workspace));
    }
    Ok(())
}

#[test]
fn exact_cumulative_limits_do_not_reset_between_feeds() -> Result<(), Error> {
    let spec = fields()?;
    let schema = Schema::sequence(&spec)?;
    let limits = DecodeLimits {
        framing: BerLimits {
            input_bytes: 30,
            depth: 3,
            nodes: 8,
            work: 38,
        },
        // 4 tag comparisons, 3 joined bytes, 4 validated bytes, 3 fields.
        value_bytes: 2,
        work: 14,
    };
    let run = |limits| -> Result<(), Error> {
        let mut slots = [Slot::EMPTY; 4];
        let mut scratch = [0; 3];
        let mut retained = [0; 30];
        let mut d = schema.decoder::<3>(limits, &mut slots, &mut scratch, &mut retained)?;
        for chunk in WIRE.chunks(1) {
            d.feed(chunk)?;
        }
        validate(&d.finish()?)
    };
    run(limits)?;
    assert_eq!(run(DecodeLimits { work: 13, ..limits }), Err(Error::Work));
    assert_eq!(
        run(DecodeLimits {
            value_bytes: 1,
            ..limits
        }),
        Err(Error::ValueLimit)
    );
    let frame = limits.framing;
    for (framing, limit) in [
        (
            BerLimits {
                input_bytes: 29,
                ..frame
            },
            BerLimit::InputBytes,
        ),
        (BerLimits { depth: 2, ..frame }, BerLimit::Depth),
        (BerLimits { nodes: 7, ..frame }, BerLimit::Nodes),
        (BerLimits { work: 37, ..frame }, BerLimit::Work),
    ] {
        assert_eq!(
            run(DecodeLimits { framing, ..limits }),
            Err(Error::Framing(BerError::Limit(limit)))
        );
    }
    Ok(())
}

#[test]
fn empty_values_and_traversal_stack_have_explicit_bounds() -> Result<(), Error> {
    let limits = DecodeLimits {
        framing: BerLimits {
            input_bytes: 2,
            depth: 0,
            nodes: 1,
            work: 3,
        },
        value_bytes: 0,
        work: 1,
    };
    Null.decode_exact::<0>(&[5, 0], limits, &mut [])?;
    assert_eq!(
        Null.decode_exact::<0>(&[5, 0], DecodeLimits { work: 0, ..limits }, &mut [])
            .err(),
        Some(Error::Work)
    );
    assert_eq!(
        Null.decode_exact::<0>(&[5, 0], LIMITS, &mut []).err(),
        Some(Error::Framing(BerError::StackTooSmall))
    );
    let mut wire = [0x24, 0x80].repeat(64);
    wire.extend([4, 1, 7]);
    wire.extend([0; 128]);
    let deep = DecodeLimits {
        framing: BerLimits {
            depth: 64,
            ..LIMITS.framing
        },
        ..LIMITS
    };
    let mut scratch = [0];
    let value = OctetString.decode_exact::<64>(&wire, deep, &mut scratch)?;
    assert_eq!(value.payload(), [7]);
    assert_eq!(value.encoded(), wire);
    assert_eq!(
        OctetString
            .decode_exact::<64>(&wire, LIMITS, &mut scratch)
            .err(),
        Some(Error::Framing(BerError::Limit(BerLimit::Depth)))
    );
    assert!(Schema::traversal_storage::<64>() > Schema::traversal_storage::<0>());
    Ok(())
}

#[test]
fn tag_alternatives_and_sibling_checks_consume_typed_work() -> Result<(), Error> {
    let choices = [
        Schema::basic(Null),
        Schema::basic(Boolean),
        Schema::basic(Integer),
    ];
    let fields = [
        Field::required(Schema::basic(OctetString)),
        Field::required(Schema::choice(&choices)?),
    ];
    let set = Schema::set(&fields)?;
    let wire = [0x31, 5, 4, 0, 2, 1, 10];
    // One root, one first-field match, four probes for INTEGER, one prior
    // sibling, one content byte and two final presence checks.
    for work in 0..=10 {
        let result = set
            .decode_exact::<8>(
                &wire,
                DecodeLimits { work, ..LIMITS },
                &mut [Slot::EMPTY; 3],
                &mut [],
            )
            .err();
        assert_eq!(result, (work < 10).then_some(Error::Work));
    }
    Ok(())
}
