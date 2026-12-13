//! Slice and incremental input use the same typed decoder.
use brynja_encoding_cer::{
    BasicType::*,
    CerError, CerLimit, CerLimits, DecodeError as E, DecodeLimits,
    schema::{Field, Schema, Slot},
};
const LIMITS: DecodeLimits = DecodeLimits {
    framing: CerLimits {
        input_bytes: 8192,
        depth: 8,
        nodes: 100,
        work: 8292,
    },
    value_bytes: 4096,
    work: 20000,
};

// Indefinite SEQUENCE, INTEGER and a segmented OCTET STRING with an
// embedded pair of zero bytes spanning the two segments.
fn wire() -> Vec<u8> {
    [
        &[0x30, 128, 2, 1, 7, 0x24, 128, 4, 0x82, 3, 232][..],
        &[0; 1000],
        &[4, 2, 0, 9, 0, 0, 0, 0],
    ]
    .concat()
}
const FIELDS: [Field<'static>; 2] = [
    Field::required(Schema::basic(Integer)),
    Field::required(Schema::basic(OctetString)),
];

fn read(parts: &[&[u8]], limits: DecodeLimits) -> Result<(), E> {
    let s = Schema::sequence(&FIELDS)?;
    let mut slots = [Slot::EMPTY; 3];
    let mut scratch = [0x55; 1002];
    let mut retained = [0xff; 1019];
    let mut d = s.decoder::<2>(limits, &mut slots, &mut scratch, &mut retained)?;
    for part in parts {
        d.feed(part)?;
    }
    let doc = d.finish()?;
    assert_eq!(doc.encoded(), parts.concat());
    assert_eq!(doc.node_count(), 3);
    assert_eq!(doc.assembled_bytes(), 1002);
    assert!(doc.node(3).is_none());
    assert_eq!(
        doc.children(0)
            .map(|child| child.index())
            .collect::<Vec<_>>(),
        [1, 2]
    );
    // Neither the joined value nor its physical fragments have logical children.
    assert_eq!(doc.children(2).count(), 0);
    let child = doc.child(0, 1).ok_or(E::Tag)?;
    assert_eq!(child.parent(), Some(0));
    assert_eq!(child.frame().encoded(), 5..1017);
    assert_eq!(child.frame().contents(), 7..1015);
    assert_eq!(
        child.value().ok_or(E::Tag)?.payload(),
        [&[0; 1001][..], &[9]].concat()
    );
    Ok(())
}

#[test]
fn every_typed_split_and_truncated_prefix() -> Result<(), E> {
    let data = wire();
    let limits = DecodeLimits {
        framing: CerLimits {
            depth: 2,
            ..LIMITS.framing
        },
        ..LIMITS
    };
    for split in 0..=data.len() {
        let (left, right) = data.split_at(split);
        read(&[&[], left, &[], right, &[]], limits)?;
        if !right.is_empty() {
            assert_eq!(read(&[left], limits), Err(E::Framing(CerError::Incomplete)));
        }
    }
    read(&data.chunks(1).collect::<Vec<_>>(), limits)
}

#[test]
fn traversal_size_tracks_const_capacity_not_the_runtime_limit() -> Result<(), E> {
    use brynja_encoding_cer::schema::Decoder;
    const SIZE: usize = Schema::traversal_storage::<8>();
    assert_eq!(SIZE, size_of::<Decoder<'_, '_, '_, 8>>());
    assert!(Schema::traversal_storage::<0>() < SIZE);
    assert!(Schema::traversal_storage::<64>() > SIZE);
    let s = Schema::basic(Null);
    let mut slot = [Slot::EMPTY];
    let mut retained = [0; 2];
    let mut limits = LIMITS;
    assert_eq!(
        s.decoder::<1>(limits, &mut slot, &mut [], &mut retained)
            .err(),
        Some(E::Framing(CerError::StackTooSmall))
    );
    limits.framing.depth = 0;
    let mut d = s.decoder::<8>(limits, &mut slot, &mut [], &mut retained)?;
    assert_eq!(size_of_val(&d), SIZE);
    d.feed(&[5, 0])?;
    assert_eq!(d.finish()?.node_count(), 1);
    Ok(())
}

#[test]
fn nested_choice_and_sibling_indices_are_stable_across_feeds() -> Result<(), E> {
    let leaves = [Schema::basic(Integer), Schema::basic(Boolean)];
    let inner = Schema::choice(&leaves)?;
    let wrapper = inner.explicit(brynja_encoding_cer::TagClass::ContextSpecific, 2)?;
    let options = [inner, wrapper];
    let choice = Schema::choice(&options)?;
    let list = choice.sequence_of(3, 3)?;
    let bytes = [
        0x30, 128, 2, 1, 7, 0xa2, 128, 1, 1, 255, 0, 0, 1, 1, 0, 0, 0,
    ];
    let mut baseline = [Slot::EMPTY; 5];
    let doc = list.decode_exact::<8>(&bytes, LIMITS, &mut baseline, &mut [])?;
    for split in 0..=bytes.len() {
        let mut slots = [Slot::EMPTY; 5];
        let mut retained = [0; 17];
        let mut d = list.decoder::<8>(LIMITS, &mut slots, &mut [], &mut retained)?;
        let (a, b) = bytes.split_at(split);
        d.feed(a)?;
        d.feed(b)?;
        let streamed = d.finish()?;
        let selections = streamed
            .children(0)
            .map(|n| (n.index(), n.choice(), n.choice_leaf()))
            .collect::<Vec<_>>();
        assert_eq!(
            selections,
            [
                (1, Some(0), Some(0)),
                (2, Some(1), Some(2)),
                (4, Some(0), Some(1)),
            ]
        );
        assert_eq!(streamed.child(2, 0).ok_or(E::Tag)?.choice_leaf(), Some(1));
        assert_eq!(streamed.node_count(), doc.node_count());
        for i in 0..doc.node_count() {
            let a = doc.node(i).ok_or(E::Tag)?;
            let b = streamed.node(i).ok_or(E::Tag)?;
            assert_eq!(a.frame(), b.frame());
            assert_eq!(a.parent(), b.parent());
            assert_eq!(a.choice(), b.choice());
            assert_eq!(a.choice_leaf(), b.choice_leaf());
        }
    }
    Ok(())
}

#[test]
fn every_ceiling_is_cumulative_across_chunks() -> Result<(), E> {
    let data = wire();
    let framing = CerLimits {
        input_bytes: 1019,
        nodes: 5,
        depth: 2,
        work: 1024,
    };
    // Three tag probes, one integer, two field checks and two passes over the payload.
    let limits = DecodeLimits {
        framing,
        work: 2010,
        value_bytes: 1002,
    };
    let pieces = data.chunks(1).collect::<Vec<_>>();
    read(&pieces, limits)?;
    for (short, error) in [
        (
            DecodeLimits {
                work: 2009,
                ..limits
            },
            E::Work,
        ),
        (
            DecodeLimits {
                value_bytes: 1001,
                ..limits
            },
            E::ValueLimit,
        ),
        (
            DecodeLimits {
                framing: CerLimits {
                    work: 1023,
                    ..framing
                },
                ..limits
            },
            CerError::Limit(CerLimit::Work).into(),
        ),
        (
            DecodeLimits {
                framing: CerLimits {
                    nodes: 4,
                    ..framing
                },
                ..limits
            },
            CerError::Limit(CerLimit::Nodes).into(),
        ),
        (
            DecodeLimits {
                framing: CerLimits {
                    input_bytes: 1018,
                    ..framing
                },
                ..limits
            },
            CerError::Limit(CerLimit::InputBytes).into(),
        ),
        (
            DecodeLimits {
                framing: CerLimits {
                    depth: 1,
                    ..framing
                },
                ..limits
            },
            CerError::Limit(CerLimit::Depth).into(),
        ),
    ] {
        assert_eq!(read(&pieces, short), Err(error));
        let mut slots = [Slot::EMPTY; 3];
        let s = Schema::sequence(&FIELDS)?;
        assert_eq!(
            s.decode_exact::<2>(&data, short, &mut slots, &mut [0; 1002])
                .err(),
            Some(error)
        );
    }
    Ok(())
}

#[test]
fn retained_input_slots_and_assembly_are_independent() -> Result<(), E> {
    let s = Schema::sequence(&FIELDS)?;
    let mut slots = [Slot::EMPTY; 3];
    let mut scratch = [0x55; 1002];
    let data = wire();
    assert_eq!(
        s.decode_exact::<8>(&data, LIMITS, &mut [Slot::EMPTY; 2], &mut scratch)
            .err(),
        Some(E::Workspace)
    );
    let mut short = [0x55; 1001];
    assert_eq!(
        s.decode_exact::<8>(&data, LIMITS, &mut slots, &mut short)
            .err(),
        Some(E::Workspace)
    );
    assert_eq!(short, [0x55; 1001]);
    let mut retained = [0xff; 1018];
    let mut d = s.decoder::<8>(LIMITS, &mut slots, &mut scratch, &mut retained)?;
    let (a, b) = data.split_at(1018);
    d.feed(a)?;
    assert_eq!(d.feed(b), Err(E::Workspace));
    assert_eq!(d.finish().err(), Some(E::Workspace));
    let doc = s.decode_exact::<8>(&data, LIMITS, &mut slots, &mut scratch)?;
    assert_eq!(doc.encoded(), data);
    assert_eq!(doc.children(0).count(), 2);
    assert_eq!(doc.children(usize::MAX).count(), 0);
    Ok(())
}

#[test]
fn failure_is_terminal_until_a_new_reader_is_built() -> Result<(), E> {
    for (wire, expected) in [
        (&[1, 1, 1][..], E::Contents),
        (&[2, 1, 0], E::Tag),
        (&[1, 1, 0, 0], E::Framing(CerError::TrailingData)),
        (&[1, 128], E::Framing(CerError::IndefinitePrimitive)),
    ] {
        let schema = Schema::basic(Boolean);
        let mut slot = [Slot::EMPTY];
        let mut retained = [0; 5];
        let mut d = schema.decoder::<8>(LIMITS, &mut slot, &mut [], &mut retained)?;
        assert_eq!(d.feed(wire), Err(expected));
        assert_eq!(d.feed(&[]), Err(expected));
        assert_eq!(d.feed(&[1, 1, 255]), Err(expected));
        assert_eq!(d.finish().err(), Some(expected));
        schema.decode_exact::<8>(&[1, 1, 255], LIMITS, &mut slot, &mut [])?;
    }
    Ok(())
}

#[test]
fn consecutive_joined_values_keep_distinct_scratch_ranges() -> Result<(), E> {
    let s = Schema::basic(OctetString);
    let list = s.sequence_of(2, 2)?;
    let v = |b| {
        [
            &[0x24, 128, 4, 0x82, 3, 232][..],
            &[b; 1000],
            &[4, 1, b, 0, 0],
        ]
        .concat()
    };
    let data = [&[0x30, 128][..], &v(1), &v(2), &[0, 0]].concat();
    let mut slots = [Slot::EMPTY; 3];
    let mut scratch = [0xff; 2003];
    let doc = list.decode_exact::<8>(&data, LIMITS, &mut slots, &mut scratch)?;
    assert_eq!(doc.assembled_bytes(), 2002);
    for (i, b) in [1, 2].into_iter().enumerate() {
        let value = doc.child(0, i).and_then(|n| n.value()).ok_or(E::Tag)?;
        assert_eq!(value.payload(), [b; 1001]);
        assert_eq!(value.encoded(), v(b));
    }
    assert_eq!(scratch.last(), Some(&0xff));
    Ok(())
}
