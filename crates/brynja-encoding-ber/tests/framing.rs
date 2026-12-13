//! Public framing contract. No transitive dependency on DER or PKI.
use brynja_encoding_ber::{
    BerError, BerEvent, BerFrame, BerLength, BerLimit, BerLimits, Reader, TagClass, decode_exact,
};

const LIMITS: BerLimits = BerLimits {
    input_bytes: 4096,
    depth: 8,
    nodes: 128,
    work: 8192,
};
const MIXED: &[u8] = &[
    0x30, 0x80, // root
    0x31, 0x09, // definite: child and its EOC end exactly at this boundary
    0xa2, 0x80, 0x04, 0x03, 0x00, 0x00, 0x01, 0x00, 0x00, 0x9f, 0x81, 0x00, 0x82, 0x00, 0x01, 0xff,
    0x00, 0x00,
];

fn transcript(chunks: &[&[u8]]) -> Result<(Vec<BerEvent>, BerFrame), BerError> {
    let mut r = Reader::<8>::new(LIMITS)?;
    let mut events = Vec::new();
    for &piece in chunks {
        let mut chunk = piece;
        while let Some(event) = r.next_event(&mut chunk)? {
            events.push(event);
            assert!(events.len() <= LIMITS.nodes.saturating_mul(2));
        }
        assert!(chunk.is_empty());
        assert_eq!(r.position().checked_add(r.nodes()), Some(r.work()));
    }
    Ok((events, r.finish()?))
}

fn splits(wire: &[u8]) -> Result<BerFrame, BerError> {
    let expected = transcript(&[wire])?;
    for split in 0..=wire.len() {
        let (first, last) = wire.split_at(split);
        assert_eq!(transcript(&[first, &[], last])?, expected);
        if !last.is_empty() {
            assert_eq!(decode_exact::<8>(first, LIMITS), Err(BerError::Incomplete));
        }
    }
    let bytes: Vec<_> = wire.chunks(1).collect();
    assert_eq!(transcript(&bytes)?, expected);
    assert_eq!(decode_exact::<8>(wire, LIMITS)?, expected.1);
    Ok(expected.1)
}

#[test]
fn mixed_nesting_preserves_every_original_span() -> Result<(), BerError> {
    let root = splits(MIXED)?;
    assert_eq!(root.encoded(), 0..22);
    assert_eq!(root.contents(), 2..20);
    assert_eq!(root.header().range(), 0..2);
    assert_eq!(root.header().depth(), 0);
    assert_eq!(root.header().length(), BerLength::Indefinite);
    let (events, _) = transcript(&[MIXED])?;
    use BerEvent::{End, Primitive, Start};
    let [
        Start(a),
        Start(b),
        Start(c),
        Primitive(body),
        End(d),
        End(e),
        Primitive(high),
        End(f),
    ] = events.as_slice()
    else {
        return Err(BerError::Incomplete);
    };
    assert_eq!(a, &f.header());
    assert_eq!(b, &e.header());
    assert_eq!(c, &d.header());
    assert_eq!(*f, root);
    assert_eq!(b.depth(), 1);
    assert_eq!(b.length(), BerLength::Definite(9));
    assert_eq!(e.encoded(), 2..13);
    assert_eq!(e.contents(), 4..13);
    assert_eq!(c.depth(), 2);
    assert_eq!(d.encoded(), 4..13);
    assert_eq!(d.contents(), 6..11);
    assert_eq!(body.header().depth(), 3);
    assert_eq!(MIXED.get(body.contents()), Some([0, 0, 1].as_slice()));
    assert_eq!(high.header().range(), 13..19);
    assert_eq!(high.header().tag().class(), TagClass::ContextSpecific);
    assert_eq!(high.header().tag().number(), 128);
    assert_eq!(MIXED.get(high.contents()), Some([255].as_slice()));
    Ok(())
}

#[test]
fn every_two_octet_frame_matches_the_single_header_rule() {
    for word in 0..=u16::MAX {
        let wire = word.to_be_bytes();
        let [tag, length] = wire;
        let admitted = length == 0 && !matches!(tag, 0 | 0x20) && tag & 31 != 31;
        let result = decode_exact::<8>(&wire, LIMITS);
        assert_eq!(result.is_ok(), admitted, "{word:04x}");
        let (first, last) = wire.split_at(1);
        assert_eq!(transcript(&[first, last]).map(|(_, f)| f), result);
    }
}

#[test]
fn all_tag_classes_low_high_and_maximum_number() -> Result<(), BerError> {
    // Framing alone neither assigns universal types nor checks their forms.
    for wire in [&[0x21, 0][..], &[0x0f, 0], &[0x1f, 37, 0]] {
        assert_eq!(decode_exact::<8>(wire, LIMITS)?.encoded(), 0..wire.len());
    }
    for (bits, class) in [
        (0, TagClass::Universal),
        (0x40, TagClass::Application),
        (0x80, TagClass::ContextSpecific),
        (0xc0, TagClass::Private),
    ] {
        for form in [0, 0x20] {
            for (id, number) in [
                (&[30][..], 30),
                (&[31, 31], 31),
                (&[31, 127], 127),
                (&[31, 0x81, 0], 128),
                (
                    &[
                        31, 0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
                    ],
                    u64::MAX,
                ),
            ] {
                let mut wire = id.to_vec();
                *wire.first_mut().ok_or(BerError::Incomplete)? |= bits | form;
                wire.push(0);
                let tag = splits(&wire)?.header().tag();
                assert_eq!(tag.class(), class);
                assert_eq!(tag.number(), number);
                assert_eq!(tag.is_constructed(), form != 0);
            }
        }
    }
    Ok(())
}

#[test]
fn all_legal_length_widths_and_short_long_boundary() -> Result<(), BerError> {
    for width in 1u8..=126 {
        let mut wire = vec![4, 0x80 | width];
        wire.extend(core::iter::repeat_n(
            0,
            usize::from(width.saturating_sub(1)),
        ));
        wire.extend([1, 0xab]);
        let frame = splits(&wire)?;
        assert_eq!(wire.get(frame.contents()), Some([0xab].as_slice()));
        assert_eq!(frame.header().length(), BerLength::Definite(1));
    }
    for (octets, size) in [
        (&[0x7f][..], 127),
        (&[0x81, 0x80], 128),
        (&[0x82, 1, 0], 256),
        (&[0x83, 0, 0, 0], 0),
    ] {
        let mut wire = vec![4];
        wire.extend(octets);
        wire.extend(core::iter::repeat_n(0, size));
        assert_eq!(splits(&wire)?.header().length(), BerLength::Definite(size));
    }
    Ok(())
}

fn reject(wire: &[u8], error: BerError) {
    assert_eq!(decode_exact::<8>(wire, LIMITS), Err(error));
    for split in 0..=wire.len() {
        let (first, last) = wire.split_at(split);
        assert_eq!(transcript(&[first, last]), Err(error));
    }
}

#[test]
fn malformed_headers_and_unrepresentable_numbers_are_distinct() {
    use BerError::*;
    for wire in [&[0x1f, 0, 0][..], &[0x7f, 30, 0], &[0xdf, 0x80, 31, 0]] {
        reject(wire, NonMinimalTag);
    }
    reject(
        &[
            0x1f, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0, 0,
        ],
        Limit(BerLimit::TagNumber),
    );
    reject(&[4, 0xff], ReservedLength);
    reject(&[0x30, 0xff], ReservedLength);
    reject(&[4, 0x80, 0, 0], IndefinitePrimitive);
    reject(&[0xdf, 31, 0x80], IndefinitePrimitive);
    reject(
        &[4, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        Limit(BerLimit::Length),
    );
    reject(
        &[4, 0x88, 255, 255, 255, 255, 255, 255, 255, 255],
        Limit(BerLimit::Length),
    );
}

#[test]
fn eoc_only_closes_the_immediate_indefinite_parent() -> Result<(), BerError> {
    use BerError::*;
    for wire in [
        &[0, 0][..],
        &[0x20, 0],
        &[0x30, 2, 0, 0],
        &[0x30, 0x80, 0, 1, 0],
        &[0x30, 0x80, 0, 0x81, 0],
        &[0x30, 0x80, 0x30, 2, 0, 0, 0, 0],
    ] {
        reject(wire, EndOfContents);
    }
    reject(&[0x30, 0x80, 0, 0, 0, 0], TrailingData);
    reject(&[4, 0, 4, 0], TrailingData);
    reject(&[0x30, 0x80, 0x30, 0x80, 0, 0], Incomplete);
    for wire in [
        &[0x30, 0x80, 0, 0][..],
        &[0x30, 0x80, 0x80, 0, 0, 0],
        &[0x30, 0x80, 0x30, 0x80, 0, 0, 0, 0],
        &[0x30, 0x80, 0x30, 0, 0, 0],
    ] {
        splits(wire)?;
    }
    Ok(())
}

#[test]
fn definite_ancestors_bound_headers_payloads_and_terminators() {
    for wire in [
        &[0x30, 1, 0x04, 0][..],
        &[0x30, 2, 0x1f, 0x81, 0, 0],
        &[0x30, 3, 0x04, 0x82, 0, 0],
        &[0x30, 2, 0x04, 1, 0],
        &[0x30, 3, 0x30, 0x80, 0, 0],
        &[0x30, 4, 0x30, 0x80, 0x04, 0],
        &[0x30, 7, 0x30, 0x80, 0x30, 0x80, 0x04, 0, 0, 0, 0, 0],
        &[
            0x30, 8, 0x30, 0x80, 0x30, 0x80, 0x04, 4, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    ] {
        reject(wire, BerError::Boundary);
    }
}

#[test]
fn exact_and_short_limits_do_not_reset_between_feeds() -> Result<(), BerError> {
    let exact = BerLimits {
        input_bytes: 22,
        depth: 3,
        nodes: 5,
        work: 27,
    };
    let mut r = Reader::<3>::new(exact)?;
    for item in MIXED.chunks(1) {
        r.feed(item)?;
    }
    assert_eq!((r.position(), r.nodes(), r.work()), (22, 5, 27));
    assert_eq!(r.finish()?, decode_exact::<3>(MIXED, exact)?);
    assert_eq!(Reader::<2>::new(exact).err(), Some(BerError::StackTooSmall));
    for (limits, limit) in [
        (
            BerLimits {
                input_bytes: 21,
                ..exact
            },
            BerLimit::InputBytes,
        ),
        (BerLimits { depth: 2, ..exact }, BerLimit::Depth),
        (BerLimits { nodes: 4, ..exact }, BerLimit::Nodes),
        (BerLimits { work: 26, ..exact }, BerLimit::Work),
    ] {
        let expected = Err(BerError::Limit(limit));
        assert_eq!(decode_exact::<3>(MIXED, limits), expected);
        for split in 0..=MIXED.len() {
            let (left, right) = MIXED.split_at(split);
            let mut r = Reader::<3>::new(limits)?;
            let result = r.feed(left).and_then(|()| r.feed(right));
            assert_eq!(result, Err(BerError::Limit(limit)));
            let used = (r.position(), r.nodes(), r.work());
            assert!(
                used.0 <= limits.input_bytes && used.1 <= limits.nodes && used.2 <= limits.work
            );
            assert_eq!(r.feed(&[]), result);
            assert_eq!((r.position(), r.nodes(), r.work()), used);
            assert_eq!(r.finish(), expected);
        }
    }
    Ok(())
}

#[test]
fn depth_zero_atomic_admission_and_sticky_failures() -> Result<(), BerError> {
    let error: &dyn core::error::Error = &BerError::Limit(BerLimit::Depth);
    assert_eq!(error.to_string(), "BER depth limit exceeded");
    assert_eq!(BerError::Incomplete.to_string(), "incomplete BER frame");
    let zero = BerLimits {
        input_bytes: 2,
        depth: 0,
        nodes: 1,
        work: 3,
    };
    assert!(decode_exact::<0>(&[0x80, 0], zero).is_ok());
    for (wire, limits, limit) in [
        ([0x30, 0], zero, BerLimit::Depth),
        ([4, 0], BerLimits { nodes: 0, ..zero }, BerLimit::Nodes),
        (
            [4, 0],
            BerLimits {
                input_bytes: 0,
                ..zero
            },
            BerLimit::InputBytes,
        ),
        ([4, 0], BerLimits { work: 1, ..zero }, BerLimit::Work),
    ] {
        let mut r = Reader::<0>::new(limits)?;
        let mut chunk = wire.as_slice();
        assert_eq!(r.next_event(&mut chunk), Err(BerError::Limit(limit)));
        assert_eq!(chunk, wire);
        assert_eq!((r.position(), r.nodes(), r.work()), (0, 0, 0));
    }
    let mut r = Reader::<8>::new(LIMITS)?;
    let mut chunk = &[4, 0xff, 5, 0][..];
    assert_eq!(r.next_event(&mut chunk), Err(BerError::ReservedLength));
    assert_eq!(chunk, [5, 0]);
    assert_eq!(r.feed(chunk), Err(BerError::ReservedLength));
    assert_eq!(r.finish(), Err(BerError::ReservedLength));
    Ok(())
}

#[test]
fn declared_size_is_checked_before_payload_or_descent() -> Result<(), BerError> {
    for tag in [0x04, 0x30] {
        let limits = BerLimits { work: 7, ..LIMITS };
        let mut r = Reader::<8>::new(limits)?;
        let wire = [tag, 5, 1, 2, 3];
        let mut chunk = wire.as_slice();
        assert_eq!(
            r.next_event(&mut chunk),
            Err(BerError::Limit(BerLimit::Work))
        );
        assert_eq!(chunk, [1, 2, 3]);
        assert_eq!((r.nodes(), r.work(), r.position()), (1, 3, 2));
    }
    Ok(())
}

#[test]
fn deep_empty_frames_unwind_iteratively() -> Result<(), BerError> {
    let limits = BerLimits {
        input_bytes: 1024,
        depth: 256,
        nodes: 256,
        work: 1280,
    };
    let mut wire = [0x30, 0x80].repeat(256);
    wire.resize(1024, 0);
    let mut r = Reader::<256>::new(limits)?;
    for octet in wire.chunks(1) {
        r.feed(octet)?;
    }
    assert_eq!(r.finish()?.encoded(), 0..1024);
    assert_eq!(
        decode_exact::<256>(
            &wire,
            BerLimits {
                depth: 255,
                ..limits
            }
        ),
        Err(BerError::Limit(BerLimit::Depth))
    );
    Ok(())
}

#[test]
fn generated_mixed_trees_obey_independent_byte_and_node_counts() -> Result<(), BerError> {
    // All 3^5 combinations of short, padded and indefinite ancestors.
    for pattern in 0u16..243 {
        let mut code = pattern;
        let mut wire = vec![4, 2, 0, 0];
        for _ in 0..5 {
            wire.extend([5, 0]); // sibling at every level
            let length = u8::try_from(wire.len()).map_err(|_| BerError::Boundary)?;
            let mut wrapped = match code % 3 {
                0 => vec![0x30, length],
                1 => vec![0x30, 0x82, 0, length],
                _ => vec![0x30, 0x80],
            };
            wrapped.extend(wire);
            if code % 3 == 2 {
                wrapped.extend([0, 0]);
            }
            code /= 3;
            wire = wrapped;
        }
        let root = splits(&wire)?;
        let mut r = Reader::<8>::new(LIMITS)?;
        r.feed(&wire)?;
        assert_eq!(r.nodes(), 11);
        assert_eq!(r.work(), wire.len().saturating_add(11));
        assert_eq!(r.finish()?, root);
    }
    Ok(())
}
