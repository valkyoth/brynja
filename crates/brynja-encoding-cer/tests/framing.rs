//! Public framing and cumulative budget contract.
use brynja_encoding_cer::{
    CerError as E, CerEvent, CerFrame, CerLimit as L, CerLimits, Reader, TagClass, decode_exact,
};

const LIMITS: CerLimits = CerLimits {
    input_bytes: 4096,
    depth: 3,
    nodes: 8,
    work: 4104,
};
const NESTED: &[u8] = &[0x30, 0x80, 0xa0, 0x80, 4, 2, 0, 0, 0, 0, 0x9f, 31, 0, 0, 0];

fn events(parts: &[&[u8]]) -> Result<(Vec<CerEvent>, CerFrame), E> {
    let mut r = Reader::<3>::new(LIMITS)?;
    let mut seen = Vec::new();
    for mut part in parts.iter().copied() {
        while let Some(event) = r.next_event(&mut part)? {
            seen.push(event);
        }
        assert!(part.is_empty());
        assert_eq!(r.position().checked_add(r.nodes()), Some(r.work()));
    }
    Ok((seen, r.finish()?))
}

#[test]
fn every_split_preserves_spans_and_terminators() -> Result<(), E> {
    let (all, root) = events(&[NESTED])?;
    use CerEvent::{End, Primitive, Start};
    let [
        Start(outer),
        Start(inner),
        Primitive(data),
        End(child),
        Primitive(last),
        End(end),
    ] = all.as_slice()
    else {
        return Err(E::Incomplete);
    };
    assert_eq!(outer.range(), 0..2);
    assert_eq!(outer.length(), None);
    assert_eq!(inner.depth(), 1);
    assert_eq!(data.header().depth(), 2);
    assert_eq!(data.contents(), 6..8);
    assert_eq!(child.encoded(), 2..10);
    assert_eq!(child.contents(), 4..8);
    assert_eq!(last.header().tag().number(), 31);
    assert_eq!(last.header().length(), Some(0));
    assert_eq!(end.encoded(), 0..15);
    assert_eq!(end.contents(), 2..13);
    assert_eq!(*end, root);
    for i in 0..=NESTED.len() {
        let (a, b) = NESTED.split_at(i);
        assert_eq!(events(&[a, &[], b])?, (all.clone(), root));
        if !b.is_empty() {
            assert_eq!(decode_exact::<3>(a, LIMITS), Err(E::Incomplete));
        }
    }
    assert_eq!(events(&NESTED.chunks(1).collect::<Vec<_>>())?, (all, root));
    Ok(())
}

#[test]
fn rejects_ber_and_der_length_alternatives_and_latches_error() -> Result<(), E> {
    for (wire, expected) in [
        (&[0x30, 0][..], E::DefiniteConstructed),
        (&[0x30, 0x81, 0x80], E::DefiniteConstructed),
        (&[4, 0x80, 0, 0], E::IndefinitePrimitive),
        (&[4, 0x81, 0x7f], E::NonMinimalLength),
        (&[4, 0x82, 0, 128], E::NonMinimalLength),
        (&[4, 0xff], E::ReservedLength),
        (&[4, 0xfe], E::Limit(L::Length)),
        (&[0x1f, 30, 0], E::NonMinimalTag),
        (&[0x9f, 0x80, 31, 0], E::NonMinimalTag),
        (&[0, 0], E::EndOfContents),
        (&[0x20, 0x80, 0, 0], E::EndOfContents),
        (&[0x30, 0x80, 0, 1], E::EndOfContents),
        (&[0x30, 0x80, 0, 0, 0, 0], E::TrailingData),
        (&[5, 0, 5, 0], E::TrailingData),
    ] {
        assert_eq!(decode_exact::<3>(wire, LIMITS), Err(expected));
        let mut r = Reader::<3>::new(LIMITS)?;
        for chunk in wire.chunks(1) {
            if r.feed(chunk).is_err() {
                break;
            }
        }
        assert_eq!(r.feed(&[]), Err(expected));
        assert_eq!(r.feed(&[5, 0]), Err(expected));
        assert_eq!(r.finish(), Err(expected));
    }
    Ok(())
}

#[test]
fn high_tags_and_lengths_at_representation_boundaries() -> Result<(), E> {
    for (bits, class) in [
        (0, TagClass::Universal),
        (0x40, TagClass::Application),
        (0x80, TagClass::ContextSpecific),
        (0xc0, TagClass::Private),
    ] {
        for (number, code) in [
            (30, &[30][..]),
            (31, &[31, 31]),
            (127, &[31, 127]),
            (128, &[31, 129, 0]),
            (
                u64::MAX,
                &[31, 129, 255, 255, 255, 255, 255, 255, 255, 255, 127],
            ),
        ] {
            let (&head, tail) = code.split_first().ok_or(E::Incomplete)?;
            let wire = [&[head | bits][..], tail, &[0]].concat();
            let tag = decode_exact::<0>(&wire, CerLimits { depth: 0, ..LIMITS })?
                .header()
                .tag();
            assert_eq!(
                (tag.class(), tag.number(), tag.is_constructed()),
                (class, number, false)
            );
        }
    }
    assert_eq!(
        decode_exact::<3>(
            &[31, 130, 128, 128, 128, 128, 128, 128, 128, 128, 0, 0],
            LIMITS
        ),
        Err(E::Limit(L::TagNumber))
    );
    for (n, len) in [
        (127, &[127][..]),
        (128, &[0x81, 128]),
        (255, &[0x81, 255]),
        (256, &[0x82, 1, 0]),
    ] {
        let wire = [&[4][..], len, &vec![0; n]].concat();
        for split in 0..=wire.len() {
            let (a, b) = wire.split_at(split);
            let (_, frame) = events(&[a, b])?;
            assert_eq!(frame.contents().len(), n);
        }
    }
    let digits = core::mem::size_of::<usize>();
    let n = u8::try_from(digits).map_err(|_| E::Incomplete)?;
    let wire = [&[4, 0x80 | n][..], &vec![255; digits]].concat();
    assert_eq!(decode_exact::<3>(&wire, LIMITS), Err(E::Limit(L::Length)));
    Ok(())
}

#[test]
fn cumulative_limits_exact_and_one_short() -> Result<(), E> {
    let exact = CerLimits {
        input_bytes: 15,
        work: 19,
        depth: 2,
        nodes: 4,
    };
    assert_eq!(
        decode_exact::<2>(NESTED, exact)?,
        decode_exact::<3>(NESTED, LIMITS)?
    );
    for (limits, limit) in [
        (
            CerLimits {
                input_bytes: 14,
                ..exact
            },
            L::InputBytes,
        ),
        (CerLimits { depth: 1, ..exact }, L::Depth),
        (CerLimits { nodes: 3, ..exact }, L::Nodes),
        (CerLimits { work: 18, ..exact }, L::Work),
    ] {
        assert_eq!(decode_exact::<2>(NESTED, limits), Err(E::Limit(limit)));
        let mut r = Reader::<2>::new(limits)?;
        assert_eq!(
            NESTED.chunks(1).try_for_each(|b| r.feed(b)),
            Err(E::Limit(limit))
        );
    }
    assert_eq!(decode_exact::<1>(NESTED, exact), Err(E::StackTooSmall));
    assert_eq!(
        decode_exact::<2>(&[4, 14], exact),
        Err(E::Limit(L::InputBytes))
    );
    Ok(())
}

#[test]
fn every_two_octet_frame_has_a_short_primitive_identifier() {
    for n in 0..=u16::MAX {
        let [tag, len] = n.to_be_bytes();
        let valid = len == 0 && tag != 0 && tag & 32 == 0 && tag & 31 != 31;
        assert_eq!(
            decode_exact::<3>(&[tag, len], LIMITS).is_ok(),
            valid,
            "{n:04x}"
        );
    }
}
