//! Public, dependency-free properties that also run from the standalone archive.

use brynja_encoding_der::{
    Asn1Error, CanonicalSequence, CanonicalValue, CharacterString, DerElement, DerError, DerEvent,
    DerLimits, Reader, UtcTime,
};

fn limits(work: usize) -> Result<DerLimits, &'static str> {
    let make = || {
        DerLimits::builder()
            .input_bytes(128)?
            .depth(4)?
            .nodes(32)?
            .children(16)?
            .identifier_octets(4)?
            .length_octets(4)?
            .value_bytes(128)?
            .work(work)?
            .build()
    };
    make().map_err(|_| "invalid fixture limits")
}

fn element<'a>(reader: &mut Reader<'a, 4>) -> Result<DerElement<'a>, &'static str> {
    match reader.next_event() {
        Ok(Some(DerEvent::Primitive(e) | DerEvent::ConstructedStart(e))) => Ok(e),
        _ => Err("expected element"),
    }
}

fn traverse(input: &[u8], limits: DerLimits) -> Result<(), &'static str> {
    let mut r = Reader::<4>::new(input, limits).map_err(|_| "invalid fixture input")?;
    let mut open = 0_usize;
    for _ in 0..=input.len().saturating_mul(2) {
        let before = (r.position(), r.nodes(), r.work());
        match r.next_event() {
            Ok(Some(DerEvent::Primitive(e) | DerEvent::ConstructedStart(e))) => {
                assert_eq!(e.depth(), open);
                assert!(e.encoded().starts_with(e.header()));
                assert_eq!(e.encoded().get(e.header().len()..), Some(e.contents()));
                let end = before
                    .0
                    .checked_add(e.encoded().len())
                    .ok_or("offset overflow")?;
                assert_eq!(input.get(before.0..end), Some(e.encoded()));
                assert_eq!(r.nodes(), before.1.saturating_add(1));
                assert_eq!(r.work(), before.2.saturating_add(e.encoded().len()));
                if e.tag().is_constructed() {
                    open = open.checked_add(1).ok_or("depth overflow")?;
                    assert_eq!(r.position(), before.0.saturating_add(e.header().len()));
                } else {
                    assert_eq!(r.position(), end);
                }
            }
            Ok(Some(DerEvent::ConstructedEnd { depth })) => {
                open = open.checked_sub(1).ok_or("unmatched container end")?;
                assert_eq!(depth, open);
                assert_eq!((r.position(), r.nodes(), r.work()), before);
            }
            Ok(None) => {
                assert_eq!((open, r.position()), (0, input.len()));
                assert_eq!((r.position(), r.nodes(), r.work()), before);
                assert!(matches!(r.next_event(), Ok(None)));
                return Ok(());
            }
            Err(error) => {
                assert_eq!((r.position(), r.nodes(), r.work()), before);
                assert_eq!(r.next_event().err(), Some(error));
                assert_eq!((r.position(), r.nodes(), r.work()), before);
                return Ok(());
            }
        }
    }
    Err("traversal did not terminate within the event bound")
}

#[test]
fn all_two_octet_inputs_and_structured_prefixes_are_transactional() -> Result<(), &'static str> {
    let generous = limits(512)?;
    for word in 0..=u16::MAX {
        traverse(&word.to_be_bytes(), generous)?;
    }
    // Include successful nested and multiple-root walks, nonempty values,
    // truncated prefixes, and failures after a previously successful event.
    let stream = [0x30, 7, 0x31, 3, 2, 1, 42, 4, 0, 0x9f, 0x1f, 1, 0];
    for end in 0..=stream.len() {
        for work in 0..=32 {
            traverse(stream.get(..end).ok_or("bad prefix")?, limits(work)?)?;
        }
    }
    Ok(())
}

#[test]
fn work_is_per_reader_and_framing_is_not_value_validation() -> Result<(), &'static str> {
    let input = [0x30, 3, 1, 1, 1]; // structurally framed, but not a canonical TRUE
    let mut outer = Reader::<4>::new(&input, limits(5)?).map_err(|_| "outer")?;
    let root = element(&mut outer)?;
    assert!(CanonicalSequence::decode::<4>(root, limits(3)?).is_ok());
    assert!(matches!(
        CanonicalSequence::decode::<4>(root, limits(2)?),
        Err(Asn1Error::InvalidNestedDer)
    ));
    assert_eq!(outer.work(), 5);
    assert_eq!(outer.next_event().err(), Some(DerError::WorkLimit));
    let mut full = Reader::<4>::new(&input, limits(8)?).map_err(|_| "full")?;
    assert_eq!(element(&mut full)?.encoded(), &input);
    assert!(matches!(
        CanonicalValue::decode_primitive(element(&mut full)?),
        Err(Asn1Error::InvalidBoolean)
    ));
    assert_eq!(full.work(), 8);
    for bytes in [&[2, 1, 42][..], &[2, 1, 42, 5, 0][..]] {
        let mut r = Reader::<4>::new(bytes, limits(8)?).map_err(|_| "stream")?;
        assert_eq!(
            element(&mut r)?.encoded().len() == bytes.len(),
            bytes.len() == 3
        );
        assert_eq!(
            r.next_event().map_err(|_| "stream end")?.is_none(),
            bytes.len() == 3
        );
    }
    Ok(())
}

#[test]
fn text_and_time_keep_profile_boundaries_visible() -> Result<(), &'static str> {
    let mut r = Reader::<4>::new(b"\x16\x04A\0\x7fB", limits(64)?).map_err(|_| "IA5")?;
    let text = CharacterString::decode(element(&mut r)?).map_err(|_| "IA5 contents")?;
    assert_eq!(text.as_str(), Some("A\0\x7fB"));
    for (bytes, year) in [
        (b"\x17\x0d491231235959Z", Some(2049)),
        (b"\x17\x0d500101000000Z", Some(1950)),
        (b"\x17\x0d491231235960Z", None),
    ] {
        let mut r = Reader::<4>::new(bytes, limits(64)?).map_err(|_| "time")?;
        let result = UtcTime::decode(element(&mut r)?);
        if let Some(expected) = year {
            let time = result.map_err(|_| "year")?;
            assert_eq!(time.year(), expected);
            assert_eq!(Some(time.as_bytes()), bytes.get(2..));
        } else {
            assert!(matches!(result, Err(Asn1Error::InvalidTime)));
        }
    }
    Ok(())
}
