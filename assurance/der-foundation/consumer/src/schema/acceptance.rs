//! Public, synthetic examples. Expected bytes are independent of Brynja's writer.
use super::*;

// Example record: SEQUENCE { revision INTEGER (0..127),
//     payload OCTET STRING (SIZE(2)), note [0] IMPLICIT OCTET STRING OPTIONAL }.
// The leaf validates syntax and canonicality; this application owns the ranges.
fn record(schema: Schema<'_>, wire: &[u8]) -> Option<(u8, [u8; 2])> {
    let mut slots = [Slot::EMPTY; 4];
    let doc = schema.decode_exact::<8>(wire, limits(), &mut slots).ok()?;
    let [revision] = doc.node(1)?.value()?.contents() else {
        return None;
    };
    if *revision > 127 {
        return None;
    }
    let data = doc.node(2)?.value()?.contents().try_into().ok()?;
    Some((*revision, data))
}

#[test]
fn record_ranges_and_explicit_extension_boundary() {
    let data = Schema::primitive(OctetString);
    let fields = [
        Field::required(INT),
        Field::required(data),
        Field::optional(data.implicit(C, 0).unwrap()),
    ];
    let schema = Schema::sequence(&fields).unwrap();
    // The extension is opaque. Its payload is not itself a valid DER INTEGER.
    let wire = [48, 11, 2, 1, 127, 4, 2, 0x41, 0x42, 0x80, 2, 2, 0];
    assert_eq!(record(schema, &wire), Some((127, *b"AB")));
    let mut slots = [Slot::EMPTY; 4];
    let doc = schema
        .decode_exact::<8>(&wire, limits(), &mut slots)
        .unwrap();
    let note = doc.node(3).unwrap().element();
    assert_eq!(note.contents(), &[2, 0]);
    assert!(read(INT, note.contents()).is_err());
    let mut children = [
        Child::field(2, note.encoded()),
        Child::field(0, &[2, 1, 127]),
        Child::field(1, &[4, 2, 0x41, 0x42]),
    ];
    emit(schema, Input::Children(&mut children), &wire);
    let base = Schema::sequence(&fields[..2]).unwrap();
    assert!(read(base, &wire).is_err());
    let mut unknown = wire;
    unknown[9] = 0x81;
    assert!(read(schema, &unknown).is_err());
    reject_write(
        schema,
        &mut [
            Child::field(0, &[2, 1, 127]),
            Child::field(1, &[4, 2, 0x41, 0x42]),
            Child::field(2, &unknown[9..]),
        ],
    );
    assert_eq!(
        record(schema, &[48, 7, 2, 1, 0, 4, 2, 1, 2]),
        Some((0, [1, 2]))
    );
    for outside in [
        &[48, 7, 2, 1, 255, 4, 2, 1, 2][..],
        &[48, 8, 2, 2, 0, 128, 4, 2, 1, 2],
        &[48, 6, 2, 1, 1, 4, 1, 1],
        &[48, 8, 2, 1, 1, 4, 3, 1, 2, 3],
    ] {
        read(schema, outside).unwrap();
        assert_eq!(record(schema, outside), None);
    }
}

#[test]
fn finite_unrolling_does_not_authorize_another_level() {
    // A caller can unroll a linked structure to a finite depth. It cannot
    // treat a trailing SEQUENCE as a validated, arbitrarily recursive type.
    let tail_fields = [Field::required(INT)];
    let tail = Schema::sequence(&tail_fields).unwrap();
    let fields = [Field::required(INT), Field::optional(tail)];
    let head = Schema::sequence(&fields).unwrap();
    let one = &[48, 3, 2, 1, 1];
    let two = &[48, 8, 2, 1, 1, 48, 3, 2, 1, 1];
    let three = &[48, 13, 2, 1, 1, 48, 8, 2, 1, 1, 48, 3, 2, 1, 1];
    emit(
        head,
        Input::Children(&mut [Child::field(0, ONE), Child::field(1, one)]),
        two,
    );
    assert!(read(head, three).is_err());
    reject_write(head, &mut [Child::field(0, ONE), Child::field(1, two)]);
    assert!(
        head.decode_exact::<1>(two, limits(), &mut [Slot::EMPTY; 4])
            .is_err()
    );
    assert!(
        head.decode_exact::<8>(two, limits(), &mut [Slot::EMPTY; 3])
            .is_err()
    );
}

#[test]
fn all_two_byte_signed_contents_match_the_minimal_width_rule() {
    let l = limits();
    for number in i16::MIN..=i16::MAX {
        let [hi, lo] = number.to_be_bytes();
        let wire = [2, 2, hi, lo];
        let minimal = i8::try_from(number).is_err();
        let decoded = Integer.decode_exact::<8>(&wire, l.der);
        let mut stage = [0; 4];
        let mut slots = [Slot::EMPTY];
        let prepared = INT.prepare::<8>(Input::Primitive(&wire[2..]), l, &mut stage, &mut slots);
        assert_eq!(decoded.is_ok(), minimal);
        assert_eq!(prepared.is_ok(), minimal);
        if minimal {
            assert_eq!(decoded.unwrap().contents(), &[hi, lo]);
            assert_eq!(prepared.unwrap().encoded(), wire);
        } else {
            emit(INT, Input::Primitive(&[lo]), &[2, 1, lo]);
        }
    }
}

#[test]
fn generated_octets_match_independent_length_headers() {
    // Reproducible payloads; every short length and both length transitions.
    let l = limits();
    let mut payload = [0; 1024];
    let mut state = 0x3456_789au32;
    for byte in &mut payload {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = state.to_le_bytes()[0];
    }
    for size in 0u16..=1024 {
        let [hi, lo] = size.to_be_bytes();
        let contents = &payload[..usize::from(size)];
        let mut wire = [0; 1028];
        let header: &[u8] = match size {
            0..=127 => &[4, lo],
            128..=255 => &[4, 0x81, lo],
            _ => &[4, 0x82, hi, lo],
        };
        let end = header.len() + contents.len();
        wire[..header.len()].copy_from_slice(header);
        wire[header.len()..end].copy_from_slice(contents);
        let value = OctetString.decode_exact::<8>(&wire[..end], l.der).unwrap();
        assert_eq!(value.contents(), contents);
        assert!(
            OctetString
                .decode_exact::<8>(&wire[..end - 1], l.der)
                .is_err()
        );
        let plan = OctetString
            .from_contents(contents, payload.len())
            .unwrap()
            .plan::<8>(l.der)
            .unwrap();
        let mut out = [0x55; 1028];
        assert!(plan.write_exact(&mut out[..end - 1]).is_err());
        assert_eq!(out, [0x55; 1028]);
        plan.write_exact(&mut out[..end]).unwrap();
        assert_eq!(&out[..end], &wire[..end]);
    }
}

#[cfg(feature = "secret-output")]
#[test]
fn guarded_binary_leaf_encodings_match_public_examples() {
    use BasicType::{BitString, Enumerated, ObjectIdentifier, RelativeOid};
    use brynja_core::SecretRegionInitialization;
    use secret::{Destination, Input as Private};
    for (kind, wire) in [
        (Boolean, TRUE),
        (Integer, &[2, 2, 0, 128]),
        (BitString, &[3, 2, 3, 0xf8]),
        (OctetString, &[4, 2, 1, 2]),
        (Null, &[5, 0]),
        (ObjectIdentifier, &[6, 2, 42, 3]),
        (Enumerated, &[10, 1, 1]),
        (RelativeOid, &[13, 2, 0x81, 0]),
    ] {
        let schema = Schema::primitive(kind);
        emit(schema, Input::Primitive(&wire[2..]), wire);
        let mut raw = [0; 2];
        let region = if wire.len() > 2 {
            let mut init = SecretRegionInitialization::begin(&mut raw[..wire.len() - 2]).unwrap();
            init.write(&wire[2..]).unwrap();
            Some(init.finish().unwrap())
        } else {
            None
        };
        let mut out = [0xaa; 5];
        for n in [wire.len() - 1, wire.len() + 1, wire.len()] {
            out.fill(0xaa);
            let input = region.as_ref().map_or(Private::Empty, Private::Primitive);
            let result =
                Destination::new(&mut out[..n])
                    .unwrap()
                    .encode::<8, 1>(schema, input, limits());
            if n == wire.len() {
                assert_eq!(result.unwrap().into_region().expose(), wire);
            } else {
                assert!(result.is_err());
                drop(result);
            }
            assert_eq!(out[..n], [0; 5][..n]);
            assert_eq!(out[n..], [0xaa; 5][n..]);
        }
        drop(region);
        assert_eq!(raw, [0; 2]);
    }
}
