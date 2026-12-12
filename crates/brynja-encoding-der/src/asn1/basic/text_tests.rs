use super::{BasicError, BasicType, CharacterStringKind};
use crate::{Asn1Error, DerLimitBuildError, DerLimits};

fn limits() -> Result<DerLimits, DerLimitBuildError> {
    DerLimits::builder()
        .input_bytes(64)?
        .depth(1)?
        .nodes(1)?
        .children(1)?
        .identifier_octets(1)?
        .length_octets(2)?
        .value_bytes(62)?
        .work(64)?
        .build()
}

#[test]
fn text_and_time_pairs_match_literal_encodings() -> Result<(), &'static str> {
    use BasicType::{CharacterString as Text, GeneralizedTime, UtcTime};
    use CharacterStringKind::*;
    let l = limits().map_err(|_| "limits")?;
    for (kind, contents, wire) in [
        (Text(Utf8), "é".as_bytes(), &b"\x0c\x02\xc3\xa9"[..]),
        (Text(Numeric), b"1 0", b"\x12\x031 0"),
        (Text(Printable), b"A+?", b"\x13\x03A+?"),
        (Text(Ia5), b"\0\x7f", b"\x16\x02\0\x7f"),
        (Text(Visible), b" ~", b"\x1a\x02 ~"),
        (
            Text(Universal),
            b"\0\x01\xd1\x1e",
            b"\x1c\x04\0\x01\xd1\x1e",
        ),
        (Text(Bmp), b"\x20\xac", b"\x1e\x02\x20\xac"),
        (UtcTime, b"000229235959Z", b"\x17\x0d000229235959Z"),
        (
            GeneralizedTime,
            b"20000229235959.001Z",
            b"\x18\x1320000229235959.001Z",
        ),
    ] {
        let value = kind
            .from_contents(contents, contents.len())
            .map_err(|_| "contents")?;
        let decoded = kind.decode_exact::<1>(wire, l).map_err(|_| "decode")?;
        assert_eq!((decoded.kind(), decoded.contents()), (kind, contents));
        let plan = value.plan::<1>(l).map_err(|_| "plan")?;
        assert_eq!(plan.encoded_len(), wire.len());
        let mut out = [0xa5; 64];
        assert!(plan.write_exact(&mut out).is_err());
        assert!(
            plan.write_exact(out.get_mut(..wire.len() - 1).ok_or("short")?)
                .is_err()
        );
        assert_eq!(out, [0xa5; 64]);
        let dest = out.get_mut(..wire.len()).ok_or("destination")?;
        plan.write_exact(dest).map_err(|_| "commit")?;
        assert_eq!(dest, wire);
        assert_eq!(
            kind.from_contents(contents, contents.len() - 1).err(),
            Some(BasicError::ContentsLimit)
        );
        let mut wrong = [0; 64];
        let frame = wrong.get_mut(..wire.len()).ok_or("length")?;
        frame.copy_from_slice(wire);
        *frame.first_mut().ok_or("tag")? |= 0x80;
        assert_eq!(
            kind.decode_exact::<1>(frame, l).err(),
            Some(BasicError::Value(Asn1Error::NonUniversalTag))
        );
    }
    Ok(())
}

#[test]
fn generalized_utc_leap_slot_does_not_change_utc_time_or_pki() -> Result<(), &'static str> {
    use crate::{CanonicalValue, DerEvent, Reader};
    use BasicType::{GeneralizedTime, UtcTime};
    let l = limits().map_err(|_| "limits")?;
    for (wire, accepted) in [
        (&b"\x18\x0f20161231235960Z"[..], true),
        (b"\x18\x1220150630235960.25Z", true),
        // Calendar and placement, not a table of historical insertions.
        (b"\x18\x0f20000229235960Z", true),
        (b"\x18\x0f19000228235960Z", true),
        (b"\x18\x0f20000228235960Z", false),
        (b"\x18\x0f20160631235960Z", false),
        (b"\x18\x0f20161231225960Z", false),
        (b"\x18\x0f20161231235860Z", false),
        (b"\x18\x0f20161231235961Z", false),
        (b"\x18\x1120161231235960.0Z", false),
        (b"\x18\x1120161231235960,5Z", false),
        (b"\x18\x0f20161231240000Z", false),
        (b"\x17\x0d161231235960Z", false),
    ] {
        let mut reader = Reader::<1>::new(wire, l).map_err(|_| "reader")?;
        let Some(DerEvent::Primitive(element)) = reader.next_event().map_err(|_| "frame")? else {
            return Err("primitive");
        };
        assert_eq!(element.encoded(), wire);
        assert_eq!(
            CanonicalValue::decode_primitive(element).err(),
            Some(Asn1Error::InvalidTime)
        );
        let kind = if element.tag().number() == 23 {
            UtcTime
        } else {
            GeneralizedTime
        };
        let contents = element.contents();
        let read = kind.decode_exact::<1>(wire, l);
        let written = kind.from_contents(contents, contents.len());
        if !accepted {
            for result in [read, written] {
                assert_eq!(
                    result.err(),
                    Some(BasicError::Value(Asn1Error::InvalidTime))
                );
            }
            continue;
        }
        for result in [read, written] {
            let plan = result
                .map_err(|_| "value")?
                .plan::<1>(l)
                .map_err(|_| "plan")?;
            let mut out = [0x55; 32];
            assert!(plan.write_exact(&mut out).is_err());
            assert_eq!(out, [0x55; 32]);
            let exact = out.get_mut(..wire.len()).ok_or("size")?;
            plan.write_exact(exact).map_err(|_| "commit")?;
            assert_eq!(exact, wire);
        }
    }
    Ok(())
}

#[test]
fn all_seven_repertoires_match_the_pinned_character_sets() {
    use BasicType::CharacterString as Text;
    use CharacterStringKind::*;
    for n in 0..=u8::MAX {
        for (kind, allowed) in [
            (Numeric, b" 0123456789".contains(&n)),
            (
                Printable,
                b" '()+,-./0123456789:=?ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                    .contains(&n),
            ),
            (Visible, (32..=126).contains(&n)),
            (Ia5, n <= 127),
        ] {
            assert_eq!(
                Text(kind).from_contents(&[n], 1).is_ok(),
                allowed,
                "{kind:?} {n}"
            );
        }
    }

    // Independent DerivedAge-4.0.0, minus surrogates, permanent noncharacters
    // and the four disallowed shift controls (ISO 10646 §15; X.690 §8.23.9).
    let mut count = 0u32;
    let mut signature = 0xcbf29ce484222325u64;
    for n in 0..=0x10ffffu32 {
        let accepted = Text(Universal).from_contents(&n.to_be_bytes(), 4).is_ok();
        let utf8 = char::from_u32(n).is_some_and(|c| {
            let mut buf = [0; 4];
            Text(Utf8)
                .from_contents(c.encode_utf8(&mut buf).as_bytes(), 4)
                .is_ok()
        });
        assert_eq!(utf8, accepted, "{n:x}");
        if let Ok(word) = u16::try_from(n) {
            assert_eq!(
                Text(Bmp).from_contents(&word.to_be_bytes(), 2).is_ok(),
                accepted,
                "{n:x}"
            );
        }
        if accepted {
            count += 1;
            signature = (signature ^ u64::from(n)).wrapping_mul(0x100000001b3);
        }
        if n == 0xffff {
            assert_eq!((count, signature), (57125, 0xe1dd5618259176a3));
        }
    }
    assert_eq!((count, signature), (233911, 0xc8310952e1115ce2));
}

#[test]
fn text_controls_do_not_switch_charsets_or_treat_data_as_signatures() -> Result<(), &'static str> {
    use BasicType::CharacterString as Text;
    use CharacterStringKind::*;
    let l = limits().map_err(|_| "limits")?;
    for (kind, wire, allowed) in [
        (Ia5, &b"\x16\x04\x00\x1b\x7f\n"[..], true),
        (Ia5, b"\x16\x03\x1b(B", false),
        (Utf8, b"\x0c\x03\x1b%@", false),
        (Utf8, b"\x0c\x04\x1b$)A", false),
        (Utf8, b"\x0c\x02\x1bM", false),
        (Utf8, b"\x0c\x04\xc2\x9b m", false),
        (Utf8, b"\x0c\x04\xf0\x9f\x98\x80", false),
        (Utf8, b"\x0c\x06\xef\xbb\xbf\t\n\r", true),
        (Bmp, b"\x1e\x06\xfe\xff\0A\0B", true),
        (Bmp, b"\x1e\x06\x01\x1b\0(\0B", true),
        (Bmp, b"\x1e\x06\0\x1b\0(\0B", false),
        (Bmp, b"\x1e\x06\0\x1b\0 \0A", false),
        (Bmp, b"\x1e\x04\0\x1b\0N", false),
        (Bmp, b"\x1e\x04\0\x1b\0n", false),
        (Bmp, b"\x1e\x04\0A\0\x0f", false),
        (Bmp, b"\x1e\x08\0\x9b\x003\x001\0m", true),
        (Bmp, b"\x1e\x0c\0\x9b\x001\0;\x002\0 \0m", false),
        (Universal, b"\x1c\x04\0\x10\xff\xff", false),
        (Universal, b"\x1c\x04\0\x01\xf6\0", false),
        (Universal, b"\x1c\x08\0\0\0\x1b\0\0\0|", false),
        (Universal, b"\x1c\x0c\0\0\0\x9b\0\0\0 \0\0\0m", false),
        (Universal, b"\x1c\x04\0\0\xfe\xff", true),
        (Universal, b"\x1c\x04\0\0\xff\xfe", false),
    ] {
        let bytes = wire.get(2..).ok_or("body")?;
        assert_eq!(wire.get(1).copied().map(usize::from), Some(bytes.len()));
        for result in [
            Text(kind).decode_exact::<1>(wire, l),
            Text(kind).from_contents(bytes, bytes.len()),
        ] {
            assert_eq!(result.is_ok(), allowed, "{kind:?} {bytes:?}");
            if let Ok(value) = result {
                let mut buf = [0; 64];
                let out = buf.get_mut(..wire.len()).ok_or("output")?;
                value
                    .plan::<1>(l)
                    .map_err(|_| "plan")?
                    .write_exact(out)
                    .map_err(|_| "commit")?;
                assert_eq!(out, wire);
            } else {
                assert_eq!(
                    result.err(),
                    Some(BasicError::Value(Asn1Error::InvalidCharacterString))
                );
            }
        }
    }
    Ok(())
}

#[test]
fn malformed_text_and_times_are_never_repaired() -> Result<(), &'static str> {
    use BasicType::{CharacterString as Text, GeneralizedTime, UtcTime};
    use CharacterStringKind::*;
    let l = limits().map_err(|_| "limits")?;
    for (kind, contents) in [
        (Text(Utf8), &b"\xc0\x80"[..]),
        (Text(Numeric), b"-1"),
        (Text(Printable), b"@"),
        (Text(Ia5), b"\x80"),
        (Text(Visible), b"\x1f"),
        (Text(Universal), b"\0\x11\0\0"),
        (Text(Universal), b"\0\0\0"),
        (Text(Bmp), b"\xd8\0"),
        (Text(Bmp), b"\0"),
        (UtcTime, b"010229235959Z"),
        (UtcTime, b"000229235960Z"),
        (UtcTime, b"000229235959+0000"),
        (GeneralizedTime, b"19000229000000Z"),
        (GeneralizedTime, b"20000229000000.10Z"),
        (GeneralizedTime, b"20000229000000,1Z"),
    ] {
        let err = Some(BasicError::Value(match kind {
            Text(_) => Asn1Error::InvalidCharacterString,
            _ => Asn1Error::InvalidTime,
        }));
        assert_eq!(kind.from_contents(contents, contents.len()).err(), err);
        let mut wire = [0; 64];
        let [tag, length, rest @ ..] = &mut wire[..] else {
            return Err("header");
        };
        *tag = u8::try_from(kind.tag()).map_err(|_| "tag")?;
        *length = u8::try_from(contents.len()).map_err(|_| "length")?;
        rest.get_mut(..contents.len())
            .ok_or("capacity")?
            .copy_from_slice(contents);
        assert_eq!(
            kind.decode_exact::<1>(wire.get(..2 + contents.len()).ok_or("wire")?, l)
                .err(),
            err
        );
    }
    Ok(())
}
