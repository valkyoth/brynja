use super::*;
use crate::{DerLimitBuildError, ObjectIdentifier};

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
fn profile_provenance_survives_planning_but_not_wire_encoding() -> Result<(), &'static str> {
    let l = limits().map_err(|_| "limits")?;
    let standard = GeneralStringProfile::STANDARD;
    let wire = b"\x1b\x01A";
    let ordinary = BasicType::GeneralString
        .decode_exact::<1>(wire, l)
        .map_err(|_| "ordinary")?;
    assert!(!ordinary.uses_agreement());
    assert!(ordinary == standard.from_contents(b"A", 1).map_err(|_| "standard")?);
    for profile in [
        standard.with_private_iso6429(),
        standard.with_japan_marc_cex(),
        GeneralStringProfile::for_ir134(1, 1).ok_or("display")?,
    ] {
        let value = profile.decode_exact::<1>(wire, l).map_err(|_| "profile")?;
        assert!(value.uses_agreement());
        assert!(value != ordinary);
        assert!(value == profile.from_contents(b"A", 1).map_err(|_| "contents")?);
        let plan = value.plan::<1>(l).map_err(|_| "plan")?;
        assert!(plan.uses_agreement());
        let mut out = [0; 3];
        plan.write_exact(&mut out).map_err(|_| "write")?;
        assert_eq!(&out, wire);
    }
    let plain = VideotexStringProfile::new(0);
    assert!(
        !plain
            .from_contents(b"A", 1)
            .map_err(|_| "ordinary")?
            .uses_agreement()
    );
    for profile in [
        plain.with_definitions(b"\x80!X\x85"),
        plain.with_presentation_sequences(),
        plain.with_reentry(VideotexReentry::Fresh),
        plain.with_reentry(VideotexReentry::Retain),
    ] {
        let value = profile.from_contents(b"A", 1).map_err(|_| "videotex")?;
        assert!(value.uses_agreement());
        assert!(value.plan::<1>(l).map_err(|_| "plan")?.uses_agreement());
    }
    Ok(())
}

#[test]
fn x690_literal_answers_both_directions() -> Result<(), &'static str> {
    use BasicType::*;
    let l = limits().map_err(|_| "limits")?;
    // Independent wire literals: notably OID 2.999.3 starts with 1079 in base 128.
    for (kind, contents, wire) in [
        (Boolean, &[0xff][..], &[1, 1, 0xff][..]),
        (Boolean, &[0], &[1, 1, 0]),
        (Integer, &[0x00, 0x80], &[2, 2, 0, 0x80]),
        (Integer, &[0xff, 0x7f], &[2, 2, 0xff, 0x7f]),
        (Enumerated, &[0x80], &[10, 1, 0x80]),
        (Null, &[], &[5, 0]),
        (BitString, &[3, 0xa0], &[3, 2, 3, 0xa0]),
        (BitString, &[0], &[3, 1, 0]),
        (OctetString, &[], &[4, 0]),
        (OctetString, &[0, 0], &[4, 2, 0, 0]),
        (ObjectIdentifier, &[0x88, 0x37, 3], &[6, 3, 0x88, 0x37, 3]),
        (RelativeOid, &[0, 0x81, 0], &[13, 3, 0, 0x81, 0]),
    ] {
        let value = kind.decode_exact::<1>(wire, l).map_err(|_| "decode")?;
        assert!(!value.uses_agreement());
        assert_eq!((value.kind(), value.contents()), (kind, contents));
        let plan = kind
            .from_contents(contents, 62)
            .map_err(|_| "contents")?
            .plan::<1>(l)
            .map_err(|_| "measure")?;
        assert_eq!(plan.encoded_len(), wire.len());
        let mut scratch = [0xa5; 16];
        let out = scratch.get_mut(..wire.len()).ok_or("size")?;
        plan.write_exact(out).map_err(|_| "write")?;
        assert_eq!(out, wire);
        for n in [wire.len().saturating_sub(1), wire.len().saturating_add(1)] {
            let mut sentinel = [0xa5; 16];
            assert!(
                plan.write_exact(sentinel.get_mut(..n).ok_or("capacity")?)
                    .is_err()
            );
            assert_eq!(sentinel, [0xa5; 16]);
        }
    }
    Ok(())
}

#[test]
fn strict_type_form_and_canonical_contents() -> Result<(), &'static str> {
    use BasicType::*;
    let l = limits().map_err(|_| "limits")?;
    let kinds = [
        Boolean,
        Integer,
        BitString,
        OctetString,
        Null,
        ObjectIdentifier,
        Enumerated,
        RelativeOid,
    ];
    for kind in kinds {
        for other in kinds {
            if other != kind {
                let tag = u8::try_from(other.tag()).map_err(|_| "tag")?;
                assert_eq!(
                    kind.decode_exact::<1>(&[tag, 0], l).err(),
                    Some(BasicError::Value(Asn1Error::UnexpectedTag))
                );
            }
        }
        let tag = u8::try_from(kind.tag()).map_err(|_| "tag")?;
        assert_eq!(
            kind.decode_exact::<1>(&[tag | 0x20, 0], l).err(),
            Some(BasicError::Value(Asn1Error::InvalidEncodingForm))
        );
        assert_eq!(
            kind.decode_exact::<1>(&[tag | 0x80, 0], l).err(),
            Some(BasicError::Value(Asn1Error::NonUniversalTag))
        );
    }
    use Asn1Error::{InvalidBitString, InvalidBoolean, InvalidInteger, InvalidObjectIdentifier};
    use BasicError::Value;
    for (kind, wire, expected) in [
        (Boolean, &[1, 1, 1][..], Value(InvalidBoolean)),
        (Integer, &[2, 2, 0, 1], Value(InvalidInteger)),
        (Enumerated, &[10, 0], Value(InvalidInteger)),
        (Enumerated, &[10, 2, 0xff, 0x80], Value(InvalidInteger)),
        (Null, &[5, 1, 0], BasicError::InvalidNull),
        (BitString, &[3, 2, 1, 1], Value(InvalidBitString)),
        (BitString, &[3, 1, 1], Value(InvalidBitString)),
        (RelativeOid, &[13, 0], Value(InvalidObjectIdentifier)),
        (
            RelativeOid,
            &[13, 2, 0, 0x81],
            Value(InvalidObjectIdentifier),
        ),
        (
            ObjectIdentifier,
            &[6, 2, 0x80, 0],
            Value(InvalidObjectIdentifier),
        ),
        (
            OctetString,
            &[4, 0x81, 0x01, 0],
            BasicError::Framing(DerError::NonMinimalLength),
        ),
    ] {
        assert_eq!(kind.decode_exact::<1>(wire, l).err(), Some(expected));
    }
    assert_eq!(
        Null.decode_exact::<1>(&[5, 0, 5, 0], l).err(),
        Some(BasicError::TrailingData)
    );
    assert_eq!(
        Null.decode_exact::<1>(&[], l).err(),
        Some(BasicError::MissingValue)
    );
    Ok(())
}

#[test]
fn wide_values_and_explicit_integer_normalization() -> Result<(), &'static str> {
    let l = limits().map_err(|_| "limits")?;
    let oid = [
        6, 11, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0,
    ]; // 2^70
    let wide = BasicType::ObjectIdentifier
        .decode_exact::<1>(&oid, l)
        .map_err(|_| "wide OID")?;
    let mut out = [0; 13];
    wide.plan::<1>(l)
        .map_err(|_| "plan")?
        .write_exact(&mut out)
        .map_err(|_| "write")?;
    assert_eq!(out, oid);
    let mut reader = Reader::<1>::new(&oid, l).map_err(|_| "reader")?;
    let Some(DerEvent::Primitive(element)) = reader.next_event().map_err(|_| "element")? else {
        return Err("primitive");
    };
    assert_eq!(
        ObjectIdentifier::decode(element).err(),
        Some(Asn1Error::InvalidObjectIdentifier)
    );
    let signed = [0, 0, 0, 0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    assert!(
        BasicType::Integer
            .from_contents(&signed, signed.len())
            .is_err()
    );
    assert!(BasicValue::normalize_integer(&signed, signed.len().saturating_sub(1)).is_err());
    assert_eq!(
        BasicValue::normalize_integer(&signed, signed.len())
            .map_err(|_| "sign")?
            .contents(),
        signed.get(2..).ok_or("suffix")?
    );
    assert_eq!(
        BasicValue::normalize_integer(&[0xff, 0xff, 0x7f], 3)
            .map_err(|_| "negative")?
            .contents(),
        &[0xff, 0x7f]
    );
    assert!(BasicValue::normalize_integer(&[], 0).is_err());
    Ok(())
}

#[test]
fn all_two_octet_integer_and_oid_contents() -> Result<(), &'static str> {
    for n in i16::MIN..=i16::MAX {
        let bytes = n.to_be_bytes();
        let [first, last] = bytes;
        let short = i8::try_from(n).is_ok();
        for kind in [BasicType::Integer, BasicType::Enumerated] {
            assert_eq!(kind.from_contents(&bytes, 2).is_ok(), !short);
        }
        let normalized = BasicValue::normalize_integer(&bytes, 2).map_err(|_| "normalize")?;
        assert_eq!(
            normalized.contents(),
            if short {
                core::slice::from_ref(&last)
            } else {
                &bytes
            }
        );
        // Either two one-byte groups or one minimal, terminated two-byte group.
        for kind in [BasicType::ObjectIdentifier, BasicType::RelativeOid] {
            assert_eq!(
                kind.from_contents(&bytes, 2).is_ok(),
                first != 128 && last < 128
            );
        }
    }
    Ok(())
}

#[test]
fn unsigned_magnitudes_preserve_value_and_workspace_on_error() -> Result<(), &'static str> {
    let l = limits().map_err(|_| "limits")?;
    for (magnitude, canonical) in [
        (&[0][..], &[0][..]),
        (&[0, 0, 0], &[0]),
        (&[0, 0x7f], &[0x7f]),
        (&[0x80], &[0, 0x80]),
        (&[0, 0, 0xff], &[0, 0xff]),
        (&[0xc3, 0x11, 0x22], &[0, 0xc3, 0x11, 0x22]),
        (
            &[0xff; 9],
            &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ] {
        let mut stage = [0xa5; 12];
        let value =
            BasicValue::unsigned_integer(magnitude, 12, &mut stage).map_err(|_| "unsigned")?;
        assert_eq!(
            (value.kind(), value.contents()),
            (BasicType::Integer, canonical)
        );
        let plan = value.plan::<1>(l).map_err(|_| "plan")?;
        let mut out = [0xa5; 12];
        let wire = out.get_mut(..plan.encoded_len()).ok_or("size")?;
        plan.write_exact(wire).map_err(|_| "write")?;
        assert_eq!(wire.first(), Some(&2));
        assert_eq!(wire.get(1).copied().map(usize::from), Some(canonical.len()));
        assert_eq!(wire.get(2..), Some(canonical));
        assert!(
            stage
                .get(canonical.len()..)
                .ok_or("suffix")?
                .iter()
                .all(|&b| b == 0xa5)
        );
    }
    for (input, ceiling, capacity, error) in [
        (&[][..], 0, 2, BasicError::Value(Asn1Error::InvalidInteger)),
        (&[0, 0, 1], 2, 2, BasicError::ContentsLimit),
        (&[0x80], 1, 2, BasicError::ContentsLimit),
        (&[0x80], 2, 1, BasicError::WorkspaceTooSmall),
        (&[0], 1, 0, BasicError::WorkspaceTooSmall),
    ] {
        let mut sentinel = [0xa5; 2];
        assert_eq!(
            BasicValue::unsigned_integer(
                input,
                ceiling,
                sentinel.get_mut(..capacity).ok_or("capacity")?
            )
            .err(),
            Some(error)
        );
        assert_eq!(sentinel, [0xa5; 2]);
    }
    assert_eq!(
        BasicValue::normalize_integer(&[0x80], 1)
            .map_err(|_| "signed")?
            .contents(),
        &[0x80]
    );
    assert_eq!(
        BasicValue::normalize_integer(&[0], 0).err(),
        Some(BasicError::ContentsLimit)
    );
    assert_eq!(
        BasicType::OctetString.from_contents(&[1], 0).err(),
        Some(BasicError::ContentsLimit)
    );
    Ok(())
}

#[test]
fn oid_profiles_agree_until_packed_group_exceeds_u64() -> Result<(), &'static str> {
    let l = limits().map_err(|_| "limits")?;
    for (wire, broad, bounded) in [
        (&[6, 1, 0][..], true, true),
        (&[6, 3, 0x88, 0x37, 3], true, true),
        // A subsequent group equal to u64::MAX and then one equal to u64::MAX + 1.
        (
            &[
                6, 11, 42, 0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
            ],
            true,
            true,
        ),
        (
            &[
                6, 11, 42, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0,
            ],
            true,
            false,
        ),
        (&[6, 2, 0x80, 0], false, false),
        (&[6, 1, 0x81], false, false),
    ] {
        let wide = BasicType::ObjectIdentifier.decode_exact::<1>(wire, l);
        let mut reader = Reader::<1>::new(wire, l).map_err(|_| "reader")?;
        let Some(DerEvent::Primitive(element)) = reader.next_event().map_err(|_| "frame")? else {
            return Err("primitive");
        };
        let numeric = ObjectIdentifier::decode(element);
        assert_eq!((wide.is_ok(), numeric.is_ok()), (broad, bounded));
        if let (Ok(w), Ok(n)) = (wide, numeric) {
            assert_eq!(w.contents(), n.as_bytes());
        }
    }
    Ok(())
}
