//! Public content checks, without installing either wire codec.
use brynja_encoding_asn1::{
    __codec as iso2022, TagClass, TagError, high_tag_digit, identifier_parts, iri, number, text,
};

#[test]
fn jis_c6225_identifiers_and_parameter_boundaries() -> Result<(), &'static str> {
    use iso2022::GeneralStringProfile as Profile;
    let jis = Profile::STANDARD.with_jis_c6225_cex();
    let catalog = jis.with_japan_marc_cex();
    assert_eq!(catalog, Profile::STANDARD.with_japan_marc_cex());
    assert_eq!(jis, catalog.with_jis_c6225_cex());
    assert!(jis.cex(false, b"").is_err());
    // Each of the 20 parameterized identifiers has a positive witness;
    // bytes after a terminating digit (even more digits) are not operands.
    let operands: [&[u8]; 20] = [
        b"p", b"ar", b"abcq", b"q", b"r", b"q", b"bp", b"cy", b"abcp", b"g!w", b"v", b"hx", b"adq",
        b"ct", b"br", b"ebaq", b"!q", b"q", b"ar", b"r",
    ];
    let mut accepted = 0;
    for id in 0..=u8::MAX {
        let params = id
            .checked_sub(0x21)
            .and_then(|i| operands.get(usize::from(i)));
        let arg = params.copied().unwrap_or_default();
        let data = [&[id][..], arg, b"p\x1c"].concat();
        for plane in [false, true] {
            let defined = params.is_some() || (0x40..=0x5f).contains(&id);
            assert_eq!(
                jis.cex(plane, &data).ok(),
                defined.then_some(&b"p\x1c"[..]),
                "{id:x}"
            );
            assert!(Profile::STANDARD.cex(plane, &data).is_err());
            if defined && !plane {
                accepted += 1;
            }
        }
        for n in 0..arg.len() {
            assert!(
                jis.cex(false, &[&[id][..], arg.get(..n).ok_or("prefix")?].concat())
                    .is_err()
            );
        }
    }
    assert_eq!(accepted, 52);
    for b in 0..=u8::MAX {
        // PS takes one parameter, STF takes a list. A separator is
        // meaningful even if there is only one digit in that parameter.
        let input = [b'!', b, b'p'];
        let result = jis.cex(false, &input).ok();
        assert_eq!(
            result,
            match b {
                0x20..=0x29 => Some(&b""[..]),
                0x70..=0x79 => Some(&b"p"[..]),
                _ => None,
            }
        );
        assert_eq!(
            jis.cex(false, &[b'#', b, b'p']).is_ok(),
            matches!(b, 0x20..=0x29 | 0x60..=0x69 | 0x70..=0x79)
        );
    }
    Ok(())
}

#[test]
fn identifier_digits_are_shared_but_eoc_is_not_interpreted() {
    assert_eq!(identifier_parts(0), (TagClass::Universal, false, 0));
    assert_eq!(
        identifier_parts(0xbf),
        (TagClass::ContextSpecific, true, 31)
    );
    assert_eq!(high_tag_digit(0, 0x80), Err(TagError::NonMinimal));
    assert_eq!(high_tag_digit(0, 30), Err(TagError::NonMinimal));
    assert_eq!(high_tag_digit(0, 31), Ok(31));
    assert_eq!(high_tag_digit(1, 0), Ok(128));
    assert_eq!(high_tag_digit(u64::MAX, 1), Err(TagError::Overflow));
    let error: &dyn core::error::Error = &TagError::Overflow;
    assert_eq!(error.to_string(), "ASN.1 tag number exceeds u64");
}

#[test]
fn integer_and_oid_checks_have_distinct_numeric_widths() {
    assert!(!number::minimal_integer(&[]));
    for raw in 0..=u16::MAX {
        let signed = i16::from_be_bytes(raw.to_be_bytes());
        assert_eq!(
            number::minimal_integer(&raw.to_be_bytes()),
            i8::try_from(signed).is_err()
        );
    }
    let wide = [0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0];
    let max = [0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
    assert_eq!(
        number::decode_subidentifier_u64(&max, 0),
        Ok((u64::MAX, 10))
    );
    assert!(number::validate_groups_u64(&max).is_ok());
    assert!(number::validate_groups_unbounded(&max).is_ok());
    for bytes in [&wide[..], &[&[42][..], &wide].concat()] {
        assert!(number::validate_groups_unbounded(bytes).is_ok());
        assert!(number::validate_groups_u64(bytes).is_err());
    }
    assert!(number::decode_subidentifier_u64(&wide, 0).is_err());
    assert_eq!(
        number::decode_subidentifier_u64(&[42, 0x81, 1], 1),
        Ok((129, 3))
    );
    for bytes in [&[][..], &[0x80, 0], &[42, 0x81]] {
        assert!(number::validate_groups_unbounded(bytes).is_err());
        assert!(number::validate_groups_u64(bytes).is_err());
    }
    assert!(iri::validate(b"/1/39", true).is_ok());
    assert!(iri::validate(b"/1/40", true).is_err());
    assert!(iri::validate(b"1/40", false).is_ok());
}

#[test]
fn scalar_checks_do_not_replace_the_transfer_repertoire() {
    use text::CharacterStringKind::*;
    let newer = "🦀".as_bytes();
    assert!(text::scalars_only_legacy(Utf8, newer));
    assert!(!text::valid_transfer(Utf8, newer));
    assert!(!text::scalars_only_legacy(Bmp, &[0xd8, 0]));
    assert!(!text::scalars_only_legacy(Universal, &[0, 0x11, 0, 0]));
    assert!(text::valid_transfer(Ia5, &[0x0e]));
    for (kind, contents) in [(Utf8, &[0x0e][..]), (Ia5, b"\x1b(B")] {
        assert!(text::scalars_only_legacy(kind, contents));
        assert!(!text::valid_transfer(kind, contents));
    }
    assert!(text::valid_transfer(Numeric, b"1 2"));
    assert!(!text::valid_transfer(Numeric, b"1+2"));
}

#[test]
fn japanese_control_operands_require_both_agreements() {
    use iso2022::{G0, GeneralStringProfile, RegisteredKind, g0_designation};
    let ordinary = GeneralStringProfile::STANDARD;
    let agreed = ordinary.with_japan_marc_cex();
    assert!(matches!(
        g0_designation(RegisteredKind::GeneralString, b'&', b"@\x1b$B!!"),
        Ok((G0::IR_168, b"!!"))
    ));
    assert!(agreed.cex(true, &[]).is_err());
    let error: &dyn core::error::Error = &iso2022::RegisteredError::UnsupportedRepertoire;
    assert_eq!(error.to_string(), "unsupported character repertoire");
    for id in 0..=u8::MAX {
        let wire = [id, 1, 2];
        assert!(ordinary.cex(true, &wire).is_err());
        assert!(agreed.cex(false, &wire).is_err());
        let expected = (0x4e..=0x53).contains(&id).then_some(&[1, 2][..]);
        assert_eq!(agreed.cex(true, &wire).ok(), expected);
    }
}

#[test]
fn replay_allowance_is_shared_and_never_relaxes_a_tighter_ceiling() {
    assert_eq!(iso2022::replay_allowance(b"abc", b"x", 100), None);
    assert_eq!(
        iso2022::replay_allowance(b"\x1b%A", b"x", usize::MAX),
        Some(32)
    );
    assert_eq!(iso2022::replay_allowance(b"\x1b%A", b"x", 1), Some(1));
}
