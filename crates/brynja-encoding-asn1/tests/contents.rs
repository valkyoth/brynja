//! Public content checks, without installing either wire codec.
use brynja_encoding_asn1::{
    TagClass, TagError, high_tag_digit, identifier_parts, iri, iso2022, number, text,
};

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
    assert!(number::validate_groups(&wide).is_ok());
    assert!(number::decode_subidentifier(&wide, 0).is_err());
    assert_eq!(
        number::decode_subidentifier(&[42, 0x81, 1], 1),
        Ok((129, 3))
    );
    for bytes in [&[][..], &[0x80, 0], &[42, 0x81]] {
        assert!(number::validate_groups(bytes).is_err());
    }
    assert!(iri::validate(b"/1/39", true).is_ok());
    assert!(iri::validate(b"/1/40", true).is_err());
    assert!(iri::validate(b"1/40", false).is_ok());
}

#[test]
fn scalar_checks_do_not_replace_the_transfer_repertoire() {
    use text::CharacterStringKind::*;
    let newer = "🦀".as_bytes();
    assert!(text::valid_scalars(Utf8, newer));
    assert!(!text::valid_transfer(Utf8, newer));
    assert!(!text::valid_scalars(Bmp, &[0xd8, 0]));
    assert!(!text::valid_scalars(Universal, &[0, 0x11, 0, 0]));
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
