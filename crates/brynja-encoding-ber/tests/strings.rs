//! Composite strings have one logical alphabet and bit boundary.
use brynja_encoding_ber::{
    BasicType::{self, *},
    BerLimits, CharacterStringKind as Text, DecodeError as Error, DecodeLimits,
    GeneralStringProfile, VideotexStringProfile,
    schema::{Schema, Slot},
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

#[test]
fn bit_string_segments_align_recursively_and_ignore_padding() -> Result<(), Error> {
    for unused in 0..=7 {
        for byte in 0..=u8::MAX {
            let primitive = [3, 3, unused, 0xab, byte];
            let chunks = [0x23, 0x80, 3, 2, 0, 0xab, 0x23, 4, 3, 2, unused, byte, 0, 0];
            for wire in [&primitive[..], &chunks[..]] {
                let mut scratch = [0; 2];
                let v = BitString.decode_exact::<8>(wire, LIMITS, &mut scratch)?;
                let bits = v.bits().ok_or(Error::Contents)?;
                assert_eq!(v.encoded(), wire);
                assert_eq!(bits.bytes(), [0xab, byte]);
                let n = 16usize.saturating_sub(usize::from(unused));
                assert_eq!(bits.len_bits()?, n);
                assert_eq!(bits.unused(), unused);
                for i in 0..n {
                    let bit = u16::from_be_bytes([0xab, byte]) & (0x8000 >> i) != 0;
                    assert_eq!(bits.get(i), Some(bit));
                }
                assert_eq!(bits.get(n), None);
                assert_eq!(bits.get(usize::MAX), None);
            }
        }
    }
    for wire in [&[3, 1, 0][..], &[0x23, 0], &[0x23, 0x80, 3, 1, 0, 0, 0]] {
        let v = BitString.decode_exact::<8>(wire, LIMITS, &mut [])?;
        assert_eq!(v.bits().ok_or(Error::Schema)?.len_bits()?, 0);
    }
    for wire in [
        &[3, 0][..],
        &[3, 1, 1],
        &[3, 2, 8, 0],
        &[3, 2, 255, 1],
        &[0x23, 2, 4, 0],
        &[0x23, 6, 3, 2, 1, 0, 0x23, 0],
        &[0x23, 9, 0x23, 4, 3, 2, 1, 0, 3, 1, 0],
        &[0x23, 6, 3, 2, 7, 0, 3, 0],
        &[0x23, 4, 0x83, 2, 1, 0],
    ] {
        assert!(
            BitString
                .decode_exact::<8>(wire, LIMITS, &mut [0; 16])
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn named_bits_accept_trailing_zeros_but_not_unknown_positions() -> Result<(), Error> {
    for wire in [
        &[3, 2, 6, 0xbf][..],
        &[3, 3, 0, 0x80, 0],
        &[0x23, 7, 3, 2, 0, 0x80, 3, 1, 0],
    ] {
        let mut slots = [Slot::EMPTY];
        let mut scratch = [0; 2];
        let doc =
            Schema::named_bits(1).decode_exact::<8>(wire, LIMITS, &mut slots, &mut scratch)?;
        let bits = doc
            .node(0)
            .and_then(|n| n.value()?.bits())
            .ok_or(Error::Contents)?;
        assert_eq!(bits.named().len_bits()?, 1);
        assert_eq!(bits.named().get(0), Some(true));
    }
    let fail = Schema::named_bits(1)
        .decode_exact::<8>(&[3, 2, 6, 0xc0], LIMITS, &mut [Slot::EMPTY], &mut [])
        .err();
    assert_eq!(fail, Some(Error::Constraint));
    Schema::named_bits(0).decode_exact::<8>(
        &[3, 3, 7, 0, 127],
        LIMITS,
        &mut [Slot::EMPTY],
        &mut [],
    )?;
    Ok(())
}

#[test]
fn nested_octets_keep_payload_and_original_terminators() -> Result<(), Error> {
    let wire = b"\x24\x80\x04\x00\x24\x80\x04\x82\0\x02\0\0\x04\x01x\0\0\0\0";
    let mut scratch = [0xaa; 4];
    let v = OctetString.decode_exact::<8>(wire, LIMITS, &mut scratch)?;
    assert_eq!(v.encoded(), wire);
    assert_eq!(v.payload(), b"\0\0x");
    assert_eq!(scratch, [0, 0, b'x', 0xaa]);
    assert_eq!(
        OctetString
            .decode_exact::<8>(wire, LIMITS, &mut [0; 2])
            .err(),
        Some(Error::Workspace)
    );
    let tight = DecodeLimits {
        value_bytes: 2,
        ..LIMITS
    };
    assert_eq!(
        OctetString
            .decode_exact::<8>(wire, tight, &mut scratch)
            .err(),
        Some(Error::ValueLimit)
    );
    for wrong in [
        &[0x24, 2, 5, 0][..],
        &[0x24, 2, 0x84, 0],
        &[0x24, 4, 0x24, 2, 0x23, 0],
    ] {
        assert_eq!(
            OctetString
                .decode_exact::<8>(wrong, LIMITS, &mut scratch)
                .err(),
            Some(Error::Fragment)
        );
    }
    Ok(())
}

fn joined(kind: BasicType, bytes: &[u8]) -> Vec<u8> {
    let mut wire = vec![0x20 | u8::try_from(kind.tag()).unwrap_or_default(), 0x80];
    for &byte in bytes {
        wire.extend([0x24, 3, 4, 1, byte]);
    }
    wire.extend([0, 0]);
    wire
}

fn fragments(kind: BasicType, bytes: &[u8], good: bool) -> Result<(), Error> {
    let mut primitive = vec![
        u8::try_from(kind.tag()).map_err(|_| Error::Range)?,
        u8::try_from(bytes.len()).map_err(|_| Error::Range)?,
    ];
    primitive.extend(bytes);
    for wire in [primitive, joined(kind, bytes)] {
        let mut scratch = [0; 256];
        let result = kind.decode_exact::<8>(&wire, LIMITS, &mut scratch);
        assert_eq!(
            result.is_ok(),
            good,
            "{kind:?}, {bytes:?}: {:?}",
            result.err()
        );
        if let Ok(v) = result {
            assert_eq!(v.payload(), bytes);
            assert_eq!(v.encoded(), wire);
            assert!(!v.uses_agreement());
        }
    }
    Ok(())
}

#[test]
fn every_restricted_repertoire_joins_octets_before_validation() -> Result<(), Error> {
    for (kind, yes, no) in [
        (CharacterString(Text::Numeric), &b" 01234"[..], &b"12+"[..]),
        (CharacterString(Text::Printable), b"User + (2)", b"User@"),
        (CharacterString(Text::Visible), b" ~", b"1\x7f"),
        (CharacterString(Text::Ia5), b"\0z", b"\x80"),
        (CharacterString(Text::Utf8), "é水".as_bytes(), b"\xc0\x80"),
        (CharacterString(Text::Bmp), b"\0A\x30\x42", b"\xd8\0"),
        (
            CharacterString(Text::Universal),
            b"\0\x01\0\0",
            b"\0\x11\0\0",
        ),
        (TeletexString, b"\x1b(uABC", b"\x1b(vB"),
        (VideotexString, b"\x1b(d@", b"\x1b(d!"),
        (GraphicString, b"\x1b$B!!", b"\x1b$B!"),
        (GeneralString, b"\x1b(B\x1b(BXY", b"\x1b("),
        (ObjectDescriptor, b"\x1b(Bhi", b"\0"),
    ] {
        fragments(kind, yes, true)?;
        fragments(kind, no, false)?;
        fragments(kind, b"", true)?;
        let n = u8::try_from(kind.tag()).map_err(|_| Error::Range)?;
        // Restricted character string fragments are OCTET STRINGs,
        // never a nested instance of the outer tag.
        assert_eq!(
            kind.decode_exact::<8>(&[n | 32, 2, n, 0], LIMITS, &mut [])
                .err(),
            Some(Error::Fragment)
        );
    }
    fragments(CharacterString(Text::Bmp), b"\0", false)?;
    fragments(CharacterString(Text::Universal), b"\0\0\0", false)?;
    fragments(CharacterString(Text::Utf8), b"\xf0\x90", false)
}

#[test]
fn useful_types_can_split_across_any_octet() -> Result<(), Error> {
    fragments(UtcTime, b"8201020700-0500", true)?;
    fragments(UtcTime, b"8201020700-0", false)?;
    fragments(GeneralizedTime, b"1985110621,140-02", true)?;
    fragments(GeneralizedTime, b"20240229000000,0+01", true)?;
    fragments(GeneralizedTime, b"20240229240000,0+01", false)?;
    fragments(GeneralizedTime, b"2024022924Z", false)?;
    fragments(GeneralizedTime, b"1985110621.", false)?;
    fragments(ObjectDescriptor, b"Item \x1b$B!!", true)?;
    fragments(ObjectDescriptor, b"Item \x1b$B!", false)
}

#[test]
fn noncanonical_designations_locks_and_single_shifts() -> Result<(), Error> {
    for bytes in [
        &b"\x1b(B\x1b(B"[..],
        b"\x1b)BABC\x0eYZ\x0f",
        b"\x1b*B\x1bnX\x1bnY",
        b"\x1b+B\x1boX\x0fZ",
        b"\x1b-A\x1b~\xa1",
        b"\x1b.A\x1b}\xa2",
        b"\x1b/A\x1b|\xa3",
        b"\x1b$)B\x1b~\xa1\xa1",
        b"\x1b$*B\x1bn!!",
        b"\x1b&@\x1b$+B\x1bo!!",
        b"\x1b!@\x1b!@",
        b"\x1b*B\x1b\"C\x8eX",
        b"\x1b+B\x1b\"C\x8fX",
    ] {
        fragments(GeneralString, bytes, true)?;
    }
    for bytes in [
        &b"\x1b"[..],
        b"\x1b*B\x1bo",
        b"\x1b~",
        b"\x1b$)B\x1b~\xa1!",
        b"\x1b$)B\x1b~\xa1",
        b"\x1b$)B\x0e!\xa1",
        b"\x1b\"C\x8eA",
        b"\x1b*B\x1b\"C\x8e",
        b"\x1b$+B\x1b|\xa0\xa0",
        b"\x1b!!",
        b"\x1b A",
        b"\x1b$(B!!",
    ] {
        fragments(GeneralString, bytes, false)?;
    }
    fragments(GraphicString, b"\x1b!@", false)?;
    fragments(TeletexString, b"\x1b!E\x1b\"H\x1b*B\x19A", true)?;
    fragments(TeletexString, b"\x1b!@", false)?;
    fragments(VideotexString, b"\x1b!@\x1b\"A", true)?;
    fragments(VideotexString, b"\x1b(B", false)
}

#[test]
fn japan_marc_is_explicit_and_limited_to_six_selectors() -> Result<(), Error> {
    let schema = Schema::general_string(GeneralStringProfile::STANDARD.with_japan_marc_cex());
    for last in 0..=u8::MAX {
        let bytes = [&b"\x1b&@\x1b$B!!\x1b!F\x1c"[..], &[last]].concat();
        let wire = joined(GeneralString, &bytes);
        let mut scratch = [0; 32];
        assert_eq!(
            GeneralString
                .decode_exact::<8>(&wire, LIMITS, &mut scratch)
                .err(),
            Some(Error::Repertoire)
        );
        let mut slots = [Slot::EMPTY];
        let result = schema.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut scratch);
        assert_eq!(result.is_ok(), (b'N'..=b'S').contains(&last));
        if let Ok(doc) = result {
            let value = doc.node(0).and_then(|n| n.value()).ok_or(Error::Schema)?;
            assert!(value.uses_agreement());
            assert_eq!(value.payload(), bytes);
        }
    }
    for bytes in [&b"\x1b!F\x1cN"[..], b"\x1b&@\x1b$B!!\x1b!F\x1c"] {
        let wire = joined(GeneralString, bytes);
        assert!(
            schema
                .decode_exact::<8>(&wire, LIMITS, &mut [Slot::EMPTY], &mut [0; 32])
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn videotex_replay_is_bounded_across_fragment_boundaries() -> Result<(), Error> {
    let bytes = b"\x1b%A\x1b.z\x19!\x1b%@";
    let wire = joined(VideotexString, bytes);
    let mut scratch = [0; 32];
    assert!(
        VideotexString
            .decode_exact::<8>(&wire, LIMITS, &mut scratch)
            .is_err()
    );
    let check = |budget| {
        let profile = VideotexStringProfile::new(budget).with_definitions(b"\x80!A\x85");
        let mut slots = [Slot::EMPTY];
        let mut joined = [0; 32];
        let doc = Schema::videotex_string(profile).decode_exact::<8>(
            &wire,
            LIMITS,
            &mut slots,
            &mut joined,
        )?;
        let value = doc.node(0).and_then(|n| n.value()).ok_or(Error::Schema)?;
        assert!(value.uses_agreement());
        assert_eq!(value.payload(), bytes);
        Ok(())
    };
    check(5)?;
    assert_eq!(check(4), Err(Error::Work));
    let mut slots = [Slot::EMPTY];
    let standard = Schema::videotex_string(VideotexStringProfile::new(0));
    let doc = standard.decode_exact::<8>(b"\x15\x01X", LIMITS, &mut slots, &mut [])?;
    assert!(
        !doc.node(0)
            .and_then(|n| n.value())
            .ok_or(Error::Schema)?
            .uses_agreement()
    );
    Ok(())
}

fn agreed(prefix: &[u8], body: &[u8]) -> Result<(), Error> {
    let schema = Schema::basic(GeneralString).with_announcers(prefix)?;
    let wire = joined(GeneralString, body);
    let mut scratch = [0; 96];
    let mut slots = [Slot::EMPTY];
    let doc = schema.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut scratch)?;
    let v = doc.node(0).and_then(|n| n.value()).ok_or(Error::Schema)?;
    assert_eq!(v.payload(), body);
    assert_eq!(v.encoded(), wire);
    assert!(v.uses_agreement());
    Ok(())
}

#[test]
fn announcers_require_an_exact_caller_agreement() -> Result<(), Error> {
    let general = Schema::basic(GeneralString);
    for f in 0..=u8::MAX {
        let prefix = [0x1b, b' ', f];
        let supported = matches!(f,65..=73|75|80|82..=87|90..=92);
        assert_eq!(general.with_announcers(&prefix).is_ok(), supported);
    }
    for bad in [
        &b""[..],
        b"\x1b ",
        b"\x1b!K",
        b"\x1b A\x1b R",
        b"\x1b F\x1b G",
        b"\x1b H\x1b I",
    ] {
        assert!(general.with_announcers(bad).is_err());
    }
    let eight = b"\x1b K";
    for kind in [
        Integer,
        CharacterString(Text::Ia5),
        CharacterString(Text::Utf8),
        CharacterString(Text::Bmp),
    ] {
        assert!(Schema::basic(kind).with_announcers(eight).is_err());
    }
    assert!(
        general
            .with_announcers(eight)?
            .with_announcers(eight)
            .is_err()
    );
    fragments(GeneralString, b"\x1b K123", false)?;
    agreed(eight, b"\x1b K123")?;
    assert_eq!(agreed(eight, b"\x1b I123"), Err(Error::Constraint));
    assert_eq!(agreed(eight, b"123"), Err(Error::Constraint));
    assert!(agreed(eight, b"\x1b KX\x1b KY").is_err());
    agreed(b"\x1b C", b"\x1b C\x1b)B\xa1")?;
    assert!(agreed(b"\x1b C", b"\x1b C\x1b)B\x0eA").is_err());
    assert!(agreed(b"\x1b H", b"\x1b H\x1b-A").is_err());
    agreed(b"\x1b B", b"\x1b B\x1b)B\x0eA")?;
    for (prefix, body, valid) in [
        (&b"\x1b Z"[..], &b"\x1b*B\x1b\"C\x8eX"[..], true),
        (b"\x1b Z", b"\x1b+B\x1b\"C\x8fX", false),
        (b"\x1b [", b"\x1b+B\x1b\"C\x8fX", true),
        (b"\x1b [", b"\x1b*B\x1b\"C\x8eX", false),
        (b"\x1b P", b"\x1b*B\x1bnX", false),
        (b"\x1b T", b"\x1b*B\x1bnX", true),
        (b"\x1b T", b"\x1b*B\x1b}\xd8", false),
        (b"\x1b U", b"\x1b*B\x1b}\xd8", true),
        (b"\x1b A", b"\x1b*B\x1b\"C\x8eX", false),
        (b"\x1b A", b"\x1b+B", false),
        (b"\x1b P\x1b R", b"\x1b)B\x0eA\x0fZ", true),
        (b"\x1b R", b"\x1b)B\x0eA\x0fZ", false),
        (b"\x1b S", b"\x1b-A\x1b~\xa1", true),
        (b"\x1b V", b"\x1b+B\x1boX", true),
        (b"\x1b W", b"\x1b/A\x1b|\xa3", true),
    ] {
        assert_eq!(
            agreed(prefix, &[prefix, body].concat()).is_ok(),
            valid,
            "{prefix:?} {body:?}"
        );
    }
    Ok(())
}

#[test]
fn c1_and_single_shift_forms_stay_consistent() -> Result<(), Error> {
    for kind in [TeletexString, VideotexString] {
        fragments(kind, b"\x1bK\x1bL", true)?;
        fragments(kind, b"\x8b\x8c", true)?;
        fragments(kind, b"\x8b\x1bL", false)?;
        fragments(kind, b"\x1bK\x8c", false)?;
    }
    fragments(VideotexString, b"\x1bK\x1b%A\x8b\x1b%@\x1bL", true)?;
    fragments(GeneralString, b"\x1b\"C\x1b]text\x1b\\", true)?;
    fragments(GeneralString, b"\x1b\"C\x1b]text\x9c", false)?;
    fragments(GeneralString, b"\x1b*B\x1b\"C\x1bNX\x1bN\xd9", false)?;
    fragments(GeneralString, b"\x1b*B\x1b\"C\x1bN\xd8\x1bN\xd9", true)?;
    agreed(b"\x1b F", b"\x1b F\x1b\"C\x1b[0m")?;
    assert!(agreed(b"\x1b F", b"\x1b F\x1b\"C\x9b0m").is_err());
    assert!(agreed(b"\x1b G", b"\x1b G\x1b\"C\x1b[0m").is_err());
    agreed(b"\x1b \\", b"\x1b \\\x1b*B\x1b\"C\x8e\xd8")?;
    assert!(agreed(b"\x1b \\", b"\x1b \\\x1b*B\x1b\"C\x8eX").is_err());
    let wire = b"\x1b\x07\x1b\"C\x1b[0m";
    assert_eq!(
        GeneralString
            .decode_exact::<8>(wire, LIMITS, &mut [0; 5])
            .err(),
        Some(Error::Workspace)
    );
    let mut scratch = [0; 6];
    let value = GeneralString.decode_exact::<8>(wire, LIMITS, &mut scratch)?;
    assert_eq!(value.payload(), b"\x1b\"C\x1b[0m");
    assert_eq!(value.encoded(), wire);
    Ok(())
}
