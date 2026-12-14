//! CER §9.2 boundaries. Tags, data and lengths here are independent fixed fixtures.
use brynja_encoding_cer::{
    BasicType::*,
    CerLimits,
    CharacterStringKind::*,
    DecodeError as E, DecodeLimits, GeneralStringProfile, TagClass, VideotexStringProfile,
    schema::{Schema, Slot},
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

fn primitive(tag: u8, body: &[u8]) -> Vec<u8> {
    let [hi, lo] = u16::try_from(body.len()).unwrap_or_default().to_be_bytes();
    let mut out = match (hi, lo) {
        (0, 0..=127) => vec![tag, lo],
        (0, _) => vec![tag, 0x81, lo],
        _ => vec![tag, 0x82, hi, lo],
    };
    out.extend(body);
    out
}

fn wrap(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut wire = vec![tag | 0x20, 0x80];
    for part in parts {
        wire.extend_from_slice(part);
    }
    wire.extend([0, 0]);
    wire
}

fn segment(tag: u8, data: &[u8]) -> Vec<u8> {
    let parts: Vec<_> = data.chunks(1000).map(|p| primitive(4, p)).collect();
    wrap(tag, &parts.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

#[test]
fn string_thresholds_and_universal_octet_segments() -> Result<(), E> {
    for (tag, kind, unit) in [
        (4, OctetString, &b"0"[..]),
        (7, ObjectDescriptor, b"0"),
        (12, CharacterString(Utf8), b"0"),
        (18, CharacterString(Numeric), b"0"),
        (19, CharacterString(Printable), b"0"),
        (20, TeletexString, b"0"),
        (21, VideotexString, b"0"),
        (22, CharacterString(Ia5), b"0"),
        (25, GraphicString, b"0"),
        (26, CharacterString(Visible), b"0"),
        (27, GeneralString, b"0"),
        (28, CharacterString(Universal), b"\0\0\0A"),
        (30, CharacterString(Bmp), b"\0A"),
    ] {
        for n in [
            0usize, 1, 998, 999, 1000, 1001, 1002, 1004, 1999, 2000, 2001,
        ] {
            let mut data = unit.repeat(n.div_ceil(unit.len()));
            data.truncate(n);
            for (constructed, wire) in [(false, primitive(tag, &data)), (true, segment(tag, &data))]
            {
                let mut scratch = vec![0; if constructed { n } else { 0 }];
                let v = kind.decode_exact::<8>(&wire, LIMITS, &mut scratch);
                let valid = constructed == (n > 1000) && n.is_multiple_of(unit.len());
                assert_eq!(
                    v.is_ok(),
                    valid,
                    "{kind:?} n={n}, constructed={constructed}"
                );
                if let Ok(value) = v {
                    assert_eq!(value.payload(), data);
                    assert_eq!(value.encoded(), wire);
                    assert!(!value.uses_agreement());
                    let mut stage = vec![0x55; wire.len()];
                    let input = brynja_encoding_cer::schema::Input::Primitive(&data);
                    assert_eq!(kind.encoded_len::<8>(input, LIMITS), Ok(wire.len()));
                    let written = kind.prepare::<8>(input, LIMITS, &mut stage, &mut scratch);
                    assert_eq!(written.map(|v| v.encoded()), Ok(wire.as_slice()));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn long_generalized_time_fragments_but_numeric_types_do_not() -> Result<(), E> {
    for n in [999_usize, 1000, 1001, 2000] {
        let mut stamp = b"20241231010203.".to_vec();
        stamp.resize(n.saturating_sub(1), b'1');
        stamp.push(b'Z');
        for (constructed, wire) in [(false, primitive(24, &stamp)), (true, segment(24, &stamp))] {
            let mut scratch = vec![0; n];
            let decoded = GeneralizedTime.decode_exact::<8>(&wire, LIMITS, &mut scratch);
            assert_eq!(decoded.is_ok(), constructed == (n > 1000));
            if let Ok(value) = decoded {
                assert_eq!(value.payload(), stamp);
            }
        }
        let bytes = vec![1; n];
        for (tag, kind) in [(2, Integer), (6, ObjectIdentifier), (13, RelativeOid)] {
            let wire = primitive(tag, &bytes);
            assert_eq!(
                kind.decode_exact::<8>(&wire, LIMITS, &mut [])?.payload(),
                bytes
            );
            assert!(
                kind.decode_exact::<8>(&segment(tag, &bytes), LIMITS, &mut vec![0; n])
                    .is_err()
            );
        }
    }
    Ok(())
}

#[test]
fn bit_string_includes_unused_octet_at_each_boundary() -> Result<(), E> {
    for logical in [1usize, 2, 999, 1000, 1001, 1999, 2000, 2001] {
        let data = vec![0x80; logical.saturating_sub(1)];
        let single = primitive(3, &[&[0][..], &data].concat());
        let parts: Vec<_> = data
            .chunks(999)
            .map(|p| primitive(3, &[&[0][..], p].concat()))
            .collect();
        let multi = wrap(3, &parts.iter().map(Vec::as_slice).collect::<Vec<_>>());
        for (constructed, wire) in [(false, single), (true, multi)] {
            let mut scratch = vec![0; data.len()];
            let result = BitString.decode_exact::<8>(&wire, LIMITS, &mut scratch);
            assert_eq!(result.is_ok(), constructed == (logical > 1000), "{logical}");
            if let Ok(v) = result {
                let bits = v.bits().ok_or(E::Tag)?;
                assert_eq!(bits.bytes(), data);
                assert_eq!(bits.unused(), 0);
                assert_eq!(bits.len_bits()?, data.len().saturating_mul(8));
            }
        }
    }
    Ok(())
}

#[test]
fn all_final_padding_and_named_bit_shortening() -> Result<(), E> {
    for count in 0..=8 {
        for last in 0..=u8::MAX {
            let wire = [3, 2, count, last];
            let ok = count < 8 && u16::from(last).is_multiple_of(1u16 << count);
            let result = BitString.decode_exact::<8>(&wire, LIMITS, &mut []);
            assert_eq!(result.is_ok(), ok);
            let mut slots = [Slot::EMPTY];
            let named = Schema::named_bits(8).decode_exact::<8>(&wire, LIMITS, &mut slots, &mut []);
            assert_eq!(
                named.is_ok(),
                ok && last != 0 && last.trailing_zeros() == u32::from(count)
            );
        }
    }
    for wire in [&[3, 0][..], &[3, 1, 1], &[3, 1, 8]] {
        assert_eq!(
            BitString.decode_exact::<8>(wire, LIMITS, &mut []).err(),
            Some(E::Contents)
        );
    }
    let mut slot = [Slot::EMPTY];
    Schema::named_bits(0).decode_exact::<8>(&[3, 1, 0], LIMITS, &mut slot, &mut [])?;
    assert_eq!(
        Schema::named_bits(1)
            .decode_exact::<8>(&[3, 2, 6, 0xc0], LIMITS, &mut slot, &mut [])
            .err(),
        Some(E::Constraint)
    );
    Ok(())
}

#[test]
fn malformed_segments_do_not_start_assembly() {
    let full = primitive(4, &[1; 1000]);
    let small = primitive(4, &[1]);
    let mut first = vec![0; 1000];
    let bit = primitive(3, &first);
    if let Some(b) = first.first_mut() {
        *b = 1;
    }
    let partial = primitive(3, &first);
    for (kind, wire) in [
        (OctetString, wrap(4, &[])),
        (OctetString, wrap(4, &[&full])),
        (OctetString, wrap(4, &[&full, &[4, 0]])),
        (OctetString, wrap(4, &[&full, &small, &small])),
        (OctetString, wrap(4, &[&small, &full])),
        (OctetString, wrap(4, &[&full, &wrap(4, &[&small])])),
        (OctetString, wrap(4, &[&full, &primitive(4, &[1; 1001])])),
        (OctetString, wrap(4, &[&full, &[0x84, 1, 1]])),
        (
            CharacterString(Utf8),
            wrap(12, &[&primitive(12, &[b'a'; 1000]), &small]),
        ),
        (BitString, wrap(3, &[&partial, &[3, 2, 0, 1]])),
        (BitString, wrap(3, &[&bit, &[3, 2, 1, 1]])),
        (BitString, wrap(3, &[&bit, &[3, 2, 8, 0]])),
        (BitString, wrap(3, &[&bit, &bit, &[3, 1, 0]])),
        (BitString, wrap(3, &[&bit, &small])),
        (BitString, wrap(3, &[&bit, &[3, 0]])),
    ] {
        let mut scratch = [0x55; 4096];
        assert!(kind.decode_exact::<8>(&wire, LIMITS, &mut scratch).is_err());
        assert_eq!(scratch, [0x55; 4096]);
    }
}

#[test]
fn implicit_bits_and_text_keep_base_fragment_tags() -> Result<(), E> {
    let s = Schema::named_bits(7993).implicit(TagClass::ContextSpecific, 3)?;
    let wire = wrap(0x83, &[&primitive(3, &[0; 1000]), &[3, 2, 7, 0x80]]);
    let mut slots = [Slot::EMPTY];
    let mut scratch = [0; 1000];
    let doc = s.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut scratch)?;
    let bits = doc
        .node(0)
        .and_then(|n| n.value())
        .and_then(|v| v.bits())
        .ok_or(E::Tag)?;
    assert_eq!(bits.len_bits()?, 7993);
    assert_eq!(
        (bits.get(7991), bits.get(7992), bits.get(7993)),
        (Some(false), Some(true), None)
    );
    let not_shortest = wrap(0x83, &[&primitive(3, &[0; 1000]), &[3, 2, 6, 0x80]]);
    assert_eq!(
        s.decode_exact::<8>(&not_shortest, LIMITS, &mut slots, &mut scratch)
            .err(),
        Some(E::Contents)
    );
    let s = Schema::basic(CharacterString(Utf8)).implicit(TagClass::Private, 9)?;
    let data = [&[b'A'; 999][..], "日".as_bytes()].concat();
    let wire = segment(0xc9, &data);
    let mut buf = [0; 1002];
    let doc = s.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut buf)?;
    assert_eq!(
        doc.node(0).and_then(|n| n.value()).ok_or(E::Tag)?.payload(),
        data
    );
    let invalid = segment(0xc9, &[&[b'A'; 999][..], b"\xe6\x97X"].concat());
    assert_eq!(
        s.decode_exact::<8>(&invalid, LIMITS, &mut slots, &mut buf)
            .err(),
        Some(E::Contents)
    );
    Ok(())
}

#[test]
fn complete_repertoire_is_checked_after_the_split() -> Result<(), E> {
    for (kind, tag, bad) in [
        (CharacterString(Numeric), 18, &b"X"[..]),
        (CharacterString(Printable), 19, b"@"),
        (CharacterString(Ia5), 22, b"\x80"),
        (CharacterString(Visible), 26, b"\x1f"),
        (CharacterString(Utf8), 12, b"\xc0\x80"),
        (CharacterString(Bmp), 30, b"\xd8\0"),
        (CharacterString(Universal), 28, b"\0\x11\0\0"),
    ] {
        assert_eq!(
            kind.decode_exact::<8>(&primitive(tag, bad), LIMITS, &mut [])
                .err(),
            Some(E::Contents)
        );
    }
    let body = [&[b'A'; 999][..], b"\x1b$B!!"].concat();
    let mut scratch = [0; 1024];
    let wire = segment(27, &body);
    let v = GeneralString.decode_exact::<8>(&wire, LIMITS, &mut scratch)?;
    assert_eq!(v.payload(), body);
    for bad in [
        &b"\x1b(BA"[..],
        b"\x1b$B",
        b"\x1b)B\x0eA",
        b"\x1b-A",
        b"\x1b-A\x1b~\xa1\x1b~\xa1",
    ] {
        assert!(
            GeneralString
                .decode_exact::<8>(&primitive(27, bad), LIMITS, &mut [])
                .is_err()
        );
    }
    GeneralString.decode_exact::<8>(&primitive(27, b"\x1b-A\x1b~\xa1"), LIMITS, &mut [])?;
    Ok(())
}

#[test]
fn japanese_agreement_is_explicit_across_fragment_boundaries() -> Result<(), E> {
    let s = Schema::general_string(GeneralStringProfile::STANDARD.with_japan_marc_cex());
    for last in 0..=u8::MAX {
        let body = [&[b'A'; 989][..], b"\x1b&@\x1b$B!!\x1b!F\x1c", &[last]].concat();
        let wire = segment(27, &body);
        let mut buf = [0; 1024];
        let mut slot = [Slot::EMPTY];
        assert!(
            GeneralString
                .decode_exact::<8>(&wire, LIMITS, &mut buf)
                .is_err()
        );
        let res = s.decode_exact::<8>(&wire, LIMITS, &mut slot, &mut buf);
        assert_eq!(res.is_ok(), (b'N'..=b'S').contains(&last));
        if let Ok(doc) = res {
            let mut stage = vec![0; wire.len()];
            let mut slots = [Slot::EMPTY];
            let mut scratch = [0; 1024];
            use brynja_encoding_cer::schema::{Input, Workspace};
            let prepared = s.prepare::<8>(
                Input::Primitive(&body),
                LIMITS,
                &mut stage,
                Workspace {
                    slots: &mut slots,
                    scratch: &mut scratch,
                    order: &mut [],
                },
            );
            assert_eq!(prepared.map(|v| v.encoded()), Ok(wire.as_slice()));
            assert!(
                doc.node(0)
                    .and_then(|n| n.value())
                    .ok_or(E::Tag)?
                    .uses_agreement()
            );
        }
    }
    Ok(())
}

#[test]
fn videotex_reserves_replay_once_per_value() -> Result<(), E> {
    let body = [&[b'A'; 999][..], b"\x1b%A\x1b.z\x19!\x1b%@"].concat();
    let wire = segment(21, &body);
    let read = |budget, limits| -> Result<bool, E> {
        let mut buf = [0; 1024];
        let mut slot = [Slot::EMPTY];
        let p = VideotexStringProfile::new(budget).with_definitions(b"\x80!A\x85");
        let doc =
            Schema::videotex_string(p).decode_exact::<8>(&wire, limits, &mut slot, &mut buf)?;
        Ok(doc
            .node(0)
            .and_then(|n| n.value())
            .ok_or(E::Tag)?
            .uses_agreement())
    };
    assert!(read(5, LIMITS)?);
    assert_eq!(read(4, LIMITS), Err(E::Work));
    let work = body.len().saturating_mul(2).saturating_add(6);
    assert!(read(5, DecodeLimits { work, ..LIMITS })?);
    assert_eq!(
        read(
            5,
            DecodeLimits {
                work: work.saturating_sub(1),
                ..LIMITS
            }
        ),
        Err(E::Work)
    );
    Ok(())
}
