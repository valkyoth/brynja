use crate::BasicType::{
    GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString,
};

#[test]
fn all_latin_letter_and_spacing_accent_pairs() {
    // Independent per-letter masks (bit zero = grave). Checked against
    // iconv's T.61 service encoding with the documented T.61 exceptions.
    let uppercase = [
        0x22bfu16, 0, 0x4446, 0x4000, 0x60d7, 0, 0x0464, 4, 0x20df, 4, 0x0400, 0x4402, 0, 0x440a,
        0x109f, 0, 0, 0x4402, 0x4406, 0x4400, 0x32bf, 0, 4, 0, 0x0086, 0x4042,
    ];
    for kind in [
        TeletexString,
        ObjectDescriptor,
        GraphicString,
        GeneralString,
        VideotexString,
    ] {
        let supported = kind != VideotexString;
        for mark in (0x41..=0x48).chain([0x4a, 0x4b, 0x4d, 0x4e, 0x4f]) {
            let space = [27, b'(', b'v', mark, b' '];
            assert_eq!(kind.from_contents(&space, space.len()).is_ok(), supported);
            let high_mark = mark + 0x80;
            let broad = matches!(kind, GraphicString | ObjectDescriptor | GeneralString);
            let ir142 = [27, b'-', b'J', 27, b'~', high_mark, b' '];
            let ir90 = [27, b'(', b'l', mark, b' '];
            for wire in [&ir142[..], &ir90] {
                assert_eq!(kind.from_contents(wire, wire.len()).is_ok(), broad);
            }
            let space = [27, b'-', b'R', 27, b'~', high_mark, b' '];
            assert_eq!(
                kind.from_contents(&space, space.len()).is_ok(),
                supported && !matches!(high_mark, 0xc1 | 0xc3 | 0xc4)
            );
            for (upper, mask) in (b'A'..=b'Z').zip(uppercase) {
                let lower_mask = match upper {
                    b'G' => 0x0066,
                    b'I' => 0x209f,
                    _ => mask,
                };
                for (base, bits) in [(upper, mask), (upper.to_ascii_lowercase(), lower_mask)] {
                    // IR 142 supplements IR 2. Initial IR 6 has the same basic Latin letters.
                    let default = [27, b'-', b'J', 27, b'~', high_mark, base];
                    let ir2 = [27, b'-', b'J', 27, b'~', high_mark, 27, b'(', b'@', base];
                    let ir90_base = [27, b'(', b'l', mark, 27, b'(', b'@', base];
                    let ir90_ascii = [27, b'(', b'l', mark, 27, b'(', b'B', base];
                    let ir70 = [27, b'(', b'b', mark, 27, b'(', b'@', base];
                    let ir99 = [27, b'(', b't', mark, 27, b'(', b'u', base];
                    for pair in [&default[..], &ir2, &ir90_base, &ir90_ascii, &ir70, &ir99] {
                        assert_eq!(
                            kind.from_contents(pair, pair.len()).is_ok(),
                            broad && bits & (1 << (mark - 0x41)) != 0
                        );
                    }
                    // IR 156 takes its letter from IR 6, not IR 102. Teletex
                    // starts in IR 102 and must select IR 6 to use the letter.
                    let explicit = [27, b'-', b'R', 27, b'~', high_mark, 27, b'(', b'B', base];
                    let implicit = [27, b'-', b'R', 27, b'~', high_mark, base];
                    let input: &[u8] = if kind == TeletexString {
                        &explicit
                    } else {
                        &implicit
                    };
                    assert_eq!(
                        kind.from_contents(input, input.len()).is_ok(),
                        supported && bits & (1 << (mark - 0x41)) != 0
                    );
                    for designator in *b"uB" {
                        // IR 128 Table 18 Latin combinations; IR 102 and IR 6
                        // have the same letter cells, but different tag scopes.
                        let input = [27, b'(', b'|', mark, 27, b'(', designator, base];
                        assert_eq!(
                            kind.from_contents(&input, input.len()).is_ok(),
                            kind != TeletexString
                                && (designator != b'B' || kind != VideotexString)
                                && bits & (1 << (mark - 0x41)) != 0
                        );
                        let input = [27, b'(', b'v', mark, 27, b'(', designator, base];
                        assert_eq!(
                            kind.from_contents(&input, input.len()).is_ok(),
                            supported && bits & (1 << (mark - 0x41)) != 0,
                            "{kind:?} {mark:x} {designator:x} {base:x}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn ir90_prefixes_cannot_be_dropped_or_reinterpreted_in_another_set() {
    for good in [
        &b"\x1b(lL "[..],
        b"\x1b(lL\x60",
        b"\x1b(lLB\x1b(@g",
        b"\x1b(lLN ",
    ] {
        assert!(
            GraphicString.from_contents(good, good.len()).is_ok(),
            "{good:?}"
        );
    }
    for bad in [
        &b"\x1b(lLL "[..],
        b"\x1b(lLB",
        b"\x1b(lLB\x1b(@!",
        b"\x1b(lB\x1b(Oe",
        b"\x1b(lL\x1b(!@A",
        b"\x1b(lL\x0da",
        b"\x1b-J\x1b~\xcc\x1b(l\x60",
        b"\x1b-J\x1b~\xd5\x1b(lL\xd5",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
    for hole in [0x40, 0x49] {
        let body = [27, b'(', b'l', hole, b' '];
        assert_eq!(
            GeneralString.from_contents(&body, body.len()).err(),
            Some(super::INVALID)
        );
    }
    for mark in [0x41, 0x43, 0x44] {
        let body = [27, b'(', b'l', mark, b' '];
        assert!(GeneralString.from_contents(&body, body.len()).is_ok());
    }
}

#[test]
fn ir142_accent_requires_its_base_across_invocations() {
    let shifted = b"\x1b-J\x0eB\x0fe";
    assert!(GeneralString.from_contents(shifted, shifted.len()).is_ok());
    for bad in [
        &b"\x1b-J\x1b~\xc2"[..],
        b"\x1b-J\x1b~\xc2\x0de",
        b"\x1b-J\x1b~\xc2\xc2e",
        b"\x1b-J\x1b~\xc2\x1b(!@A",
        b"\x1b-J\x0eBe",
        b"\x1b-J\x1b~\xc2!",
    ] {
        assert!(GeneralString.from_contents(bad, bad.len()).is_err());
    }
    for mark in [0xc1, 0xc3, 0xc4] {
        let spacing = [27, b'-', b'J', 27, b'~', mark, b' '];
        assert!(GeneralString.from_contents(&spacing, spacing.len()).is_ok());
    }
}

#[test]
fn spacing_forms_follow_the_designated_edition_and_overlay_repertoire() {
    for mark in *b"ACD" {
        for bytes in [
            &[27, b'(', b'b', mark, 32][..],
            &[27, b'(', b'l', b'L', mark, 32],
            &[27, b'(', b'v', b'L', mark, 32],
            &[27, b'-', b'J', 27, b'~', 0xcc, mark | 0x80, 32],
            &[27, b'-', b'J', 14, mark, 15, 32],
        ] {
            assert!(
                GeneralString
                    .from_contents(bytes, bytes.len())
                    .is_ok_and(|v| v.contents() == bytes)
            );
            assert!(bytes.split_last().is_some_and(|(_, short)| {
                GeneralString.from_contents(short, short.len()).is_err()
            }));
        }
        let later = [27, b'-', b'R', 27, b'~', mark | 0x80, 32];
        assert_eq!(
            GeneralString.from_contents(&later, later.len()).err(),
            Some(super::INVALID)
        );
    }
    for selector in *b"t|" {
        for mark in *b"@IL" {
            let spacing = [27, b'(', selector, mark, 32];
            assert!(GeneralString.from_contents(&spacing, spacing.len()).is_ok());
            // X3.110 §7.1: presentation over a non-SPACE base does not
            // add a character to the graphic repertoire.
            for base in b'!'..=b'~' {
                let overlay = [27, b'(', selector, mark, 27, b'(', b'B', base];
                assert_eq!(
                    GeneralString.from_contents(&overlay, overlay.len()).err(),
                    Some(super::BasicError::UnsupportedRepertoire)
                );
            }
        }
    }
}

#[test]
fn ir156_pending_mark_cannot_be_dropped_or_completed_in_the_wrong_set() {
    for bad in [
        &b"\x1b-R\x1b~\xc2"[..],
        b"\x1b-R\x1b~\xa1\xc2",
        b"\x1b-R\x1b~\xc2\xa1",
        b"\x1b-R\x1b~\xc2\xc2e",
        b"\x1b-R\x1b~\xc2\x1b(uA",
        b"\x1b-R\x1b~\xc2\x1b(!@A",
        b"\x1b-R\x1b~\xc2\x1b-L\xff",
        b"\x1b-R\x1b~\xc2\x0de",
        b"\x1b-R\x1b~\xc2\x7fe",
        b"\x1b-R\x1b~\xa1\xc4 ",
        b"\x1b-L\x1b~\xff\x1b-R\xc2",
        b"\x1b-R\x1b~\xcc ",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
    let default_teletex = b"\x1b-R\x1b~\xc2e";
    assert!(
        TeletexString
            .from_contents(default_teletex, default_teletex.len())
            .is_err()
    );
    for good in [
        &b"\x1b-R\x1b~\xc2g"[..],
        b"\x1b-R\x1b~\xa1\xc2g\xff",
        b"\x1b-L\x1b~\xff\x1b-R\xc2g",
        b"\x1b-R\x1b~\xc2 \xc5 ",
    ] {
        assert!(GraphicString.from_contents(good, good.len()).is_ok());
    }
}

#[test]
fn greek_primary_accent_pairs_follow_t61_figure_e2() {
    // Column-by-column from the figure: these are letter positions in IR 150.
    for kind in [
        TeletexString,
        GeneralString,
        GraphicString,
        ObjectDescriptor,
        VideotexString,
    ] {
        for mark in 0x40..=0x4f {
            for byte in 0x21..=0x7e {
                let acute = matches!(
                    byte,
                    0x41 | 0x45
                        | 0x47
                        | 0x49
                        | 0x4f
                        | 0x55
                        | 0x59
                        | 0x61
                        | 0x65
                        | 0x67
                        | 0x69
                        | 0x6f
                        | 0x75
                        | 0x79
                );
                let diaeresis = matches!(byte, 0x49 | 0x55 | 0x69 | 0x75);
                let revised = [27, b'(', b'b', mark, 27, b'(', b'!', b'@', byte];
                assert_eq!(
                    kind.from_contents(&revised, revised.len()).is_ok(),
                    matches!(kind, GraphicString | GeneralString | ObjectDescriptor)
                        && ((mark == 0x40 && matches!(byte, 0x69 | 0x75))
                            || (mark == 0x42 && acute)
                            || (mark == 0x48 && diaeresis))
                );
                if matches!(mark, 0x40 | 0x49 | 0x4c) {
                    continue;
                }
                let wire = [27, b'(', b'v', mark, 27, b'(', b'!', b'@', byte];
                assert_eq!(
                    kind.from_contents(&wire, wire.len()).is_ok(),
                    kind != VideotexString
                        && ((mark == 0x42 && acute) || (mark == 0x48 && diaeresis))
                );
            }
        }
    }
    assert!(TeletexString.from_contents(b"\x1b(vLB\x1b(!@i", 10).is_ok());
    assert!(TeletexString.from_contents(b"\x1b(v@\x1b(!@i", 9).is_err());
}

#[test]
fn underline_and_accent_require_a_complete_graphic() {
    for input in [
        &b"\x1b(vL "[..],
        b"\x1b(vL!",
        b"\x1b(vLB ",
        b"\x1b(vL\x8b\x8c\x1b(uA",
        b"\x1b(vL\x8bB\x1b(ue",
        b"\x1b(vB\x1b(ue\x0d",
        b"\x1b(vB B ",
    ] {
        assert!(
            TeletexString.from_contents(input, input.len()).is_ok(),
            "{input:?}"
        );
    }
    for input in [
        &b"\x1b(vL"[..],
        b"\x1b(vL\x8b",
        b"\x1b(vLB",
        b"\x1b(vLL ",
        b"\x1b(vLB\x1b(u",
        b"\x1b(vBL ",
        b"\x1b(vBB ",
        b"\x1b(vB!",
        b"\x1b(vBg",
        b"\x1b(vB\x1b(u!",
        b"\x1b(vB\x8b\x1b(ue",
        b"\x1b(vB\x7f ",
        b"\x1b(vL\x7f ",
        b"\x1b(vB\x1b(u ",
    ] {
        assert!(
            TeletexString.from_contents(input, input.len()).is_err(),
            "{input:?}"
        );
    }
}
