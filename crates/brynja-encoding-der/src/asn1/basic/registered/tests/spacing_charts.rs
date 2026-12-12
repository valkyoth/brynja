use super::{GeneralString, GraphicString, KINDS, ObjectDescriptor};

// Independent column masks from the registration charts, columns 2–7;
// column 2 row 0 (SPACE) and column 7 row 15 (DELETE) are not graphic cells.
type Chart = (u8, u8, u32, [u16; 6]);
const FULL: [u16; 6] = [0xfffe, 0xffff, 0xffff, 0xffff, 0xffff, 0x7fff];
const OCR: [Chart; 7] = [
    (b'm', 0x5d, 59, [0xfffc, 0xffff, 0xfffe, 0x37ff, 0, 0x1000]),
    (
        b'n',
        0x5c,
        92,
        [0xfffe, 0xffff, 0xffff, 0xffff, 0xfffe, 0x3fff],
    ),
    (b'o', 0x25, 4, [0x00b8, 0, 0, 0, 0, 0]),
    (b'p', 0x7c, 64, [0xfffe, 0xffff, 0xffff, 0xffff, 0, 0x1000]),
    (b'q', 0x25, 1, [0x0020, 0, 0, 0, 0, 0]),
    (b'r', 0x31, 51, [0x004c, 0xffff, 0xffff, 0xffff, 0, 0]),
    (b's', 0x3d, 14, [0, 0x3fff, 0, 0, 0, 0]),
];

// ISO-IR 49, 50 and 51, charts 3.149, 3.154 and 3.159.
const INIS: [Chart; 3] = [
    (
        b'W',
        0x7c,
        81,
        [0xffb0, 0x7fff, 0xfffe, 0x2fff, 0xfffe, 0x17ff],
    ),
    (b']', 0x3a, 38, [0, 0x7c00, 0, 0xc000, 0xffff, 0x7fff]),
    (
        b'^',
        0x40,
        82,
        [0xd000, 0xffff, 0xffff, 0xffff, 0xffff, 0x7fff],
    ),
];

#[test]
fn cyrillic_charts_preserve_assignments_and_designation_identity() {
    // IR 37, 54 (amended sheets), 146 and 147. The same 5/12
    // position in the last two charts is capital DJE and GJE respectively.
    let cyrillic = [
        (b'N', 0x5f, 94, FULL),
        (b'Q', 0x5f, 42, [0, 0, 0x7fff, 0xa80f, 0xffff, 0x000f]),
        (b'{', 0x5c, 94, FULL),
        (b'}', 0x5c, 94, FULL),
    ];
    check_cells(&cyrillic);
    check_transitions(&cyrillic);
}

#[test]
fn nats_primary_and_additional_charts_keep_separate_designations() {
    // Both additional charts occupy the same 14 cells, but e.g. 5/11
    // denotes capital AE in 8-2 and capital A umlaut in 9-2.
    const ADDITIONAL: [u16; 6] = [0, 0, 0x0032, 0x1821, 0x0032, 0x1821];
    let nats = [
        (b'C', 0x40, 94, FULL),
        (b'D', 0x5b, 14, ADDITIONAL),
        (b'E', 0x60, 94, FULL),
        (b'F', 0x5b, 14, ADDITIONAL),
    ];
    check_cells(&nats);
    check_transitions(&nats);
}

#[test]
fn greek_charts_keep_their_own_assignments() {
    let olivetti = [0xfffe, 0xffff, 0xffff, 0xffff, 0xffff, 0x7ffd];
    let greek = [
        (b'[', 0x41, 93, olivetti),
        (b'\\', 0x61, 93, olivetti),
        (b'U', 0x40, 94, FULL),
        (b'X', 0x59, 58, [0, 0, 0xfffe, 0x3fff, 0xfffe, 0x3fff]),
        (b'S', 0x3b, 64, [0, 0x880f, 0xfff6, 0x7f7f, 0xfffe, 0x7fff]),
        (
            b'j',
            0x77,
            91,
            [0xfffe, 0xffff, 0xfbff, 0xff7f, 0xfbff, 0x7fff],
        ),
    ];
    check_cells(&greek);
    check_transitions(&greek);
}

#[test]
fn bibliographic_greek_marks_are_not_unassigned_cells() {
    use super::{Asn1Error, BasicError};
    for (selector, contextual, holes) in [
        (
            b'X',
            &[0xfffeu16, 0x79e0, 0, 0xc000, 0, 0][..],
            &[0x30, 0x39, 0x40, 0x60, 0x7e][..],
        ),
        (
            b'S',
            &[0x00fe, 0x0030, 0, 0, 0, 0][..],
            &[0x28, 0x36, 0x43, 0x57, 0x60][..],
        ),
    ] {
        for kind in [GraphicString, GeneralString, ObjectDescriptor] {
            for byte in 0x21u8..=0x7e {
                let expected = if contextual
                    .get(usize::from(byte / 16 - 2))
                    .is_some_and(|mask| mask & (1 << (byte % 16)) != 0)
                {
                    BasicError::UnsupportedRepertoire
                } else if holes.contains(&byte) {
                    BasicError::Value(Asn1Error::InvalidCharacterString)
                } else {
                    continue;
                };
                let punctuation = if selector == b'S' { 0x3b } else { 0x59 };
                for text in [
                    [27, b'(', selector, byte, punctuation],
                    [27, b'(', selector, punctuation, byte],
                ] {
                    assert_eq!(kind.from_contents(&text, text.len()).err(), Some(expected));
                }
            }
        }
    }
}

#[test]
fn teletext_and_mosaic_spacing_cells_follow_each_chart() {
    let charts = [
        (b'V', 0x5f, 94, FULL), // IR 47: square, not underline.
        (b'b', 0x5c, 71, [0xfffe, 0xffff, 0, 0xf03f, 0xffdf, 0x7fff]),
        (b'c', 0x4f, 94, FULL),
        (b't', 0x65, 78, [0xfffe, 0xffff, 0, 0xffff, 0xffff, 0x7fff]),
        (b'y', 0x21, 59, [0xfffe, 0xffff, 0, 0, 0x3fff, 0x3fff]),
    ];
    check_cells(&charts);
    check_transitions(&charts);
}

#[test]
fn supplementary_teletext_marks_are_distinct_from_holes() {
    use super::{Asn1Error, BasicError};
    for kind in [GraphicString, GeneralString, ObjectDescriptor] {
        for selector in *b"bt" {
            for byte in 0x40..=0x4f {
                let invalid = Some(BasicError::Value(Asn1Error::InvalidCharacterString));
                let space = [27, b'(', selector, byte, b' '];
                let expected = match (selector, byte) {
                    (b'b', 0x40 | 0x49 | 0x4c) => invalid,
                    (b'b', 0x41 | 0x43 | 0x44) => Some(BasicError::UnsupportedRepertoire),
                    _ => None,
                };
                assert_eq!(kind.from_contents(&space, space.len()).err(), expected);
                let dangling = [27, b'(', selector, 0x21, byte];
                assert_eq!(kind.from_contents(&dangling, dangling.len()).err(), invalid);
            }
        }
        for bad in [
            &b"\x1b(b@\x1b(Bi"[..],
            b"\x1b(bB\x0d\x1b(Be",
            b"\x1b(t@\x1b(Bi",
            b"\x1b(tI\x1b(ue",
            b"\x1b(tL\x1b(ue",
            b"\x1b(tB\x1b(!@i",
            b"\x1b(tB\x1b(bB ",
        ] {
            assert!(kind.from_contents(bad, bad.len()).is_err());
        }
    }
}

#[test]
fn bibliographic_latin_and_african_cells_match_their_charts() {
    let charts = [
        (b'O', 0x34, 45, [0xfffe, 0xfff7, 0, 0, 0x1706, 0x1f2e]),
        (
            b'M',
            0x7e,
            60,
            [0xbdbc, 0xbdbc, 0x8e81, 0xaeeb, 0x00fb, 0x7ffb],
        ),
        (b'P', 0x66, 45, [0xfffe, 0xffc7, 0, 0, 0x1746, 0x1f6e]),
        (b'l', 0x60, 69, [0xfebe, 0xffff, 0, 0xf03f, 0xffdf, 0x7fff]),
    ];
    check_cells(&charts);
    check_transitions(&charts);
}

#[test]
fn bibliographic_nonspacing_marks_are_not_chart_holes() {
    use super::{Asn1Error, BasicError};
    for kind in [GraphicString, GeneralString, ObjectDescriptor] {
        for selector in *b"OP" {
            for byte in 0x40..=0x5f {
                let hole = byte == 0x5c;
                let expected = if hole {
                    BasicError::Value(Asn1Error::InvalidCharacterString)
                } else {
                    BasicError::UnsupportedRepertoire
                };
                for wire in [
                    [27, b'(', selector, byte, 0x20],
                    [27, b'(', selector, byte, 0x21],
                ] {
                    assert_eq!(kind.from_contents(&wire, wire.len()).err(), Some(expected));
                }
            }
        }
    }
}

#[test]
fn iso5426_single_accents_require_their_companion_letter() {
    // Keep all 320 independently witnessed spellings, including 4/8 and 4/9.
    // The register admits more than these one-scalar Unicode witnesses.
    let mut witnesses = 0;
    let by_base: [&[u8]; 26] = [
        b"@ABCDEFGIJOSTV",
        b"GV",
        b"BCGOP",
        b"GOPV[",
        b"@ABCDEFGHOPSV[",
        b"G",
        b"BCEFGOP",
        b"CGOPUV",
        b"@ABCDEFHOSV",
        b"C",
        b"BOPV",
        b"BOPV[",
        b"BGV",
        b"ABDGOPV[",
        b"@ABCDEFGIMNOSV",
        b"BG",
        b"",
        b"BGOPV",
        b"BCGOPRV",
        b"GOPRV[",
        b"@ABCDEFHIJMNOSVW[",
        b"DV",
        b"ABCGV",
        b"G",
        b"@ABCDEGV",
        b"BCGOV",
    ];
    for (base, marks) in (b'A'..=b'Z').zip(by_base) {
        for letter in [base, base.to_ascii_lowercase()] {
            for mark in 0x40..=0x5b {
                for companion in *b"@B" {
                    let wire = [27, b'(', b'P', mark, 27, b'(', companion, letter];
                    let witnessed = marks.contains(&mark)
                        || matches!(
                            (letter, mark),
                            (b'j', b'O') | (b'w' | b'y', b'J') | (b'I', b'G')
                        );
                    witnesses += usize::from(witnessed && companion == b'@');
                    assert!(super::after_nsr(&wire), "{wire:?}");
                    for kind in KINDS {
                        assert_eq!(
                            kind.from_contents(&wire, wire.len()).is_ok(),
                            matches!(kind, GraphicString | GeneralString | ObjectDescriptor),
                            "{kind:?} {wire:?}"
                        );
                    }
                }
            }
        }
    }
    assert_eq!(witnesses, 320);
    for bad in [
        &b"\x1b(PB"[..],
        b"\x1b(PBg",
        b"\x1b(PB ",
        b"\x1b(PBB\x1b(B!",
        b"\x1b(PB\x08\x1b(Be",
        b"\x1b(PB\x1b(Ke",
        b"\x1b(OB\x1b(Be",
        b"\x1b(PB\x1b(B1",
        b"\x1b(PB\x1b(B",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn iso5426_stacks_preserve_visual_order_and_chart_identity() {
    // Independent IR 53 ordered wire pairs grouped by the final base.
    for base in b'A'..=b'Z' {
        let pairs: &[[u8; 2]] = match base {
            b'A' => &[
                *b"CV", *b"FV", *b"@C", *b"@F", *b"AC", *b"AF", *b"BC", *b"BF", *b"BJ", *b"DC",
                *b"DF", *b"EG", *b"EH",
            ],
            b'C' => &[*b"BP"],
            b'E' => &[
                *b"FP", *b"CV", *b"@C", *b"AC", *b"AE", *b"BC", *b"BE", *b"DC",
            ],
            b'I' => &[*b"BH"],
            b'L' | b'R' => &[*b"EV"],
            b'O' => &[
                *b"ES", *b"CV", *b"@C", *b"AC", *b"AE", *b"BC", *b"BD", *b"BE", *b"DC", *b"ED",
                *b"EG", *b"EH", *b"HD",
            ],
            b'S' => &[*b"GV", *b"GB", *b"GO"],
            b'U' => &[*b"AH", *b"BD", *b"BH", *b"EH", *b"HE", *b"OH"],
            _ => &[],
        };
        for upper in 0x40..=0x5b {
            for lower in 0x40..=0x5b {
                for (companion, letter) in [(b'@', base), (b'B', base.to_ascii_lowercase())] {
                    let wire = [27, b'(', b'P', upper, lower, 27, b'(', companion, letter];
                    let ordered = upper < 0x50 || lower >= 0x50;
                    if pairs.contains(&[upper, lower]) {
                        assert!(ordered, "lost a known spelling: {wire:?}");
                    }
                    assert_eq!(super::after_nsr(&wire), ordered, "{wire:?}");
                    assert_eq!(
                        GraphicString.from_contents(&wire, wire.len()).is_ok(),
                        ordered,
                        "{wire:?}"
                    );
                }
            }
        }
    }
    let good = b"\x1b(PCV\x1b(@a";
    for kind in KINDS {
        assert_eq!(
            kind.from_contents(good, good.len()).is_ok(),
            matches!(kind, GraphicString | GeneralString | ObjectDescriptor)
        );
    }
    let mut prefix = good.as_slice();
    while let Some((_, shorter)) = prefix.split_last() {
        if !shorter.is_empty() {
            assert!(GeneralString.from_contents(shorter, good.len()).is_err());
        }
        prefix = shorter;
    }
    for bad in [
        &b"\x1b(PVCV\x1b(@a"[..],
        b"\x1b(PC\x1b(OV\x1b(@a",
        b"\x1b(PCV\x1b(Ka",
        b"\x1b(PCVg",
        b"\x1b(PCV \x1b(@a",
        b"\x1b(PC\x08V\x1b(@a",
        b"\x1b(PCV\x1b-A\x0e!",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn bibliographic_spans_bind_both_halves_to_the_original_chart() {
    for (selector, companion) in [(b'O', b'K'), (b'P', b'@')] {
        let head = [27, b'(', selector, 0x5d];
        let designation = [27, b'(', selector];
        let companion_i = [27, b'(', companion, b'i'];
        let companion_a = [27, b'(', companion, b'a'];
        for right in [0x5e, 0x5f] {
            for (first, back) in [(&b"a"[..], &b""[..]), (&companion_i, &designation[..])] {
                for last in [&b"q"[..], &companion_a] {
                    let wire = [&head[..], first, back, &[right], last].concat();
                    for kind in KINDS {
                        assert_eq!(
                            kind.from_contents(&wire, wire.len()).is_ok(),
                            matches!(kind, GraphicString | GeneralString | ObjectDescriptor)
                        );
                    }
                    let mut prefix = wire.as_slice();
                    while let Some((_, shorter)) = prefix.split_last() {
                        if !shorter.is_empty() {
                            assert!(GeneralString.from_contents(shorter, shorter.len()).is_err());
                        }
                        prefix = shorter;
                    }
                }
            }
        }
        for byte in 0..=u8::MAX {
            let own =
                b"abhijlqrsuxyz{|".contains(&byte) || (selector == b'P' && b"fv".contains(&byte));
            for (first, last, expected) in [(byte, b'a', own), (b'a', byte, own)] {
                let wire = [&head[..], &[first, 0x5e, last]].concat();
                assert_eq!(
                    GraphicString.from_contents(&wire, wire.len()).is_ok(),
                    expected,
                    "{wire:?}"
                );
            }
            let half = [&head[..], &companion_i, &designation, &[byte, b'a']].concat();
            assert_eq!(
                GraphicString.from_contents(&half, half.len()).is_ok(),
                matches!(byte, 0x5e | 0x5f)
            );
        }
    }
    for bad in [
        &b"\x1b(O]a\x1b(P^q"[..],
        b"\x1b(P]a\x1b(O_q",
        b"\x1b(P]a\x1b(!Elq",
        b"\x1b(O]a\x1b(K^q",
        b"\x1b(P]a\x08^q",
        b"\x1b(O]a^ q",
        b"\x1b(P]a^\x1b(Sa",
        b"\x1b(O]a^\x1b-A\x0e!",
        b"\x1b(P^q",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn codar_and_apl_graphics_follow_their_own_charts() {
    let charts = [(b'_', 0x5f, 94, FULL), (b'e', 0x4c, 94, FULL)];
    check_cells(&charts);
    check_transitions(&charts);
    // Chart switches preserve the wire, not a pending vowel or joining state.
    for mark in 0x41..=0x53 {
        let switched = [27, b'(', b'_', mark, 27, b'(', b'I', 0x21];
        for kind in KINDS {
            let broad = matches!(kind, GraphicString | GeneralString | ObjectDescriptor);
            assert_eq!(kind.from_contents(&switched, switched.len()).is_ok(), broad);
            let mut hole = switched;
            hole[7] = 0x60; // unassigned in the newly designated Katakana set
            assert!(kind.from_contents(&hole, hole.len()).is_err());
        }
    }
}

#[test]
fn machine_readable_charts_at_first_and_subsequent_use() {
    check_cells(&OCR);
}

#[test]
fn inis_charts_at_first_and_subsequent_use() {
    check_cells(&INIS);
}

fn check_cells(charts: &[Chart]) {
    for &(selector, witness, count, masks) in charts {
        assert_eq!(masks.iter().map(|m| m.count_ones()).sum::<u32>(), count);
        for kind in KINDS {
            let broad = matches!(kind, GraphicString | GeneralString | ObjectDescriptor);
            for byte in 0..=u8::MAX {
                let assigned = usize::from(byte / 16)
                    .checked_sub(2)
                    .and_then(|i| masks.get(i))
                    .is_some_and(|m| m & (1 << (byte % 16)) != 0);
                let first = [27, b'(', selector, byte];
                assert_eq!(
                    kind.from_contents(&first, first.len()).is_ok(),
                    broad && assigned,
                    "{kind:?} {first:?}"
                );
                if (0x20..=0x7f).contains(&byte) {
                    let later = [27, b'(', selector, witness, byte];
                    let independent = byte == 0x20 || (byte == 0x7f && kind == GeneralString);
                    if selector == b'l' {
                        let underlined = [27, b'(', selector, 0x4c, byte];
                        assert_eq!(
                            kind.from_contents(&underlined, underlined.len()).is_ok(),
                            broad && (assigned || byte == 0x20),
                            "{kind:?} {underlined:?}"
                        );
                    }
                    assert_eq!(
                        kind.from_contents(&later, later.len()).is_ok(),
                        broad && (assigned || independent),
                        "{kind:?} {later:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn machine_readable_designations_keep_identity_and_require_a_graphic() {
    check_transitions(&OCR);
}

#[test]
fn inis_designations_keep_identity_and_require_a_graphic() {
    check_transitions(&INIS);
}

fn check_transitions(charts: &[Chart]) {
    for kind in KINDS {
        let broad = matches!(kind, GraphicString | GeneralString | ObjectDescriptor);
        for &(selector, first, ..) in charts {
            for &(other, second, ..) in charts {
                let pair = [27, b'(', selector, first, 27, b'(', other, second];
                assert_eq!(
                    kind.from_contents(&pair, pair.len()).is_ok(),
                    broad && selector != other
                );
            }
            let unused = [27, b'(', selector];
            assert!(kind.from_contents(&unused, unused.len()).is_err());
            for slot in *b")*+" {
                let higher = [27, slot, selector, first];
                assert!(kind.from_contents(&higher, higher.len()).is_err());
            }
            for mark in *b"LB" {
                let interrupted = [27, b'(', b'v', mark, 27, b'(', selector, first];
                assert!(kind.from_contents(&interrupted, interrupted.len()).is_err());
            }
        }
    }
}
