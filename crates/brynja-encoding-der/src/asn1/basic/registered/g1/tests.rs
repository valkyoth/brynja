mod transitions;

use crate::BasicType;
use crate::BasicType::{
    GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString,
};

// Each register chart transcribed by column (bit zero = first row).
const IR142_SPACING: [u16; 6] = [0xfebf, 0xffff, 0, 0xf0ff, 0xffdf, 0xffff];
const CHARTS: [(u8, [u16; 6]); 43] = [
    (b'A', [0xffff; 6]),
    (b'B', [0xffff; 6]),
    (b'C', [0xbfdf, 0xbfff, 0xfff7, 0xfffe, 0xfff7, 0xfffe]),
    (b'D', [0xffff; 6]),
    (b'M', [0xffff; 6]),
    (b'V', [0xffff; 6]),
    (b'Y', [0xffff; 6]),
    (b'_', [0xffff; 6]),
    (b'b', [0xffff; 6]),
    (b'f', [0xffff; 6]),
    (b'F', [0xbbcf, 0xffff, 0xffff, 0xfffb, 0xffff, 0x7fff]),
    (b'}', [0xffff, 0xffff, 0, 0x8000, 0xffff, 0xffff]),
    (b'L', [0xffff; 6]),
    (b'O', [0x2003, 0xffff, 0xffff, 0xffff, 0xffff, 0x0002]),
    // IR 156 spacing cells only; a nonspacing mark alone must fail.
    (b'R', [0xffaf, 0xffff, 0, 0xf0ff, 0xffdf, 0xffff]),
    (b'S', [0, 0, 0, 0, 0xffff, 0x07ff]),
    (b'G', [0x3011, 0x8800, 0xfffe, 0x07ff, 0xffff, 0x0007]),
    (b'H', [0xfffd, 0x7fff, 0, 0x8000, 0xffff, 0x07ff]),
    (b'^', [0xfffd, 0x7fff, 0, 0x8000, 0xffff, 0x67ff]),
    (b'T', [0xffff, 0xffff, 0xffff, 0x87ff, 0xffff, 0x0fff]),
    (b'i', [0xbfff, 0xffff, 0xffff, 0xfffb, 0xffff, 0x7fff]),
    (b'@', [0xffff; 6]), // 111
    (b'E', [0xffff; 6]), // 123
    (b'I', [0xffff; 6]), // 139
    (b'J', IR142_SPACING),
    (b'K', [0xffff; 6]),                                      // 143
    (b'N', [0xf400, 0x0400, 0, 0xf030, 0xf4c1, 0x34c0]),      // 152
    (b'P', [0xffdc, 0xfffc, 0xfffe, 0xffff, 0xffff, 0xffff]), // 154
    (b'Q', [0, 0, 0x7fff, 0x3fff, 0, 0]),                     // 155
    (b'X', [1, 1, 0xffff, 0, 0xffff, 0]),                     // 158
    (b'U', [0xff11, 0xffff, 0xffff, 0xffff, 0xffff, 0xf807]), // 167
    (b'Z', [0xffff, 0xffe0, 0xffff, 0xffff, 0xffff, 0xffff]), // 180 precomposed
    (b'[', [0x7fff, 0xffff, 0x4ffb, 0xffeb, 0x7ffe, 0x1ffb]), // 181
    (b'\\', [0xffff; 6]),                                     // 182
    (b']', [0xffff; 6]),                                      // 197
    (b'`', [0xffff; 6]),                                      // 200
    (b'a', [0xffff; 6]),                                      // 201
    (b'c', [0xffff; 6]),                                      // 204
    (b'd', [0xffff; 6]),                                      // 205
    (b'e', [0xffff; 6]),                                      // 206
    (b'g', [0, 0, 0, 0, 0xffff, 0x1fff]),                     // 208
    (b'h', [0xffff; 6]),                                      // 209
    (b'j', [0xfffd, 0x7fff, 0, 0xbe00, 0xffff, 0x7fff]), // 234, including its seven directional characters
];

// Most charts admit E0, but that position is reserved in IR 155 and 181.
fn seed(selector: u8) -> u8 {
    match selector {
        b'Q' => 0xc0,
        b'[' => 0xe1,
        _ => 0xe0,
    }
}

// X.680 Table 8 gives finite lists for these two tags, not "all G sets".
fn admits(kind: BasicType, selector: u8) -> bool {
    match kind {
        TeletexString => b"FLORS".contains(&selector),
        VideotexString => b"F}LOS".contains(&selector),
        _ => true,
    }
}

#[test]
fn unknown_finals_marks_and_holes_stay_distinct() {
    for selector in 0..=u8::MAX {
        let body = [27, b'-', selector, 27, b'~', seed(selector)];
        assert_eq!(
            GeneralString.from_contents(&body, body.len()).is_ok(),
            CHARTS.iter().any(|(s, _)| *s == selector),
            "{selector:02x}"
        );
    }
    for (selector, marks, holes) in [
        (b'J', &[][..], &[0xc0, 0xc9][..]),
        (b'X', &[], &[0xa1, 0xaf, 0xb1, 0xbf]),
        (b'U', &[], &[0xf3, 0xfa]),
        (b'Z', &[0xb0, 0xb1, 0xb2, 0xb3, 0xb4], &[]),
        (b'j', &[], &[0xde]),
        (b'N', &[], &[0xa0]),
        (b'Q', &[], &[0xcf]),
        (b'[', &[], &[0xe0]),
        (b'g', &[], &[0xfd]),
    ] {
        for (cells, error) in [
            (marks, super::BasicError::UnsupportedRepertoire),
            (holes, super::INVALID),
        ] {
            for &byte in cells {
                let gr = [27, b'-', selector, 27, b'~', byte, b'e'];
                let gl = [27, b'-', selector, 14, byte & 0x7f, b'e'];
                for body in [&gr[..], &gl] {
                    assert_eq!(
                        GeneralString.from_contents(body, body.len()).err(),
                        Some(error),
                        "{body:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn ir158_spacing_signs_use_the_invoked_chart() {
    for cell in [0xa0, 0xb0] {
        let right = [27, b'-', b'X', 27, b'~', cell];
        let left = [27, b'-', b'X', 14, cell & 0x7f, 15, b'!'];
        for kind in [
            GraphicString,
            GeneralString,
            ObjectDescriptor,
            TeletexString,
            VideotexString,
        ] {
            assert_eq!(
                kind.from_contents(&right, right.len()).is_ok(),
                admits(kind, b'X')
            );
        }
        assert!(GeneralString.from_contents(&left, left.len()).is_ok());
        // The same G1 cell cannot supply a base for a T.61 prefix in G0.
        let pending = [&right[..], b"\x1b(vB", &[cell]].concat();
        assert!(
            GeneralString
                .from_contents(&pending, pending.len())
                .is_err()
        );
    }
}

#[test]
fn ir180_direct_uppercase_tones_are_not_bare_two_byte_composites() {
    // Columns: grave, hook, tilde, acute, dot. A zero is no single G1
    // cell in sheets 3.776–778, not a byte to send to the decoder.
    let vowels = [
        (b'A', [0; 5]),
        (0xa1, [0xaf, 0xba, 0xbf, 0xc0, 0]),
        (0xa2, [0xc1, 0xc2, 0xc3, 0xc4, 0]),
        (b'E', [0; 5]),
        (0xa3, [0xc5, 0xcd, 0xd9, 0xda, 0]),
        (b'I', [0; 5]),
        (b'O', [0; 5]),
        (0xa4, [0xdb, 0xe0, 0xf0, 0xff, 0]),
        (0xa5, [0; 5]),
        (b'U', [0; 5]),
        (0xa6, [0; 5]),
        (b'Y', [0; 5]),
    ];
    for (base, direct) in vowels {
        for (tone, cell) in (0xb0..=0xb4).zip(direct) {
            for kind in [GraphicString, GeneralString, ObjectDescriptor] {
                if cell != 0 {
                    let wire = [27, b'-', b'Z', 27, b'~', cell];
                    assert!(kind.from_contents(&wire, wire.len()).is_ok());
                }
                // Invoke G1 with NBSP first; ASCII bases still use G0.
                let wire = [27, b'-', b'Z', 27, b'~', 0xa0, base, tone];
                assert!(kind.from_contents(&wire[..7], 7).is_ok());
                let bare = [base, tone];
                assert!(kind.from_contents(&bare, bare.len()).is_err());
                if cell == 0 {
                    assert!(kind.from_contents(&wire, wire.len()).is_ok());
                } else {
                    assert_eq!(
                        kind.from_contents(&wire, wire.len()).err(),
                        Some(super::BasicError::UnsupportedRepertoire)
                    );
                }
            }
        }
    }
}

#[test]
fn ir167_vocalization_marks_are_characters_not_prefixes() {
    for first in 0xeb..=0xf2 {
        for second in 0xeb..=0xf2 {
            let right = [27, b'-', b'U', 27, b'~', first, second];
            for kind in [
                GraphicString,
                GeneralString,
                ObjectDescriptor,
                TeletexString,
                VideotexString,
            ] {
                for body in [&right[..6], &right[..]] {
                    assert_eq!(
                        kind.from_contents(body, body.len()).is_ok(),
                        admits(kind, b'U')
                    );
                }
            }
            let left = [27, b'-', b'U', 14, first & 0x7f, second & 0x7f, 15, b'X'];
            assert!(GeneralString.from_contents(&left, left.len()).is_ok());
        }
    }
    for bad in [
        &b"\xee"[..],
        b"\x1b-U\xee",
        b"\x1b-U\x1b~\xee\xf3",
        b"\x1b-U\x0en{z",
        b"\x1b-U\x1b~\xee\x1b(vB\xee",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn ir234_directional_graphics_do_not_change_decoder_state() {
    let ok = |wire: &[u8]| GeneralString.from_contents(wire, wire.len()).is_ok();
    for cell in [0xdb, 0xdc, 0xdd, 0xfb, 0xfc, 0xfd, 0xfe] {
        let body = [27, b'(', b'I', b'!', 27, b'-', b'j', 27, b'~', cell];
        assert!(ok(&[&body[..], b"_"].concat()));
        assert!(!ok(&[&body[..], b"`"].concat())); // no change to G0 Katakana
        assert!(!ok(&[&body[..], b"\x1b(vB", &[cell]].concat())); // no accent base
    }
    // Both an unmatched pop and an unclosed override are characters.
    // They neither terminate the DER contents nor permit a following hole.
    for body in [&b"\x1b-j\x1b~\xddX\xdc"[..], b"\x1b-j\x0e][[|\\"] {
        assert!(ok(body));
    }
    assert!(!ok(b"\x1b-j\x1b~\xdc\xde"));
    assert!(!ok(b"\x1b-j\x0e\\^"));
}

#[test]
fn ir142_underline_needs_one_complete_graphic() {
    let cells = IR142_SPACING
        .into_iter()
        .flat_map(|column| (0..16).map(move |bit| column & (1 << bit) != 0));
    for (cell, spacing) in (0xa0..=0xffu8).zip(cells) {
        let right = [27, b'-', b'J', 27, b'~', 0xcc, cell];
        let left = [27, b'-', b'J', 14, 0x4c, cell & 0x7f];
        assert_eq!(
            GeneralString.from_contents(&right, right.len()).is_ok(),
            spacing
        );
        assert_eq!(
            GeneralString.from_contents(&left, left.len()).is_ok(),
            spacing
        );
    }
    for good in [
        &b"\x1b-J\x1b~\xcc "[..],
        b"\x1b-J\x1b~\xcc\xc2g",
        b"\x1b-J\x1b~\xcc\xce ",
        b"\x1b-J\x1b~\xcc\xc1 ",
        b"\x1b-J\x1b~\xcc\x1b(@A",
    ] {
        for kind in [
            GraphicString,
            GeneralString,
            ObjectDescriptor,
            TeletexString,
            VideotexString,
        ] {
            assert_eq!(
                kind.from_contents(good, good.len()).is_ok(),
                admits(kind, b'J')
            );
        }
    }
    for bad in [
        &b"\x1b-J\x1b~\xcc"[..],
        b"\x1b-J\x1b~\xcc\xccA",
        b"\x1b-J\x1b~\xcc\xc2!",
        b"\x1b-J\x1b~\xcc\x0dA",
        b"\x1b-J\x1b~\xcc\x7fA",
        b"\x1b-J\x1b~\xcc\x1b(!@A",
        b"\x1b-J\x1b~\xcc\x1b-L\xe0",
        b"\x1b-J\x0eLL\x0fA",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn all_g1_graphics_at_first_use_and_after_replacement() {
    for kind in [
        GraphicString,
        GeneralString,
        ObjectDescriptor,
        TeletexString,
        VideotexString,
    ] {
        for (next, masks) in CHARTS {
            for byte in 0..=u8::MAX {
                let bit = usize::from(byte / 16)
                    .checked_sub(10)
                    .and_then(|col| masks.get(col))
                    .is_some_and(|mask| mask & (1 << (byte % 16)) != 0);
                let allowed = admits(kind, next);
                let first = [27, b'-', next, 27, b'~', byte];
                assert_eq!(
                    kind.from_contents(&first, first.len()).is_ok(),
                    allowed && bit
                );
                for (prev, _) in CHARTS {
                    let other = [27, b'-', prev, 27, b'~', seed(prev), 27, b'-', next, byte];
                    let ok = allowed && bit && prev != next && admits(kind, prev);
                    assert_eq!(kind.from_contents(&other, other.len()).is_ok(), ok);
                }
                if byte >= 0xa0 {
                    let still_active = [27, b'-', next, 27, b'~', seed(next), b'A', byte];
                    assert_eq!(
                        kind.from_contents(&still_active, still_active.len())
                            .is_ok(),
                        allowed && (bit || (next == b'Z' && (0xb0..=0xb4).contains(&byte)))
                    );
                }
            }
        }
    }
}

#[test]
fn gl_and_gr_are_independent_and_reset_per_value() -> Result<(), &'static str> {
    // IR 72 in GL has no '!'. G1 remains in GR across G0 changes, controls and SPACE.
    let good = b"\x1b(d@\x1b-}\x1b~\xff\x81 @\x1b(u!\xdf";
    assert!(VideotexString.from_contents(good, good.len()).is_ok());
    // A designation and invocation cannot be truncated at any point.
    for len in 1..6 {
        let short = b"\x1b-}\x1b~\xff".get(..len).ok_or("prefix length")?;
        assert!(VideotexString.from_contents(short, len).is_err());
    }
    for bad in [
        &b"\xff"[..],
        b"\x1b~\xff",
        b"\x1b-}\xff",
        b"\x1b-}\x0e\x40",
        b"\x1b.}\x1b}\xff",
        b"\x1b/}\x1b|\xff",
        b"\x1b-}\x1b~\x9f",
        b"\x1b-}\x1b~\xff\x1b~\xff",
        b"\x1b-}\x1b~\xff\x1b-L\x1b~\xff",
        b"\x1b(d@\x1b-}\x1b~\xff!",
        b"\x1b-}\x1b~\xff\x1b-L",
    ] {
        assert!(
            VideotexString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
    // Neither designation nor a previously active right half may swallow a pending T.61 mark.
    for mark in *b"BL" {
        let after = [27, b'-', b'L', 27, b'~', 0xe9, 27, b'(', b'v', mark, 0xe9];
        let before = [27, b'(', b'v', mark, 27, b'-', b'L', 27, b'~', 0xe9];
        assert!(GraphicString.from_contents(&before, before.len()).is_err());
        assert!(GraphicString.from_contents(&after, after.len()).is_err());
    }
    Ok(())
}

#[test]
fn locking_shift_uses_the_designated_chart_in_gl() {
    for kind in [
        GraphicString,
        GeneralString,
        ObjectDescriptor,
        TeletexString,
        VideotexString,
    ] {
        for (selector, masks) in CHARTS {
            for byte in 0x20u8..=0x7f {
                let contents = [27, b'-', selector, 14, byte];
                let allowed = !matches!(kind, GraphicString | ObjectDescriptor)
                    && admits(kind, selector)
                    && masks
                        .get(usize::from(byte / 16 - 2))
                        .is_some_and(|mask| mask & (1 << (byte % 16)) != 0);
                assert_eq!(
                    kind.from_contents(&contents, contents.len()).is_ok(),
                    allowed,
                    "{kind:?} {contents:?}"
                );
            }
        }
    }
}

#[test]
fn inactive_registers_require_the_matching_shift_and_graphic() {
    for kind in [
        GraphicString,
        GeneralString,
        ObjectDescriptor,
        TeletexString,
        VideotexString,
    ] {
        let shifts = !matches!(kind, GraphicString | ObjectDescriptor);
        for (old, _) in CHARTS {
            for (new, _) in CHARTS {
                // Invoke old G1 on the left, restore G0, then replace the
                // saved G1 and invoke the replacement on the right.
                let body = [
                    27,
                    b'-',
                    old,
                    14,
                    seed(old) & 0x7f,
                    15,
                    b'A',
                    27,
                    b'-',
                    new,
                    27,
                    b'~',
                    seed(new),
                ];
                assert_eq!(
                    kind.from_contents(&body, body.len()).is_ok(),
                    shifts && admits(kind, old) && admits(kind, new) && old != new,
                    "{kind:?} {body:?}"
                );
            }
        }
        // IR 87 may be used by every tag; exercise an assigned full pair
        // immediately after LS0 and reuse the saved G1 afterwards.
        let switched = b"\x1b-L\x0e0\x1b$B\x0f$\"\x0e1";
        assert_eq!(kind.from_contents(switched, switched.len()).is_ok(), shifts);
        for byte in 0..=u8::MAX {
            let katakana = [27, b'-', b'L', 14, b'0', 27, b'(', b'I', 15, byte];
            assert_eq!(
                kind.from_contents(&katakana, katakana.len()).is_ok(),
                shifts && kind != TeletexString && (0x21..=0x5f).contains(&byte)
            );
            let hiragana = [27, b'-', b'L', 14, b'0', 27, b'$', b'B', 15, 0x24, byte];
            assert_eq!(
                kind.from_contents(&hiragana, hiragana.len()).is_ok(),
                shifts && (0x21..=0x73).contains(&byte)
            );
        }
    }
    // Both changes are necessary: the IR 156 accent needs an IR 6
    // base, not the previously designated Japanese Roman G0.
    let accent = b"\x1b(J\\\x1b-R\x0eB\x1b(B\x0fe";
    assert!(GeneralString.from_contents(accent, accent.len()).is_ok());
    for bad in [
        &b"\x1b-L\x0e0\x1b(B\x0fA"[..], // same G0
        b"\x1b-L\x0e0\x1b(J\\",         // missing LS0
        b"\x1b-L\x0e0\x1b(J\x0f",       // missing first character
        b"\x1b-L\x0e0\x1b(J\x0f ",      // SPACE does not need the new G0
        b"\x1b-L\x0e0\x1b$B\x0f$",
        b"\x1b-L\x0e0\x1b$B\x0f$\x1b",
        b"\x1b-R\x0eB\x1b(J\x0fe",     // wrong base repertoire for accent
        b"\x1b-L\x0e0\x0fA\x1b-S\xe0", // saved G1 is not invoked
        b"\x1b-L\x0e0\x0fA\x1b-S\x1b~\xdf", // unassigned in new G1
        b"\x1b-L\x0e0\x0fA\x1b-S\x1b~",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn locking_shifts_restore_g0_and_require_a_real_graphic() {
    for (kind, good) in [
        (VideotexString, &b"\x1b(d@\x1b-}\x0e\x7f\x0f@\x0e \x0f@"[..]),
        (TeletexString, b"\x1b-L\x0e0\x9b4m1\x1b-S\x60\x0f!"),
        (GeneralString, b"\x1b-L\x0e0\x0fa\x1b-S\x0e\x60"),
        (GeneralString, b"\x1b-R\x0eB\x0fe"),
        (GeneralString, b"\x1b-R\x0eB\x0f "),
        // Restoring G0 restores the 173 chart, including its DG 33 at 2/1.
        (GeneralString, b"\x1b(d@\x1b-L\x0e0\x0f!"),
        (GeneralString, b"\x1b$B$\x22\x1b-L\x0e0\x0f$\x22"),
    ] {
        assert!(kind.from_contents(good, good.len()).is_ok(), "{good:?}");
    }
    for bad in [
        &b"\x0e0"[..],
        b"\x0fA",
        b"\x1b-L\x0e",
        b"\x1b-L\x0e0\x0f",
        b"\x1b-L\x0e0\x0e1",
        b"\x1b-L\x0e0\x0fA\x0fB",
        b"\x1b-L\x0e0\xb0",
        b"\x1b-L\x1b~\xb0\x0e0\x0e1", // redundant second LS1
        b"\x1b-L\x0e0\x1b-L1",
        b"\x1b-L\x0e0\x0fA\x1b-S\x60",
        b"\x1b-R\x0eB\x0f!",
        b"\x1b-R\x0eA\x0f ",
        b"\x1b-R\x0eB ",
        b"\x1b-S\x0e\x60 ",
        b"\x1b-S\x0e\x60\x7f",
        b"\x1b(d@\x1b-L\x0e0\x0f.", // 2/14 is unassigned in both 72 and 173.
        b"\x1b$B$\x22\x1b-L\x0e0\x0f$",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}
