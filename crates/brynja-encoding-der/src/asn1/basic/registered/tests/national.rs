use super::{GeneralString, GraphicString, KINDS, ObjectDescriptor};
use crate::BasicError;

#[test]
fn extended_g0_charts_and_designations_are_type_scoped() {
    // Independent transcription of the six registration charts, columns 2–7.
    // This single-cell test counts only complete (spacing) IR 231 characters.
    let full = [0xfffeu16, 0xffff, 0xffff, 0xffff, 0xffff, 0x7fff];
    for (selector, masks) in [
        (b'A', full),
        (b'B', [0xffe6, 0xffff, 0xfffe, 0x87ff, 0xfffe, 0x07ff]),
        (b'C', full),
        (b'D', full),
        (b'E', [0x7ffe, 0x37ff, 0x007f, 0, 0, 0]),
        (b'F', [0, 0xfffe, 0x7fff, 0xffff, 0x7fff, 0]),
    ] {
        for kind in KINDS {
            let broad = matches!(kind, GraphicString | GeneralString | ObjectDescriptor);
            for byte in 0..=u8::MAX {
                let assigned = usize::from(byte / 16)
                    .checked_sub(2)
                    .and_then(|col| masks.get(col))
                    .is_some_and(|mask| mask & (1 << (byte % 16)) != 0);
                let first = [27, b'(', b'!', selector, byte];
                assert_eq!(
                    kind.from_contents(&first, first.len()).is_ok(),
                    broad && assigned,
                    "{kind:?} {first:?}"
                );
                if (0x21..=0x7e).contains(&byte) {
                    let later = [27, b'(', b'!', selector, b'A', byte];
                    assert_eq!(
                        kind.from_contents(&later, later.len()).is_ok(),
                        broad && assigned
                    );
                }
            }
            for other in b'A'..=b'F' {
                let pair = [27, b'(', b'!', selector, b'A', 27, b'(', b'!', other, b'A'];
                assert_eq!(
                    kind.from_contents(&pair, pair.len()).is_ok(),
                    broad && selector != other
                );
            }
            for slot in *b")*+" {
                let wrong_slot = [27, slot, b'!', selector, b'A'];
                assert!(kind.from_contents(&wrong_slot, wrong_slot.len()).is_err());
            }
            for mark in *b"LB" {
                let interrupted = [27, b'(', b'v', mark, 27, b'(', b'!', selector, b'A'];
                assert!(kind.from_contents(&interrupted, interrupted.len()).is_err());
            }
            assert!(kind.from_contents(&[27, b'(', b'!', selector], 4).is_err());
        }
    }
    // Assigned combining cells cannot use ASCII punctuation as a letter.
    for mark in (0x60..=0x7b).chain([0x7e]) {
        let body = [27, b'(', b'!', b'E', mark, 27, b'(', b'B', b'?'];
        assert_eq!(
            GraphicString.from_contents(&body, body.len()).err(),
            Some(BasicError::UnsupportedRepertoire)
        );
    }
}

#[test]
fn national_graphics_and_replacement_are_type_scoped() {
    // Chart finals in registration order: 4, 10, 11, 14, 15, 16, 17,
    // 21, 57, 60, 61, 69, 84, 85, 86, 141. IR 61 is the withdrawn
    // Norwegian version 2, not another spelling of IR 60. The last four
    // are IR 2, 25 (withdrawn), 121 and 122, tested here without overstrike.
    let finals = *b"AGHJYLZKT`afghiz@Rwx";
    for kind in KINDS {
        let admits = matches!(kind, GraphicString | ObjectDescriptor | GeneralString);
        for set in finals {
            for byte in 0..=u8::MAX {
                let first = [27, b'(', set, byte];
                assert_eq!(
                    kind.from_contents(&first, first.len()).is_ok(),
                    admits && (0x21..=0x7e).contains(&byte),
                    "{kind:?} {first:?}"
                );
                if (0x21..=0x7e).contains(&byte) {
                    let later = [27, b'(', set, b'A', byte];
                    assert_eq!(kind.from_contents(&later, later.len()).is_ok(), admits);
                }
            }
            for other in finals {
                let pair = [27, b'(', set, b'#', 27, b'(', other, b'#'];
                assert_eq!(
                    kind.from_contents(&pair, pair.len()).is_ok(),
                    admits && set != other
                );
            }
            // Same byte cells do not make a national alphabet IR 6, or
            // make it a valid base for the T.61 underline or acute accent.
            for mark in *b"LB" {
                let mixed = [27, b'(', b'v', mark, 27, b'(', set, b'e'];
                assert!(kind.from_contents(&mixed, mixed.len()).is_err());
            }
            for slot in *b")*+" {
                let not_lowest = [27, slot, set, b'#'];
                assert!(kind.from_contents(&not_lowest, not_lowest.len()).is_err());
            }
            let restore = [27, b'(', set, b'#', 27, b'(', b'B', b'#'];
            assert_eq!(kind.from_contents(&restore, restore.len()).is_ok(), admits);
            let unused = [27, b'(', set];
            assert!(kind.from_contents(&unused, unused.len()).is_err());
        }
    }
}

#[test]
fn national_overstrikes_depend_on_the_decoded_control() {
    // At 08 the three T.101 sets assign APB, not the BS character
    // specified by the national charts. Check both orders, at designation
    // and after the C0 set has already been used.
    for (selector, initial, apb) in [
        (b'A', 7, false),
        (b'C', 7, false),
        (b'D', 7, false),
        (b'E', 26, false),
        (b'F', 7, false),
        (b'H', 7, false),
        (b'I', 7, true),
        (b'J', 17, true),
        (b'K', 7, true),
        (b'L', 7, false),
    ] {
        for g0 in *b"@Rwx" {
            let select = [27, 33, selector];
            for (body, ok) in [
                ([&[27, 40, g0, 39][..], &select, &[8]].concat(), apb),
                ([&[27, 40, g0, 65][..], &select, &[8, 39]].concat(), true),
                ([&select[..], &[initial, 27, 40, g0, 39, 8]].concat(), apb),
                (
                    [&select[..], &[initial, 27, 40, g0, 65, 8, 39]].concat(),
                    true,
                ),
            ] {
                let result = GeneralString.from_contents(&body, body.len());
                assert_eq!(
                    result.err(),
                    (!ok).then_some(BasicError::UnsupportedRepertoire),
                    "{body:?}"
                );
            }
        }
    }
}

#[test]
fn national_backspace_forms_do_not_pass_as_spacing_punctuation() {
    for (set, marked) in [
        (b'@', &b"\"',^"[..]),
        (b'R', b"',^"),
        (b'w', b"\"',"),
        (b'x', b"\"',"),
    ] {
        for ch in 0x21..=0x7e {
            for wire in [
                &[27, b'(', set, ch, 8, b'z'][..],
                &[27, b'(', set, b'z', 8, ch],
                &[27, b'(', set, b'z', 27, b'!', b'C', 8, ch],
            ] {
                assert!(
                    GeneralString.from_contents(wire, wire.len()).is_ok(),
                    "{wire:?}"
                );
            }
            for wire in [
                &[8, 27, b'(', set, ch][..],
                &[27, b'(', set, ch, 27, b'!', b'C', 8],
            ] {
                let result = GeneralString.from_contents(wire, wire.len());
                if marked.contains(&ch) {
                    assert_eq!(
                        result.err(),
                        Some(BasicError::UnsupportedRepertoire),
                        "{wire:?}"
                    );
                } else {
                    assert!(result.is_ok(), "{wire:?}");
                }
            }
        }
    }
    // A real intervening character breaks adjacency. LS0 itself does not:
    // the restored G0 supplies the first graphic after the shift.
    for wire in [
        &b"\x1b(@'A\x08"[..],
        b"\x1b(@'\x20\x08",
        b"\x08\x1b(@A'",
        b"\x1b(@'\x1b(B'\x08",
        b"\x1b(@'\x1b-A\x0eA\x08",
    ] {
        assert!(
            GeneralString.from_contents(wire, wire.len()).is_ok(),
            "{wire:?}"
        );
    }
    for wire in [
        &b"\x1b(@A\x1b-A\x0eA\x08\x0f'"[..],
        b"\x1b(@A\x1b-A\x0eA\x0f'\x08b",
        b"\x1b(@A\x1b-A\x0eA\x08\x1b(R\x0f'",
    ] {
        assert!(
            GeneralString.from_contents(wire, wire.len()).is_ok(),
            "{wire:?}"
        );
    }
}

#[test]
fn national_overlays_keep_graphic_boundaries_and_chart_identity() {
    for (wire, allowed) in [
        (&b"\x1b(@z\x08'\x08^"[..], true),
        (b"\x1b(@'\x08\x1b(BE", true),
        (b"\x1b(@'\x08\x1b$B!!", true),
        (b"\x1b(@'\x08\x1b$B!", false),
        (b"\x1b(@'\x08\x1b$B!\x00", false),
        (b"\x1b(@'\x08\x1b(@E", false), // redundant G0
        (b"\x1b(@'\x08\x1b(B", false),
        (b"\x1b(@'\x08\x1b!C\x0cTEXT\x0b", false),
        (b"\x1b(@'\x08\x1b!C\x1b(BE", true),
        (b"\x1b(@'\x08\x0eA", false), // no G1
        (b"\x1b(@'\x08\xa1", false),
        (b"\x1b(@'\x08\x0c", false),
        (b"\x1b(@'\x08\x08E", false),
        (b"\x1b(@'\x08\x7f", false),
        (b"\x1b(R'\x08\x1b(Be", true), // e belongs to IR 6, not IR 25
        (b"\x1b(R'\x1b!C\x08e", false),
        (b"\x1b(Rc\x1b!C\x08,", false),
        (b"\x1b(R'\x1b!I\x08e", true), // APB does not overprint
        (b"\x1b(w,\x08c", true),
        (b"\x1b(xE\x08'", true),
    ] {
        for kind in KINDS {
            assert_eq!(
                kind.from_contents(wire, wire.len()).is_ok(),
                allowed && kind == GeneralString,
                "{kind:?} {wire:?}"
            );
        }
    }
}

#[test]
fn national_single_accents_use_the_active_chart_in_either_order() {
    // IR 25 note 2 alone prohibits the two spellings for é and ç.
    for (chart, marks) in [
        (b'@', &b"\"',^"[..]),
        (b'R', b"',^"),
        (b'w', b"\"',"),
        (b'x', b"\"',"),
    ] {
        for &mark in marks {
            for base in (b'A'..=b'Z').chain(b'a'..=b'z') {
                let direct = chart == b'R' && matches!((mark, base), (39, b'e') | (44, b'c'));
                for (first, last) in [(mark, base), (base, mark)] {
                    let body = [27, b'(', chart, first, 8, last];
                    for kind in KINDS {
                        assert_eq!(
                            kind.from_contents(&body, body.len()).is_ok(),
                            kind == GeneralString && !direct,
                            "{kind:?} {body:?}"
                        );
                    }
                }
            }
        }
    }
    for (body, ok) in [
        (&b"\x1b(@E\x1b!C\x08'"[..], true), // real BS first in IR 26
        (b"\x1b(@'\x1b!C\x08E", true),
        (b"\x1b(@A\x1b-A\x0eA\x0fE\x08'", true), // LS0 restores IR 2
        (b"\x1b(@A\x1b-A\x0eE\x08\x0f'", true),  // graphic from G1
        (b"\x1b(@'\x08\x1b(BE", true),           // switch to IR 6
        (b"\x1b(@E\x08'\x08C", true),            // graphic overprint
        (b"\x1b\"C\x86\x1b(@E\x08'\x87", false), // no BS in a graphic-only span
        (b"\x1b(PB\x1b(@E\x08'", true),          // overprint on a complete cluster
        (b"\x1b(@E\x08'A\x08^", true),           // two independent characters
        (b"\x1b(R'\x1b!I\x08e", true),           // APB does not compose é
    ] {
        assert_eq!(
            GeneralString.from_contents(body, body.len()).is_ok(),
            ok,
            "{body:?}"
        );
    }
}
