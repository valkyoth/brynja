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
            for body in [
                [&[27, 40, g0, 39][..], &select, &[8]].concat(),
                [&[27, 40, g0, 65][..], &select, &[8, 39]].concat(),
                [&select[..], &[initial, 27, 40, g0, 39, 8]].concat(),
                [&select[..], &[initial, 27, 40, g0, 65, 8, 39]].concat(),
            ] {
                let result = GeneralString.from_contents(&body, body.len());
                assert_eq!(
                    result.err(),
                    (!apb).then_some(BasicError::UnsupportedRepertoire),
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
                &[27, b'(', set, ch, 8, b'e'][..],
                &[27, b'(', set, b'e', 8, ch],
                &[8, 27, b'(', set, ch],
                &[27, b'(', set, ch, 27, b'!', b'C', 8],
                &[27, b'(', set, b'e', 27, b'!', b'C', 8, ch],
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
        b"\x1b(@A\x1b-A\x0eA\x0f'\x08",
        b"\x1b(@A\x1b-A\x0eA\x08\x1b(R\x0f'",
    ] {
        assert_eq!(
            GeneralString.from_contents(wire, wire.len()).err(),
            Some(BasicError::UnsupportedRepertoire),
            "{wire:?}"
        );
    }
}
