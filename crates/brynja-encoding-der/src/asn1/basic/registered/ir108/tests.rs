use crate::BasicType::*;

#[test]
fn right_locking_shifts_use_the_selected_chart_until_replaced() {
    // Independent column masks from X3.110 figures 8 and 63, for complete
    // standalone graphics. An accent by itself is not a complete graphic.
    for (selector, masks) in [
        (b'}', [0xfffe_u16, 0xffff, 0, 0xffff, 0xffff, 0x7fff]),
        (b'|', [0xffff, 0xffff, 0, 0x8000, 0xffff, 0xffff]),
    ] {
        for byte in 0..=u8::MAX {
            let assigned = usize::from(byte / 16)
                .checked_sub(10)
                .and_then(|col| masks.get(col))
                .is_some_and(|mask| mask & (1 << (byte % 16)) != 0);
            for kind in [
                VideotexString,
                TeletexString,
                GeneralString,
                GraphicString,
                ObjectDescriptor,
            ] {
                let first = [27, 37, 65, 27, selector, byte, 27, 37, 64];
                assert_eq!(
                    kind.from_contents(&first, first.len()).is_ok(),
                    kind == VideotexString && assigned
                );
                if byte >= 0xa0 {
                    // A primary character and an SS3 mosaic do not replace GR.
                    let later = [
                        27, 37, 65, 27, selector, 0xa1, b'A', 0x1d, b'!', byte, 27, 37, 64,
                    ];
                    assert_eq!(
                        kind.from_contents(&later, later.len()).is_ok(),
                        kind == VideotexString && assigned
                    );
                }
            }
        }
    }
    for mark in 0x40..=0x4f {
        for base in 0..=u8::MAX {
            let single = [27, 37, 65, 0x19, mark, base, 27, 37, 64];
            let locked = [27, 37, 65, 27, b'}', mark | 0x80, base, 27, 37, 64];
            assert_eq!(
                VideotexString.from_contents(&locked, locked.len()).is_ok(),
                VideotexString.from_contents(&single, single.len()).is_ok()
            );
        }
    }
    // Outer Katakana G0 and mosaic G1 resume at standard return.
    let mixed = b"\x1b(I!\x1b-}\x1b~\xa0\x1b%A\x1b}\xc8e\x1b|\xffA\x1b}\xa1\x1b%@_\xa0";
    assert!(VideotexString.from_contents(mixed, mixed.len()).is_ok());
    for bad in [
        &b"\x1b%A\xa1\x1b%@"[..],
        b"\x1b%A\x1b}\x1b%@",
        b"\x1b%A\x1b|\xa1\x1b|\xa1\x1b%@",
        b"\x1b%A\x1b}\xc8\x1b|\xff\x1b%@",
        b"\x1b%A\x1b}\xa1\x1b|\xc8e\x1b%@",
        b"\x1b%A\x1b|\xff\x1b%@\xff",
        b"\x1b%A\x1b~\xa1\x1b%@",
        b"\x1b%A\x1b}\xa1\x1b%",
    ] {
        assert!(
            VideotexString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn single_shifts_check_every_operand_in_the_selected_set() {
    // Figures 8 and 63, columns 2–7. Column 4 of G2 is not a standalone character.
    for (shift, columns) in [
        (0x19, [0xfffe_u16, 0xffff, 0, 0xffff, 0xffff, 0x7fff]),
        (0x1d, [0xffff, 0xffff, 0, 0x8000, 0xffff, 0xffff]),
    ] {
        for byte in 0..=u8::MAX {
            let assigned = usize::from(byte / 16)
                .checked_sub(2)
                .and_then(|i| columns.get(i))
                .is_some_and(|mask| mask & (1 << (byte % 16)) != 0);
            for kind in [
                VideotexString,
                TeletexString,
                GeneralString,
                GraphicString,
                ObjectDescriptor,
            ] {
                let first = [27, 37, 65, shift, byte, 27, 37, 64];
                let next = [27, 37, 65, b'A', shift, byte, 27, 37, 64];
                for body in [&first[..], &next] {
                    assert_eq!(
                        kind.from_contents(body, body.len()).is_ok(),
                        kind == VideotexString && assigned,
                        "{kind:?}, {body:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn supplementary_accents_and_mosaics_do_not_leak_shift_state() {
    for mark in 0x40..=0x4f {
        for base in 0..=u8::MAX {
            // Same Table 18 pairs as the previously tested IR 128/primary codec.
            let designated = [27, b'(', b'|', mark, 27, b'(', b'u', base];
            let expected = base == b' '
                || VideotexString
                    .from_contents(&designated, designated.len())
                    .is_ok();
            let shifted = [27, 37, 65, 0x19, mark, base, 27, 37, 64];
            assert_eq!(
                VideotexString
                    .from_contents(&shifted, shifted.len())
                    .is_ok(),
                expected,
                "{shifted:?}"
            );
        }
    }
    // §5.2 example (diaeresis + e), blank mosaic, solid mosaic, then ordinary text.
    let mixed = b"\x1b-L\x0e0\x1b%A\x19He\x1d \x1d\x7f@\x1b%@1\x0f!";
    assert!(VideotexString.from_contents(mixed, mixed.len()).is_ok());
    for bad in [
        &b"\x1b%A\x1d\x1b%@"[..],
        b"\x1b%A\x19H\x1b%@",
        b"\x1b%A\x19H\x1d!\x1b%@",
        b"\x1b%A\x1d\x1d!\x1b%@",
        b"\x1b%A\x1d!\x7f\x1b%@",
        b"\x1b%A\x19!\x0e!\x1b%@",
        b"\x1b%A\x1d!",
        b"\x1b%A\x19He\x1b%",
        b"\x1b%A\x1d!\x1b%@\x1b%A\x1d!\x1b%@",
    ] {
        assert!(
            VideotexString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}
