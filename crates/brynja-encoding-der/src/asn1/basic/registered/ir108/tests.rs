use crate::BasicType::*;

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
