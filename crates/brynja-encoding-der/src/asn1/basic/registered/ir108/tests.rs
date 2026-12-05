use crate::BasicType::*;

#[test]
fn repeats_require_a_spacing_predecessor_and_never_expand_it() {
    // Fig. 65: REPEAT=8/6, REPEAT TO EOL=8/7. Count is a column
    // 4–7 value after discarding bit 8 (§6.2.7.2).
    for (before, spacing) in [
        (&b""[..], false),
        (b"A", true),
        (b"A ", true),
        (b"\x19!", true),
        (b"\x1d\x7f", true),
        (b"\x19He", true),
        (b"\x1bnH ", true),
        (b"\x1bo!\x0fA", true),
        (b"\x1b|\xff", true),
        (b"\x1b}\xc8e", true),
        (b"A\x08", false),
        (b"A\x1c@@", false),
        (b"A\x88", false),
        (b"A\x86@", false),
        (b"A\x87", false),
    ] {
        for count in 0..=u8::MAX {
            let body = [&b"\x1b%A"[..], before, &[0x86, count], b"\x1b%@"].concat();
            assert_eq!(
                VideotexString.from_contents(&body, body.len()).is_ok(),
                spacing && (count & 0x7f) >= 64,
                "{before:?} {count}"
            );
        }
        let body = [&b"\x1b%A"[..], before, b"\x87\x1b%@"].concat();
        assert_eq!(
            VideotexString.from_contents(&body, body.len()).is_ok(),
            spacing
        );
    }
    // Controls leave both graphic charts alone. No macro, reserved device
    // control, interrupted graphic, or truncated count is accepted.
    let mixed = b"\x1b%A\x1bo!\x1b}\xa1\x99\x7f\x86\xff\xa1\x87\x9e\x1b%@";
    assert!(VideotexString.from_contents(mixed, mixed.len()).is_ok());
    for bad in [
        &b"\x1b%AA\x86\x1b%@"[..],
        b"\x1b%AA\x86\x08\x1b%@",
        b"\x1b%A\x19H\x8ae\x1b%@",
        b"\x1b%A\x1d\x9a\x1b%@",
        b"\x1b%A\x1c \x95\x1b%@",
        b"\x1b%AA\x80\x1b%@",
        b"\x1b%AA\x94\x1b%@",
        b"\x1b%AA\x1bH\x1b%@",
    ] {
        assert!(
            VideotexString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn active_position_set_consumes_exactly_two_address_bytes() {
    // X3.110 §6.1.2.4: clear bit 8, subtract 32; each address must be 0..=95.
    let address = |byte: u8| (byte & 0x7f).checked_sub(32).is_some_and(|n| n <= 95);
    for row in 0..=u8::MAX {
        for col in 0..=u8::MAX {
            let wire = [27, b'%', b'A', 28, row, col, 27, b'%', b'@'];
            let valid = address(row) && address(col);
            for kind in [
                VideotexString,
                TeletexString,
                GeneralString,
                GraphicString,
                ObjectDescriptor,
            ] {
                assert_eq!(
                    kind.from_contents(&wire, wire.len()).is_ok(),
                    kind == VideotexString && valid,
                    "{kind:?} row={row} col={col}"
                );
            }
        }
    }
    // The address bytes need not be graphics in the active GL/GR charts.
    // CS (0C), APH (1E) and APS do not change either graphic invocation.
    let mixed = b"\x1b%A\x1bo!\x1b}\xa1\x0c\x1e\x1c@\xff\x7f\xa1\x1b%@";
    assert!(VideotexString.from_contents(mixed, mixed.len()).is_ok());
    for bad in [
        &b"\x1b%A\x1c\x1b%@"[..],
        b"\x1b%A\x1c \x1b%@",
        b"\x1b%A\x1c \x9b\x1b%@",
        b"\x1b%A\x1c\x08  \x1b%@",
        b"\x1b%A\x19H\x1c!!e\x1b%@",
        b"\x1b%A\x1bo\x1e!\x1b%@",
        b"\x1b%A\x1c!!\xa1\x1b%@",
        b"\x1b%A\x1c!!",
    ] {
        assert!(
            VideotexString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn left_locks_select_only_the_left_area_and_si_restores_primary() {
    for (selector, masks) in [
        (b'n', [0xfffe_u16, 0xffff, 0, 0xffff, 0xffff, 0x7fff]),
        (b'o', [0xffff, 0xffff, 0, 0x8000, 0xffff, 0xffff]),
    ] {
        for byte in 0..=u8::MAX {
            let assigned = usize::from(byte / 16)
                .checked_sub(2)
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
                if (0x20..=0x7f).contains(&byte) {
                    // A right lock and a single shift must both leave GL alone.
                    let later = [
                        27, 37, 65, 27, selector, b'!', 27, b'|', 0xff, 0x1d, b'!', byte, 27, 37,
                        64,
                    ];
                    assert_eq!(
                        kind.from_contents(&later, later.len()).is_ok(),
                        kind == VideotexString && (assigned || byte == b' ')
                    );
                }
            }
        }
    }
    for mark in 0x40..=0x4f {
        for base in 0..=u8::MAX {
            let single = [27, 37, 65, 0x19, mark, base, 27, 37, 64];
            let locked = [27, 37, 65, 27, b'n', mark, 15, base, 27, 37, 64];
            assert_eq!(
                VideotexString.from_contents(&locked, locked.len()).is_ok(),
                base != b' ' && VideotexString.from_contents(&single, single.len()).is_ok()
            );
        }
    }
    for good in [
        &b"\x1b%A\x1bnH\x0feA\x1b%@"[..], // ë, then primary A
        b"\x1b%A\x1bnH !\x1b%@",          // spacing accent, still G2
        b"\x1b%A\x1bo\x7f\x19H\x0feA\x1b%@",
        b"\x1b%A\x1bo\x7f\x19H\x0f A\x1b%@",
        b"\x1b%A\x1bo\x7f\x1b}\xc8\x0fe\xa1\x1b%@",
        b"\x1b%A\x1bn!\x1bo \x0f A\x1b%@",
    ] {
        assert!(
            VideotexString.from_contents(good, good.len()).is_ok(),
            "{good:?}"
        );
    }
    for bad in [
        &b"\x1b%A\x1bnHe\x1b%@"[..], // e is not primary under LS2
        b"\x1b%A\x1bo!\x19H \x1b%@", // mosaic blank is not SPACE
        b"\x1b%A\x1bnH\x0f\x1b%@",
        b"\x1b%A\x1bo!\x0f\x1b%@",
        b"\x1b%A\x1bn!\x1bn!\x1b%@",
        b"\x1b%A\x0fA\x1b%@",
        b"\x1b%A\x1bo!\xa1\x1b%@",
        b"\x1b%A\x1bo!\x0e!\x1b%@",
    ] {
        assert!(
            VideotexString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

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
    // Figures 8 and 63. §4.3.3 pairs columns 2–7 with 10–15 for this
    // operand only. Column 4 of G2 (and its column 12 spelling) is a mark.
    for (shift, columns) in [
        (0x19, [0xfffe_u16, 0xffff, 0, 0xffff, 0xffff, 0x7fff]),
        (0x1d, [0xffff, 0xffff, 0, 0x8000, 0xffff, 0xffff]),
    ] {
        for byte in 0..=u8::MAX {
            let column = match byte / 16 {
                col @ 2..=7 => Some(col - 2),
                col @ 10..=15 => Some(col - 10),
                _ => None,
            };
            let assigned = column
                .and_then(|i| columns.get(usize::from(i)))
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
            for operand in [mark, mark + 0x80] {
                let shifted = [27, 37, 65, 0x19, operand, base, 27, 37, 64];
                assert_eq!(
                    VideotexString
                        .from_contents(&shifted, shifted.len())
                        .is_ok(),
                    expected,
                    "{shifted:?}"
                );
            }
        }
    }
    // §5.2 example (diaeresis + e), blank mosaic, solid mosaic, then ordinary text.
    let mixed = b"\x1b-L\x0e0\x1b%A\x19He\x1d \x1d\x7f@\x1b%@1\x0f!";
    assert!(VideotexString.from_contents(mixed, mixed.len()).is_ok());
    // GL=mosaic and GR=supplementary: single-shift a high mosaic cell
    // unassigned in GR, then use both locks again, without reselecting them.
    let locked = b"\x1b%A\x1bo!\x1b}\xa1\x1d\xff\x7f\xd0\x1b%@";
    assert!(VideotexString.from_contents(locked, locked.len()).is_ok());
    for bad in [
        &b"\x1b%A\x1d\x1b%@"[..],
        b"\x1b%A\x19H\x1b%@",
        b"\x1b%A\x19\xc8\xe5\x1b%@",
        b"\x1b%A\x1d\xff\xa1\x1b%@",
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
