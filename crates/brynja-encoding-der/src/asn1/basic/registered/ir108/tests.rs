use crate::BasicType::*;

#[test]
fn selective_reset_checks_the_operand_count_without_resetting_graphic_locks() {
    for a in 0xc0..=u8::MAX {
        for b in 0xc0..=u8::MAX {
            let wire = [27, 37, 65, 0xa0, a, b, 27, 37, 64];
            assert!(VideotexString.from_contents(&wire, wire.len()).is_ok());
        }
    }
    for (wire, ok) in [
        (
            &b"\x1b%A\xa0\xa0\xff\xa0\xc0\xff\xbd\xdc\xdd\x1b%@"[..],
            true,
        ),
        (b"\x1b%A\xa0\xff\xff\xc0\x1b%@", false),
        (b"\x1b%A\x1bo!\xa0\xff\xff\x7f\x1b%@", true),
        (b"\x1b%AX\xa0\xff\x87\x1b%@", false),
        (b"\x1b%A\x1b|\xa0\x87\x1b%@", true), // mosaic graphic, not RESET
    ] {
        assert_eq!(VideotexString.from_contents(wire, wire.len()).is_ok(), ok);
    }
}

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
        b"\x1b%AA\x1bH\x87\x1b%@", // escaped REVERSE VIDEO is not repeatable text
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
                        kind == VideotexString && (assigned || matches!(byte, b' ' | 0x7f))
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
        b"\x1b%A\x1d!\x7f\x87\x1b%@", // DELETE cannot repeat
        b"\x1b%A\x19!\x0e!\x1b%@",
        b"\x1b%A\x1d!",
        b"\x1b%A\x19He\x1b%",
        b"\x1b%A\x1d!\x1b%@\x1b%A\x1d\x1b%@",
    ] {
        assert!(
            VideotexString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn reset_restores_both_inner_charts_but_not_the_outer_registers() {
    for row in (0x20..=0x7f).chain(0xa0..=0xff) {
        for col in (0x20..=0x7f).chain(0xa0..=0xff) {
            let body = [27, 37, 65, 31, row, col, 27, 37, 64];
            assert!(VideotexString.from_contents(&body, body.len()).is_ok());
        }
    }
    for (wire, ok) in [
        (
            &b"\x1b(I!\x1b%A\x1bo!\x1b}\xa1\x1f@\x7fA\xbd\xdc\xc1\x1b%@_"[..],
            true,
        ),
        (b"\x1b(I!\x1b%A\x1f@@A\x1b%@z", false),
        (b"\x1b%A\x1bo!\x1b}\xa1\x1f@@\xa1\x1b%@", false),
        (b"\x1b%A\x1bo!\x1f@@\x7f\x1b%@", true), // primary DELETE
        (b"\x1b%A\x1f@@\x87\x1b%@", false),
        (b"\x1b%A\x1bo!\x1f\xa0\xff@\x1b%@", true), // GL is primary again
        (b"\x1b%A\xa1\xc0\x1f\xff!\xaa\xc1\xc2\x1b%@", false), // DOMAIN reset to width 3
        (b"\x1b%A\x1f!\xff\x87\x1b%@", false),      // FF is not a preceding graphic
        (b"\x1b%A\x1f\x08A\x1b%@", true),
        (b"\x1b%A\x1f\x19He\x1b%@", true),
        (b"\x1b%A\x1f\x19H\x1b%@", false),
        (b"\x1b%A\x1f@\x1b%@", true), // ESC terminates the reset, then returns
    ] {
        assert_eq!(VideotexString.from_contents(wire, wire.len()).is_ok(), ok);
    }
}

#[test]
fn successive_segments_require_unambiguous_invocation_and_complete_items() {
    for (inner, default_at_exit) in [
        (&b"A"[..], true),
        (b"\x19He", true),
        (b"\x1d!", true),
        (b"\x1bo!\x0fA", true),
        (b"\x1b|\xff\x1f@@", true),
        (b"\x1bo!", false),
        (b"\x1b|\xff", false),
        (b"\x1bn!\x1b}\xa1", false),
    ] {
        for (next, reset) in [
            (&b"A"[..], false),
            (b"\x1f@@A", true),
            (b"\x1f\xff!A", true),
            (b"\x1f\x1d!", true),
        ] {
            let wire = [
                &b"\x1b(I!\x1b%A"[..],
                inner,
                b"\x1b%@_\x1b%A",
                next,
                b"\x1b%@_",
            ]
            .concat();
            for kind in [
                VideotexString,
                GeneralString,
                GraphicString,
                TeletexString,
                ObjectDescriptor,
            ] {
                assert_eq!(
                    kind.from_contents(&wire, wire.len()).is_ok(),
                    kind == VideotexString && (default_at_exit || reset)
                );
            }
        }
    }
    for tail in [&b"\x87"[..], b"\x19H", b"\x1fA!\x19H", b"", b"\x1b%AX"] {
        let wire = [&b"\x1b%AX\x1b%@\x1b%A"[..], tail, b"\x1b%@"].concat();
        assert!(VideotexString.from_contents(&wire, wire.len()).is_err());
    }
    let segments = b"\x1b%AX\x1b%@".repeat(512);
    assert!(
        VideotexString
            .from_contents(&segments, segments.len())
            .is_ok()
    );
    assert_eq!(
        VideotexString
            .from_contents(&segments, segments.len() - 1)
            .err(),
        Some(crate::BasicError::ContentsLimit)
    );
}

#[test]
fn wait_requires_pdi_numeric_data_and_does_not_make_an_operand_repeatable() {
    for byte in 0..=u8::MAX {
        for (instruction, valid) in [
            ([0xbd, byte, 0xff], byte == 0xdc),
            ([0xbd, 0xdc, byte], byte >= 0xc0),
        ] {
            let wire = [&b"\x1b%A"[..], &instruction, b"\x1b%@"].concat();
            assert_eq!(
                VideotexString.from_contents(&wire, wire.len()).is_ok(),
                valid
            );
        }
    }
    for (wire, ok) in [
        (
            &b"\x1b%A\xbd\xdc\xc0\xff\xbd\xdc\xdd\x07\x18\x1aA\x87\x1b%@"[..],
            true,
        ),
        (b"\x1b%A\xbd\xdc\xc0\xff\x87\x1b%@", false),
        (b"\x1b%A\xbd\xdc\x1b%@", false),
        (b"\x1b%A\xbd\xdc\x07\xc0\x1b%@", false),
        (b"\x1b%A\x1b}\xa1\xbd\xdc\xff\x1b%@", false), // not PDI in GR
        (b"\x1b%A\x1b|\xff\xbd\xdc\xc0\x1b%@", false),
        (b"\x1b%A\x1bo!\xbd\xdc\xff\x7f\x1b%@", true), // GL remains mosaic
    ] {
        assert_eq!(VideotexString.from_contents(wire, wire.len()).is_ok(), ok);
    }
}
