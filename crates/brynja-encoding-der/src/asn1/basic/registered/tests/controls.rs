use super::{GeneralString, KINDS, TeletexString, VideotexString};

#[test]
fn supplementary_controls_follow_the_current_registration() {
    for kind in KINDS {
        for b in 0..=u8::MAX {
            let first = [27, b'"', b'H', b];
            assert_eq!(
                kind.from_contents(&first, first.len()).is_ok(),
                kind == GeneralString && [139, 140].contains(&b)
            );
        }
    }
    // Both initial and explicitly selected IR 107 must parse the same CSI.
    // Each tuple gives the final, whether SP precedes it and the permitted digits.
    for digit in b'0'..=b'9' {
        for end in 0..=u8::MAX {
            for space in [false, true] {
                let accepted = [
                    (b'm', false, &b"01349"[..]),
                    (b'J', true, b"01236789"),
                    (b'K', true, b"0123456"),
                    (b'L', true, b"012345678"),
                    (b'S', true, b"01"),
                    (b'e', true, b"026"),
                    (b'B', true, b"0"),
                ]
                .iter()
                .any(|&(f, s, digits)| f == end && s == space && digits.contains(&digit));
                let short = [155, digit, end];
                let long = [155, digit, b' ', end];
                let wire: &[u8] = if space { &long } else { &short };
                let tagged_short = [27, b'"', b'H', 155, digit, end];
                let tagged_long = [27, b'"', b'H', 155, digit, b' ', end];
                let tagged: &[u8] = if space { &tagged_long } else { &tagged_short };
                assert_eq!(
                    TeletexString.from_contents(wire, wire.len()).is_ok(),
                    accepted
                );
                assert_eq!(
                    GeneralString.from_contents(tagged, tagged.len()).is_ok(),
                    accepted
                );
            }
        }
    }
    for bad in [
        &b"\x1b\x22H"[..],
        b"\x1b\x22H\x9b",
        b"\x1b\x22H\x9b4",
        b"\x1b\x22H\x9b0 ",
        b"\x1b\x22H\x9b04m",
        b"\x1b\x22H\x9b m",
        b"\x1b\x22H\x9bL",
        b"\x1b\x22H\x9b4m\x81",
        b"\x1b\x22H\x9b31m",
        b"\x1b\x22H\x9b0;4m",
        b"\x1b\x22H\x8b\x1b\x22H\x8c",
        b"\x1b\x22A\x81\x1b\x22H\x8b\x81",
        b"\x1b\x22H\x8b\x1b\x22A\x9b4m",
        b"\x1b\x22H\x9b6A",
        b"\x1b(vB\x1b\x22H\x8b\x1b(ue",
        b"\x1b\x22H\x8b\x1b(vB\x8c\x1b(ue",
    ] {
        assert!(GeneralString.from_contents(bad, bad.len()).is_err());
    }
    // C0, G0 and G1 retain their meanings when C1 changes twice.
    let mixed =
        b"\x1b!E\x1a\x1b(I!\x1b-S\x1b~\xe0\x1b\x22A\x81\x1b\x22H\x8b_\x8c\x1b\x22A\x9b6A\xe1\x1a";
    assert!(GeneralString.from_contents(mixed, mixed.len()).is_ok());
    assert!(GeneralString.from_contents(b"\x8b", 1).is_err());
}

#[test]
fn teletex_defaults_lists_and_optional_page_commands() {
    let check = |suffix: &[u8], accepted| {
        let t = [&b"\x9b"[..], suffix].concat();
        let g = [&b"\x1b\x22H"[..], &t].concat();
        for (kind, body) in [(TeletexString, t.as_slice()), (GeneralString, g.as_slice())] {
            assert_eq!(
                kind.from_contents(body, body.len()).is_ok(),
                accepted,
                "{kind:?} {body:?}"
            );
        }
    };
    for suffix in [
        &b"m"[..],
        b" J",
        b" K",
        b" L",
        b" S",
        b" e",
        b" B",
        b"15 J",
        b"3;4m",
        b"26;22;23;24;29m",
        b";50 B",
        b"100;200 B",
        b"0;0 B",
        b"100 B",
        b"100; B",
        b"2 eA\x9bm",
    ] {
        check(suffix, true);
    }
    for suffix in [
        &b""[..],
        b" ",
        b"4 J",
        b"5 J",
        b"16 J",
        b"01 J",
        b"2 S",
        b"3 e",
        b"50;100 B",
        b"100;150 B",
        b"100;050 B",
        b"100;50; B",
        b";4m",
        b"4;m",
        b"3;;4m",
        b"4;0m",
        b"4;24m",
        b"4;4m",
        b"2;4m",
        b"4:3m",
        b"22;23;24;26;29;m",
        b"3;4",
        b"3;4 m",
        b"31m",
        b"3;\x9b4m",
    ] {
        check(suffix, false);
    }
    // Test every pairing of the listed rendition parameters without using
    // the implementation's masks. A list can address each aspect only once.
    let groups: &[&[&[u8]]] = &[
        &[b"1", b"22"],
        &[b"3", b"23"],
        &[b"4", b"24"],
        &[b"9", b"29"],
        &[b"26"],
    ];
    for (i, &left) in groups.iter().enumerate() {
        for (j, &right) in groups.iter().enumerate() {
            for &a in left {
                for &b in right {
                    check(&[a, b";", b, b"m"].concat(), i != j);
                }
            }
        }
    }
    for n in 0u8..100 {
        let digits = [b'0' + n / 10, b'0' + n % 10, b' ', b'J'];
        check(&digits, (10..=15).contains(&n));
    }
    let fields: &[&[u8]] = &[b"", b"0", b"00", b"50", b"050", b"100", b"150", b"200"];
    for &line in fields {
        for &character in fields {
            let ok = matches!(line, b"" | b"0" | b"100")
                && matches!(character, b"" | b"0" | b"50" | b"100" | b"200");
            check(&[line, b";", character, b" B"].concat(), ok);
        }
    }
    for kind in KINDS {
        let bare = b"\x9b3;4m";
        assert_eq!(
            kind.from_contents(bare, bare.len()).is_ok(),
            kind == TeletexString
        );
        let explicit = b"\x1b\x22H\x9b3;4m";
        assert_eq!(
            kind.from_contents(explicit, explicit.len()).is_ok(),
            kind == GeneralString
        );
    }
}

#[test]
fn primary_controls_follow_the_current_registration() {
    // Enumerate the first byte after designation, not only known-good controls.
    for kind in KINDS {
        for b in 0..=u8::MAX {
            let select = [27, b'!', b'E', b];
            let restore = [27, b'!', b'E', 26, 27, b'!', b'@', b];
            let ir106 = [8, 10, 12, 13, 26].contains(&b);
            let ir1 = [7, 8, 9, 10, 11, 12, 13, 28, 29, 30, 31].contains(&b);
            assert_eq!(
                kind.from_contents(&select, select.len()).is_ok(),
                kind == GeneralString && ir106
            );
            assert_eq!(
                kind.from_contents(&restore, restore.len()).is_ok(),
                kind == GeneralString && ir1
            );
        }
    }
    for body in [
        &b"\x1b!E"[..],
        b"\x1b!@\x07",
        b"\x1b!E\x08\x1b!E\x08",
        b"\x1b!E\x08\x07",
        b"\x1b!E\x1a\x1b!@\x07\x1a",
        b"\x1b!E\x1b!@\x07",
        b"\x1b!E\x19A",
        b"\x1b!M\x07",
        b"\x1b(vB\x1b!E\x08\x1b(ue",
    ] {
        assert!(GeneralString.from_contents(body, body.len()).is_err());
    }
    // The change to C0 must not change Katakana G0, Hebrew G1 or IR 73 C1.
    let mixed = b"\x1b(I!\x1b-S\x1b~\xe0\x1b\x22A\x81\x1b!E\x1a_\xe1\x89\x1b!@\x1f";
    assert!(GeneralString.from_contents(mixed, mixed.len()).is_ok());
    for b in [7, 28, 29, 30, 31] {
        // A control octet is data, but cannot split a pending Videotex accent.
        let body = [27, b'(', b'|', b'B', b, 27, b'(', b'u', b'e'];
        assert!(VideotexString.from_contents(&body, body.len()).is_err());
    }
}

#[test]
fn primary_registration_charts_and_immediate_use() {
    let rows: &[(u8, &[u8])] = &[
        (b'A', &[7, 8, 9, 10, 13, 14, 15, 24, 29, 30, 31]),
        (b'B', &[29, 30]),
        (b'C', &[7, 8, 9, 10, 13, 17, 18, 19, 24, 29, 30, 31]),
        (b'D', &[7, 8, 9, 10, 11, 12, 13, 29, 30, 31]),
        (b'F', &[7, 8, 9, 10, 11, 12, 13, 29, 30, 31]),
        (b'G', &[]),
        (b'H', &[7, 8, 9, 10, 11, 12, 13, 28, 29, 30, 31]),
        (b'I', &[7, 8, 9, 10, 11, 12, 13, 24, 30]),
        (b'J', &[0, 8, 9, 10, 11, 12, 13, 17, 20, 24, 30]),
        (b'K', &[7, 8, 9, 10, 11, 12, 13, 24, 26, 30]),
        (b'L', &[7, 8, 9, 10, 11, 12, 13, 28, 29, 30, 31]),
    ];
    for &(selector, standalone) in rows {
        for kind in KINDS {
            for byte in 0..=u8::MAX {
                let wire = [27, b'!', selector, byte];
                assert_eq!(
                    kind.from_contents(&wire, wire.len()).is_ok(),
                    kind == GeneralString && standalone.contains(&byte),
                    "{kind:?} {wire:?}"
                );
            }
        }
    }
    // IR 104 contains only ESC. Its first use must itself be parsed, not
    // swallowed: a graphic designation still needs an assigned operand.
    for (wire, ok) in [
        (&b"\x1b!G\x1b(I!"[..], true),
        (b"\x1b!G\x1b-S\x1b~\xe0", true),
        (b"\x1b!G\x1b", false),
        (b"\x1b!G\x1b(I", false),
        (b"\x1b!G\x1b(I\x7f", false),
        (b"\x1b!G\x1b(B!", false),
        (b"\x1b!G\x1b(I!\x08", false),
        (b"\x1b!G\x1b!G", false),
        (b"\x1b!B\x1d\x1e", true),
        (b"\x1b!B\x1d\x1f", false),
    ] {
        for kind in KINDS {
            assert_eq!(
                kind.from_contents(wire, wire.len()).is_ok(),
                ok && kind == GeneralString
            );
        }
    }
}

#[test]
fn primary_escape_first_use_rechecks_registers_and_operands() {
    for selector in b'@'..=b'L' {
        // IR 1 starts designated: move away before testing the switch back.
        let setup: &[u8] = if selector == b'@' { b"\x1b!E\x1a" } else { b"" };
        let prefix = [setup, &[27, b'!', selector]].concat();
        for (tail, ok) in [
            (&b"\x1b(I!"[..], true),            // G0
            (b"\x1b-A\x1b~\xa1", true),         // G1
            (b"\x1b$B\x24\x22", true),          // multibyte G0
            (b"\x1b&@\x1b$B\x74\x25", true),    // revised G0
            (b"\x1b\"H\x8b", true),             // C1
            (b"\x1b&@\x1b\"B\x8b", true),       // revised C1
            (b"\x1b(B!", false),                // already designated
            (b"\x1b-A\xa1", false),             // not invoked
            (b"\x1b$B\x24", false),             // incomplete cell
            (b"\x1b\"H\x89", false),            // unassigned C1 control
            (b"\x1b&@\x1b\"B", false),          // unused revised set
            (b"\x1b&@\x1b\"H\x8b", false),      // unknown revision
            (b"\x1b\"H\x8b\x1b\"H\x8b", false), // redundant C1
            (b"\x1b!D\x07", false),             // unused C0 chain
            (b"\x1b%AA\x1b%@", false),          // other coding system
        ] {
            let wire = [&prefix[..], tail].concat();
            for kind in KINDS {
                assert_eq!(
                    kind.from_contents(&wire, wire.len()).is_ok(),
                    ok && kind == GeneralString,
                    "{kind:?} {wire:?}"
                );
            }
        }
    }
    // Keep live assignments across both switches. With G1 in GL, using
    // a new G0 needs LS0 from the *new* primary set. IR 26 has it; IR 7
    // assigns lower rail to the same byte. C1 never changes GL.
    for (wire, ok) in [
        (&b"\x1b-A\x0e!\x1b!C\x1b(I\x0f!"[..], true),
        (b"\x1b-A\x0e!\x1b!A\x1b(I\x0f!", false),
        (b"\x1b(I!\x1b-A\x0e!\x1b!B\x1b\"H\x8b\x60", true),
        (b"\x1b(I!\x1b!B\x1b\"H\x8b\x60", false),
        (b"\x1b\"H\x8b\x1b!B\x1b\"H\x8b", false),
        (b"\x1b(I!\x1b!B\x1b(I!", false),
        (b"\x1b-A\x1b~\xa1\x1b!B\x1b-A\x1b~\xa1", false),
    ] {
        assert_eq!(GeneralString.from_contents(wire, wire.len()).is_ok(), ok);
    }
}

#[test]
fn locking_shifts_belong_to_the_active_primary_set() {
    for (prefix, shifts) in [
        (&b"\x1b!A\x07"[..], false),
        (b"\x1b!B\x1d", false),
        (b"\x1b!G\x1b(I!", false),
        (b"\x1b!H\x07", false),
        (b"\x1b!C\x07", true),
        (b"\x1b!D\x07", true),
        (b"\x1b!E\x1a", true),
        (b"\x1b!F\x07", true),
        (b"\x1b!I\x07", true),
        (b"\x1b!J\x08", true),
        (b"\x1b!K\x07", true),
        (b"\x1b!L\x07", true),
    ] {
        // New G1, saved G1, active G1, and replacement of inactive G0.
        for (setup, tail) in [
            (&b""[..], &b"\x1b-S\x0e\x60"[..]),
            (b"\x1b-S\x0e\x60\x0fA", b"\x0e\x60"),
            (b"\x1b-S\x0e\x60", b"\x0fA"),
            (b"\x1b-S\x0e\x60", b"\x1b(I\x0f!"),
        ] {
            // When G1 is active in GL, immediately use IR 104's ESC for
            // a new G1 designation (no LS0 needed to establish the state).
            let c0: &[u8] = if setup.ends_with(b"\x0e\x60") && prefix.starts_with(b"\x1b!G") {
                b"\x1b!G\x1b-A!"
            } else {
                prefix
            };
            let established = [setup, c0].concat();
            assert!(
                GeneralString
                    .from_contents(&established, established.len())
                    .is_ok()
            );
            let wire = [setup, c0, tail].concat();
            // IR 7's rail selectors never invoke a set. At an ordinary
            // control boundary they and the following graphic are legal;
            // they cannot serve as the required first use of a designation.
            // 60 is valid in IR 6, but 41 in GL of Hebrew IR 138 is a hole.
            let rail_then_graphic = c0.starts_with(b"\x1b!A") && tail == b"\x0e\x60";
            assert_eq!(
                GeneralString.from_contents(&wire, wire.len()).is_ok(),
                shifts || rail_then_graphic,
                "{wire:?}"
            );
        }
    }
    for (wire, ok) in [
        (&b"\x1b-S\x0e\x60\x1b!C\x0fA"[..], true),
        (b"\x1b-S\x0e\x60\x0fA\x1b!C\x0e\x60", true),
        (b"\x1b-S\x0e\x60\x1b!A\x0fA", false),
        (b"\x1b!C\x0fA", false),
    ] {
        assert_eq!(GeneralString.from_contents(wire, wire.len()).is_ok(), ok);
    }
}

#[test]
fn newspaper_type_controls_preserve_graphic_state_and_bytes() {
    let accepts = |wire: &[u8]| GeneralString.from_contents(wire, wire.len()).is_ok();
    // Katakana G0 ends at 5F; Latin-1 G1 in GL admits 60. In IR 7
    // neither upper nor lower rail changes which chart decodes that byte.
    for (setup, ok) in [(&b"\x1b(I!"[..], false), (b"\x1b(I!\x1b-A\x0e!", true)] {
        for control in [14, 15] {
            assert_eq!(accepts(&[setup, b"\x1b!A", &[control, 0x60]].concat()), ok);
        }
    }
    // Subsequent use under each chart, including the reserved boundary
    // between typography and an instruction or an operand-bearing super-shift.
    for (selector, assigned) in [
        (b'A', &b"\x07\x08\x09\x0a\x0d\x0e\x0f\x18\x1d\x1e\x1f"[..]),
        (
            b'C',
            &b"\x07\x08\x09\x0a\x0d\x11\x12\x13\x18\x1d\x1e\x1f"[..],
        ),
    ] {
        for b in 0..=31 {
            assert_eq!(accepts(&[27, 33, selector, 7, b]), assigned.contains(&b));
        }
        for b in assigned {
            let interrupted = [
                27, 33, selector, 7, 27, 40, b'v', b'B', *b, 27, 40, b'u', b'e',
            ];
            assert!(!accepts(&interrupted));
        }
    }
}

#[test]
fn t101_addresses_consume_exactly_two_set_specific_operands() {
    let accepts = |wire: &[u8]| GeneralString.from_contents(wire, wire.len()).is_ok();
    for (set, op) in [(b'I', 28), (b'I', 31), (b'K', 28)] {
        let coord = |b| match set {
            b'I' => (64..128).contains(&b),
            _ => (32..128).contains(&b) || b >= 160,
        };
        for r in 0..=u8::MAX {
            assert!(!accepts(&[27, 33, set, op, r]));
            for c in 0..=u8::MAX {
                let expected = coord(r) && coord(c);
                assert_eq!(accepts(&[27, 33, set, op, r, c]), expected);
                assert_eq!(accepts(&[27, 33, set, 7, op, r, c, b'A']), expected);
            }
        }
        for kind in KINDS {
            let wire = [27, 33, set, op, 64, 127];
            assert_eq!(
                kind.from_contents(&wire, wire.len()).is_ok(),
                kind == GeneralString
            );
        }
        // A cursor address is not graphic data: the two operands can be
        // outside the active Katakana chart, but the next graphic cannot.
        let mut wire = [27, 40, b'I', 33, 27, 33, set, op, 127, 127, 95];
        assert!(accepts(&wire));
        wire[10] = 96;
        assert!(!accepts(&wire));
        assert!(!accepts(&[
            27, 33, set, 7, 27, 40, b'v', b'B', op, 64, 64, 27, 40, b'u', b'e'
        ]));
    }
    // Neither II nor III accepts an initial repeat without a graphic.
    for set in *b"JK" {
        assert!(!accepts(&[27, 33, set, 18, 64, 64]));
    }
}

#[test]
fn primary_single_shifts_cannot_borrow_a_lower_graphic_register() {
    // IR 36 and 140 assign SS2 at different positions. T.101 assigns both
    // SS2 and SS3. None designates a set into the required register.
    for (selector, shift) in [
        (b'D', 28),
        (b'L', 25),
        (b'I', 25),
        (b'I', 29),
        (b'J', 25),
        (b'J', 29),
        (b'K', 25),
        (b'K', 29),
    ] {
        for setup in [&b""[..], b"\x1b(I!", b"\x1b-A\x1b~\xa1", b"\x1b-A\x0e!"] {
            for byte in 0..=u8::MAX {
                let wire = [setup, &[27, 33, selector, shift, byte]].concat();
                assert!(GeneralString.from_contents(&wire, wire.len()).is_err());
            }
        }
    }
}

#[test]
fn ir134_repeat_needs_a_complete_preceding_graphic_and_one_count() {
    let ok = |wire: &[u8]| GeneralString.from_contents(wire, wire.len()).is_ok();
    // Each prefix ends in a complete graphic (or not), regardless of
    // whether its last byte numerically looks like a graphic.
    for (prefix, graphic) in [
        (&b"\x1b!J\x00A"[..], true),
        (b"A\x1b!J", true), // immediately-used C0 designation after text
        (b"\x1b!J\x11 ", true),
        (b"\x1b!J\x11\x1b(@'", true),
        (b"\x1b!J\x11\x1b$B$\x22", true),
        (b"\x1b!J\x11\x1b(vB\x1b(ue", true),
        (b"\x1b!J\x11\x1b-A\x1b~\xff", true),
        (b"\x1b!J\x11\x1b-A\x1b~\xff\xa1", true),
        (b"\x1b!J\x11\x1b-A\x0e\x7f", true),
        (b"\x1b!J\x11\x1b-A\x0e!\x7f", true),
        (b"\x1b!J\x11\x1b-A\x0e!\x0fA\x0e!", true),
        (b"\x1b!J\x11\x1b-A\x0e!\x0f ", true),
        (b"\x1b!J", false),
        (b"\x1b!J\x11", false),
        (b"\x1b!J\x11A\x7f", false),
        (b"\x1b!J\x11\x1b-A\x0e!\x0f\x7f", false),
        (b"\x1b!J\x11\x1b(vB", false),
        (b"\x1b!J\x11\x1b-J\x1b~\xc2", false),
        (b"\x1b!I\x1cAA\x1b!J", false),
        (b"\x1b!J\x11\x1b\"C\x9b01C", false),
        (b"\x1b!J\x11A\x12A", false),
    ] {
        assert!(!ok(&[prefix, &[18]].concat()));
        for count in 0..=u8::MAX {
            assert_eq!(
                ok(&[prefix, &[18, count]].concat()),
                graphic && (64..128).contains(&count),
                "{prefix:?} {count}"
            );
        }
    }
    for kind in KINDS {
        let body = b"A\x1b!J\x12\x7fB\x12@";
        assert_eq!(
            kind.from_contents(body, body.len()).is_ok(),
            kind == GeneralString
        );
        assert!(kind.from_contents(body, body.len() - 1).is_err());
    }
}
