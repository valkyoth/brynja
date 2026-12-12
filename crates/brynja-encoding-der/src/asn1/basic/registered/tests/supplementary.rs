use super::{GeneralString, KINDS};

const REVISED: &[u8] = b"\x1b&@\x1b\"B";

#[test]
fn ir77_cursor_sequences_require_the_selected_set_and_complete_parameters() {
    let csi = &b"\x1b\"C\x9b"[..];
    for (params, relative, position) in [
        (&b""[..], true, true),
        (b"01", true, true),
        (b"0", true, true),
        (b"000", true, true),
        (b";", false, true),
        (b";12", false, true),
        (b"001;", false, true),
        (b"03;0004", false, true),
        (b"0;1", false, true),
        (b"1;00", false, true),
        (b"1;;", false, false),
        (b"1:2", false, false),
        (b"?2", false, false),
        (b"2 ", false, false),
    ] {
        for final_byte in 0..=u8::MAX {
            // Count, absolute column, and row/column have distinct arities.
            let expected = (relative && b"@ABCDEFILMPSTUVXYZaejk".contains(&final_byte))
                || (matches!(
                    params,
                    b"" | b"01" | b"0" | b"000" | b";" | b"001;" | b"0;1" | b"1;00" | b"1;;"
                ) && b"JKNO".contains(&final_byte))
                || (params == b"2 " && b"@ABCDEFHINOPQR".contains(&final_byte))
                || (relative && position && b"G`d".contains(&final_byte))
                || (position && b"HRf".contains(&final_byte));
            for prefix in [csi, b"\x1b\"C\x85A\x9b"] {
                // Fixed independent answers for the other 1983 functions.
                let additional: &[u8] = match params {
                    b"" | b"0" | b"000" => b"WgoinQmc",
                    b"01" => b"WgoinQmhlc",
                    b";" | b"001;" | b"0;1" | b"1;00" | b"1;;" => b"WgoinQmc",
                    b";12" => b"mc",
                    b"03;0004" => b"Wgoinmhlc",
                    _ => b"",
                };
                let repeat = relative && final_byte == b'b' && prefix != csi;
                let wire = [prefix, params, &[final_byte]].concat();
                for kind in KINDS {
                    assert_eq!(
                        kind.from_contents(&wire, wire.len()).is_ok(),
                        kind == GeneralString
                            && (expected || repeat || additional.contains(&final_byte)),
                        "{kind:?} {wire:?}"
                    );
                }
            }
        }
    }
    let check = |wire: &[u8]| GeneralString.from_contents(wire, wire.len()).is_ok();
    assert!(check(b"\x1b(I!\x1b\"C\x85\x9b01C\x9b;12H_"));
    assert!(!check(b"\x1b(I!\x1b\"C\x9b01C\x60")); // GL still Katakana.
    for partial in [&b""[..], b"1", b"1;", b"1;22"] {
        assert!(!check(&[csi, partial].concat()));
        assert!(!check(&[csi, partial, b"\x85A"].concat()));
    }
    assert!(!check(b"\x1b\"H\x9b01C")); // IR 107 has different CSI functions.
    assert!(!check(b"\x1b\"C\x85\x1b(vB\x9bA\x1b(ue")); // pending accent
    for final_byte in *b"EFGIYZ" {
        // The end of the function is exact: validate the next graphic under
        // the existing Katakana G0; never swallow it as more parameters.
        let body = [&b"\x1b(I!\x1b\"C\x9b012"[..], &[final_byte]].concat();
        assert!(check(&[&body[..], b"_"].concat()));
        assert!(!check(&[&body[..], b"`"].concat()));
        // IR 56 explicitly refers CSI to ISO 6429, just like IR 77.
        assert!(check(&[&b"\x1b\"@\x89\x9b"[..], &[final_byte]].concat()));
        assert!(!check(&[&b"\x1b\"E\x8a\x9b"[..], &[final_byte]].concat()));
        assert!(!check(
            &[&b"\x1b\"C\x85\x1b(vB\x9b"[..], &[final_byte], b"\x1b(ue"].concat()
        ));
    }
    let long = [csi, &[b'9'; 300], b"D"].concat();
    assert!(check(&long));
    assert!(GeneralString.from_contents(&long, long.len() - 1).is_err());
}

#[test]
fn ir77_edit_and_scroll_separate_counts_selectors_and_intermediates() {
    let csi = &b"\x1b\"C\x9b"[..];
    let valid = |parts: &[&[u8]]| {
        let contents = parts.concat();
        GeneralString
            .from_contents(&contents, contents.len())
            .is_ok()
    };
    for mode in 0..=u8::MAX {
        let digits = [
            b'0',
            b'0',
            b'0' + mode / 100,
            b'0' + mode / 10 % 10,
            b'0' + mode % 10,
        ];
        for final_byte in *b"JKNO" {
            assert_eq!(valid(&[csi, &digits, &[final_byte]]), mode <= 2);
            for (head, tail) in [(&b""[..], &b";2"[..]), (b"0;", b";1"), (b"2;;", b"")] {
                assert_eq!(valid(&[csi, head, &digits, tail, &[final_byte]]), mode <= 2);
            }
        }
    }
    for cmd in [&b"@"[..], b"P", b"X", b"L", b"M", b"S", b"T", b" @", b" A"] {
        for count in [&b""[..], b"0", b"009", &[b'9'; 300]] {
            assert!(valid(&[csi, count, cmd]));
        }
        for bad in [&b";"[..], b"1;2", b"?2", b"2:", b"2  "] {
            assert!(!valid(&[csi, bad, cmd]));
        }
    }
    assert!(valid(&[csi, b"2 B"])); // omitted trailing default
    for bad in [&b"2 "[..], b"2;; B", b"3J", b"12K", b"2;3N", b"?0O"] {
        assert!(!valid(&[csi, bad]));
    }
    // Completing a command neither consumes a following graphic nor resets
    // its repertoire. IR 13 admits 5F; 60 is not assigned.
    for cmd in [&b"02J"[..], b"009P", b"4 @"] {
        let setup = b"\x1b(I!";
        assert!(valid(&[setup, csi, cmd, b"_"]));
        assert!(!valid(&[setup, csi, cmd, b"`"]));
    }
}

#[test]
fn ir77_page_and_position_functions_keep_their_own_parameter_rules() {
    let csi = &b"\x1b\"C\x9b"[..];
    let check = |parts: &[&[u8]]| {
        let contents = parts.concat();
        GeneralString
            .from_contents(&contents, contents.len())
            .is_ok()
    };
    for (fields, count, axis, pair) in [
        (&b""[..], true, true, true),
        (b"009", true, true, true),
        (b"000", true, true, true),
        (b";", false, false, true),
        (b";09", false, false, true),
        (b"01;", false, false, true),
        (b"02;01", false, false, true),
        (b"02;00", false, false, true),
        (b"0;1", false, false, true),
        (b"1;2;", false, false, false),
        (b"?2", false, false, false),
    ] {
        for &cmd in b"UVae`dRf" {
            let expected = match cmd {
                b'U' | b'V' | b'a' | b'e' => count,
                b'`' | b'd' => axis,
                _ => pair,
            };
            assert_eq!(check(&[csi, fields, &[cmd]]), expected);
        }
    }
    // Same final, different C1 set: an IR 73 scrolling region requires two
    // fields, whereas an IR 77 page count cannot take a second field.
    assert!(check(&[b"\x1b\"A\x9b1;24U", csi, b"3U"]));
    assert!(!check(&[csi, b"1;24U"]));
    // A report is data: it can neither consume a following unassigned
    // Katakana graphic nor run inside a pending accent.
    assert!(check(&[b"\x1b(I!", csi, b"01;02R_"]));
    assert!(!check(&[b"\x1b(I!", csi, b"01;02R`"]));
    assert!(!check(&[b"\x1b\"C\x85\x1b(vB\x9b;f\x1b(ue"]));
    assert!(check(&[csi, &[b'9'; 300], b";2f"]));
}

#[test]
fn ir105_has_no_designated_single_shift_operand_in_general_string() {
    let accepts = |wire: &[u8]| GeneralString.from_contents(wire, wire.len()).is_ok();
    let ir105 = &b"\x1b\"G"[..];
    for setup in [
        &b""[..],            // initial G0 (IR 6)
        b"\x1b(I!",          // Katakana in G0
        b"\x1b-A\x1b~\xa1",  // Latin-1 in G1, invoked in GR
        b"\x1b-A\x0e!",      // same G1 invoked in GL
        b"\x1b-A\x0e!\x0fA", // G0 restored, G1 still designated
        b"\x1b\"@\x89",      // another C1 already designated
    ] {
        assert!(accepts(setup));
        assert!(!accepts(&[setup, ir105].concat()));
        for shift in [0x8e, 0x8f] {
            let shifted = [setup, ir105, &[shift]].concat();
            assert!(!accepts(&shifted));
            for byte in 0..=u8::MAX {
                assert!(!accepts(&[&shifted[..], &[byte]].concat()));
            }
        }
    }
    // Neither high-slot designation can be substituted for an available
    // lower one. Reject these independently of whether IR 105 was selected.
    for (shift, lock, high94, high96) in [(0x8e, b'n', b'*', b'.'), (0x8f, b'o', b'+', b'/')] {
        for higher in [[27, high94, b'I'], [27, high96, b'A']] {
            assert!(!accepts(&[&higher[..], &[27, lock, b'!']].concat()));
            assert!(!accepts(&[&higher[..], ir105, &[shift, b'!']].concat()));
        }
    }
    // These are not globally forbidden octets: under IR 56 both encode
    // standalone controls. Test context, not a byte blacklist.
    assert!(accepts(b"\x1b\"@\x8e\x8f"));
}

#[test]
fn c1_charts_are_scoped_at_first_and_subsequent_use() {
    let rows: &[(&[u8], &[u8], &[u8])] = &[
        (b"\x1b\"E", &[0x8a, 0x8b, 0x8c], &[0x8a]),
        (
            b"\x1b\"@",
            &[
                0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
                0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9c,
                0x9d, 0x9e, 0x9f,
            ],
            &[0x89],
        ),
        (b"\x1b\"B", &[], b"\x88a\x89"),
        (
            b"\x1b\"C",
            &[0x84, 0x85, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x93, 0x95],
            &[0x85],
        ),
        (REVISED, &[0x8b, 0x8c], &[0x8b]),
        (
            b"\x1b\"D",
            &[
                0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8e, 0x8f, 0x99,
                0x9a, 0x9e, 0x9f,
            ],
            &[0x81],
        ),
        (
            b"\x1b\"F",
            &[
                0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x95, 0x96, 0x97, 0x98, 0x99,
                0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
            ],
            &[0x88],
        ),
    ];
    for &(prefix, assigned, first_use) in rows {
        for kind in KINDS {
            for byte in 0..=u8::MAX {
                let wire = [prefix, &[byte]].concat();
                assert_eq!(
                    kind.from_contents(&wire, wire.len()).is_ok(),
                    kind == GeneralString && assigned.contains(&byte),
                    "{kind:?} {wire:?}"
                );
                if (0x80..=0x9f).contains(&byte) {
                    let later = [prefix, first_use, &[byte]].concat();
                    assert_eq!(
                        kind.from_contents(&later, later.len()).is_ok(),
                        kind == GeneralString && assigned.contains(&byte),
                        "{kind:?} {later:?}"
                    );
                }
            }
        }
        let repeated = [prefix, first_use, prefix, first_use].concat();
        assert!(
            GeneralString
                .from_contents(&repeated, repeated.len())
                .is_err()
        );
    }
}

#[test]
fn bibliographic_spans_and_revisions_do_not_bypass_graphic_validation() {
    for (prefix, starts) in [
        (&b"\x1b\"E"[..], &[0x88, 0x91, 0x93, 0x9c, 0x9e][..]),
        (b"\x1b\"B", &[0x88, 0x91, 0x95, 0x97, 0x9c, 0x9e]),
        (b"\x1b\"C", &[0x86, 0x96]),
        (REVISED, &[0x88, 0x91, 0x95, 0x97, 0x9c, 0x9e]),
    ] {
        for &open in starts {
            let end = open + 1;
            for b in 0..=u8::MAX {
                let wire = [prefix, &[open, b, end]].concat();
                assert_eq!(
                    GeneralString.from_contents(&wire, wire.len()).is_ok(),
                    (0x20..=0x7e).contains(&b)
                );
                let wire = [prefix, &[open, b'X', b]].concat();
                assert_eq!(
                    GeneralString.from_contents(&wire, wire.len()).is_ok(),
                    b == end
                );
            }
            let span = [prefix, &[open], b"A z", &[end]].concat();
            for (setup, ok) in [
                (&b""[..], true),
                (b"\x1b-A\x1b~\xa1", true),
                (b"\x1b-A\x0e!\x0fA", true),
                (b"\x1b-A\x0e!", true),
                (b"\x1b(I!", false),
                (b"\x1b$B$\x22", false),
            ] {
                let wire = [setup, &span].concat();
                assert_eq!(GeneralString.from_contents(&wire, wire.len()).is_ok(), ok);
            }
            for kind in KINDS {
                assert_eq!(
                    kind.from_contents(&span, span.len()).is_ok(),
                    kind == GeneralString
                );
            }
            let empty = [prefix, &[open, end]].concat();
            assert!(GeneralString.from_contents(&empty, empty.len()).is_err());
        }
    }
    for (wire, ok) in [
        (
            &b"\x1b\"B\x88x\x89\x1b&@\x1b\"B\x8b\x1b\"B\x88y\x89"[..],
            true,
        ),
        (b"\x1b&@\x1b\"B\x8b\x1b\"B\x8b", false),
        (b"\x1b\"@B\x8b", false),
        (b"\x1b&@\x1b\"A\x81", false),
        (b"\x1b&@\x1b\"B", false),
        (b"\x1b\"G\x8eA", false),
        (b"\x1b\"G\x8fA", false),
        (b"\x1b\"D\x8bA", true), // T.101 I double height, not an IR 124 partial line
        (b"\x1b\"D\x8bB", false),
        (b"\x1b\"F\x86A", false),
        (b"\x1b\"B\x88A\x1b(I!\x89", true),
        (b"\x1b\"B\x88A\x1b(I`\x89", false),
        (b"\x1b\"D\x81\x1b(vB\x8f\x1b(ue", false),
    ] {
        assert_eq!(
            GeneralString.from_contents(wire, wire.len()).is_ok(),
            ok,
            "{wire:?}"
        );
    }
}
