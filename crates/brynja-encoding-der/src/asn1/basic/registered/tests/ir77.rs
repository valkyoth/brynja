use super::{GeneralString, KINDS};

const CSI: &[u8] = b"\x1b\"C\x9b";

#[test]
fn command_strings_require_the_registered_bytes_and_exact_terminator() {
    for opener in [0x90, 0x9d, 0x9e, 0x9f] {
        let start = [27, b'"', b'C', opener];
        assert!(accepts(&[&start, b"\x9c"])); // framing only
        for b in 0..=u8::MAX {
            let ok = b"\x08\t\n\x0b\x0c\r ".contains(&b) || b.is_ascii_graphic();
            assert_eq!(accepts(&[&start, &[b, 0x9c]]), ok);
            assert_eq!(accepts(&[&start, b"x", &[b], b"y\x9c"]), ok);
        }
        for tail in [
            &b""[..],
            b"text",
            b"text\x07",
            b"text\x1b\\",
            b"x\x9by\x9c",
            b"x\x9c\x9c",
            b"x\x9c\x94",
            b"x\x9c\x9b3b",
        ] {
            assert!(!accepts(&[&start, tail]));
        }
        for kind in KINDS {
            let bytes = [&start[..], b"\x08 \x0d~\x9cA"].concat();
            assert_eq!(
                kind.from_contents(&bytes, bytes.len()).is_ok(),
                kind == GeneralString
            );
        }
    }
    assert!(!accepts(&[b"\x1b\"C\x9c"])); // ST alone
}

#[test]
fn command_strings_do_not_reassign_registers_or_finish_pending_graphics() {
    // The ~ is a legal command byte but not a letter in the selected Katakana set.
    let chart = b"\x1b(I!\x1b\"C\x9d";
    assert!(accepts(&[chart, b"~\x09\x9c!"]));
    assert!(!accepts(&[chart, b"~\x09\x9c~"]));
    assert!(!accepts(&[b"\x1b\"C\x85\x1b(vB\x9dtext\x9ce"]));
    assert!(accepts(&[b"\x1b\"C\x86A\x9dtext\x9c\x87"]));
    assert!(!accepts(&[b"\x1b\"C\x86\x9dtext\x9c\x87"])); // command bytes aren't area text
    let payload = [b'X'; 4096];
    let bytes = [&b"\x1b\"C\x90"[..], &payload, b"\x9c\x9eok\x9c"].concat();
    assert!(GeneralString.from_contents(&bytes, bytes.len()).is_ok());
    assert!(
        GeneralString
            .from_contents(&bytes, bytes.len() - 1)
            .is_err()
    );
}

#[test]
fn all_58_table_entries_have_a_witness_and_no_unassigned_final_does() {
    // ISO 6429:1983 Tables 2 and 3. Include a graphic predecessor for REP.
    for (intermediate, finals) in [
        (
            &b""[..],
            &b"@ABCDEFGHIJKLMNOPQRSTUVWXYZ`abcdefghijklmno"[..],
        ),
        (b" ", b"@ABCDEFGHINOPQR"),
    ] {
        for code in 0x40..=0x7e {
            let found = [&b""[..], b"1", b"1;", b";1", b"1;2"]
                .iter()
                .any(|params| accepts(&[b"\x1b\"C\x85X\x9b", params, intermediate, &[code]]));
            assert_eq!(found, finals.contains(&code), "{intermediate:?} {code}");
        }
    }
}

#[test]
fn teletex_and_parallel_videotex_do_not_inherit_iso6429_extensions() {
    use crate::{BasicType::TeletexString, BasicType::VideotexString, GeneralStringProfile};
    let selectors = b"1;22;3;3;4;24;9;29;26;".repeat(4096);
    let valid = [b"\x9b".as_slice(), &selectors, b"4m"].concat();
    let mut invalid = [b"\x9b".as_slice(), &selectors, b"0m"].concat();
    for byte in *b"025" {
        if let [.., last, _] = invalid.as_mut_slice() {
            *last = byte;
        }
        assert!(
            TeletexString
                .from_contents(&invalid, invalid.len())
                .is_err()
        );
    }
    assert!(TeletexString.from_contents(&valid, valid.len()).is_ok());
    assert!(
        TeletexString
            .from_contents(&valid, valid.len() - 1)
            .is_err()
    );
    assert!(accepts(&[b"\x1b\"H", &valid]));
    for tail in [
        &b"\x9b?4m"[..],
        b"\x9b9;17 D",
        b"\x9b1j",
        b"\x9b2 O",
        b"\x9b!p",
        b"\x1b# A",
        b"\x1b#!A",
        b"\x1b5",
        b"\x1b/",
        b"\x9bB",
    ] {
        for kind in [TeletexString, VideotexString] {
            assert!(kind.from_contents(tail, tail.len()).is_err());
        }
        for select in [b"\x1b\"H", b"\x1b\"A"] {
            let body = [select.as_slice(), tail].concat();
            assert!(
                GeneralStringProfile::STANDARD
                    .with_private_iso6429()
                    .from_contents(&body, body.len())
                    .is_err()
            );
        }
    }
}

#[test]
fn cancel_requires_a_complete_graphic_not_a_control_or_partial_character() {
    for graphic in [
        &b" "[..],
        b"A",
        b"\x1b(I!",
        b"\x1b$B$\x22",
        b"\x1b-A\x1b~\xa1",
    ] {
        assert!(accepts(&[b"\x1b\"C\x93", graphic, b"\x94"]));
        assert!(!accepts(&[b"\x1b\"C\x93", graphic, b"\x94\x94"]));
    }
    for body in [
        &b"A\x1b\"C\x94"[..],
        b"\x1b\"C\x95\x94",
        b"\x1b\"C\x93A\x7f\x94",
        b"\x1b\"C\x93\x86A\x87\x94",
        b"\x1b\"C\x93\x1b(vB\x94\x1b(ue",
    ] {
        assert!(!accepts(&[body]), "{body:?}");
    }
}

fn accepts(parts: &[&[u8]]) -> bool {
    let contents = parts.concat();
    GeneralString
        .from_contents(&contents, contents.len())
        .is_ok()
}

#[test]
fn selector_domains_match_the_registered_edition() {
    // Enumerate the named values independently of the parser's ranges.
    let cases: &[(&[u8], &[u8])] = &[
        (b"W", &[0, 1, 2, 3, 4, 5, 6]),
        (b"g", &[0, 1, 2, 3, 4]),
        (b"o", &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
        (b"n", &[0, 1, 2, 3, 4, 5, 6]),
        (b"i", &[0, 1, 2, 3, 4, 5, 6, 7]),
        (b"Q", &[0, 1, 2, 3]),
        (
            b"h",
            &[
                1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21,
            ],
        ),
        (
            b"l",
            &[
                1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21,
            ],
        ),
        (
            b"m",
            &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 39, 40, 41, 42, 43, 44, 45,
                46, 47, 49,
            ],
        ),
        (b" F", &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
        (b" H", &[0, 1, 2, 3, 4, 5]),
        (b" I", &[1, 2, 3, 4]),
        (b" O", &[1, 2]),
    ];
    for &(command, values) in cases {
        for n in 0..=u8::MAX {
            let digits = [b'0', b'0' + n / 100, b'0' + n / 10 % 10, b'0' + n % 10];
            assert_eq!(accepts(&[CSI, &digits, command]), values.contains(&n));
            // Same rules apply to later fields; checking only the first
            // or last digit/selector must not be sufficient.
            assert_eq!(
                accepts(&[CSI, b"1;", &digits, b";1", command]),
                values.contains(&n)
            );
        }
        for params in [&b""[..], b"0", b"1;;1", b"1;", b";1"] {
            assert_eq!(accepts(&[CSI, params, command]), values.contains(&0));
        }
        for bad in [&b"?1"[..], b"1:2", b"1;>", b"1000", b"2;;999;1"] {
            assert!(!accepts(&[CSI, bad, command]));
        }
    }
    let many = b"31;1;".repeat(300);
    assert!(accepts(&[CSI, &many, b"m"]));
    assert!(!accepts(&[CSI, &many, b"38m"])); // 38 reserved in this edition.
    let wire = [CSI, &many, b"m"].concat();
    assert!(GeneralString.from_contents(&wire, wire.len() - 1).is_err());
}

#[test]
fn typesetting_fields_and_registry_boundaries() {
    for (fields, gsm, font, increment) in [
        (&b""[..], true, true, false),
        (b";", true, true, false),
        (b"0;0", true, true, false),
        (b"3;", true, true, false),
        (b"09;000", true, true, false),
        (b"10;", true, false, false),
        (b";200", true, true, false),
        (b"7;42", true, true, true),
        (b"0;10", true, true, false),
        (b"1", true, true, false),
        (b"10;20;", false, false, false),
    ] {
        for (command, expected) in [(b" B", gsm), (b" D", font), (b" G", increment)] {
            assert_eq!(accepts(&[CSI, fields, command]), expected);
        }
    }
    for command in [b" C", b" E"] {
        for (fields, expected) in [
            (&b""[..], false),
            (b"000", false),
            (b"001", true),
            (b"1;", false),
            (b"1;2", false),
            (&[b'9'; 300], true),
        ] {
            assert_eq!(accepts(&[CSI, fields, command]), expected);
        }
    }
    assert!(accepts(&[CSI, b"000c"]));
    for id in [&b"1c"[..], b";c", b"0;5c", b"001;42 D"] {
        assert!(accepts(&[CSI, id]));
    }
    for bad in [&b"?0c"[..], b"1:2c", b"10;42 D", b"1;42; D"] {
        assert!(!accepts(&[CSI, bad]));
    }
    // Exact boundary and type: a completed command cannot consume a
    // following Katakana hole or enable IR 77 on any other string type.
    for cmd in [&b"2;47m"[..], b"2;3 G", b"6n", b"c", b"1;3 I"] {
        let body = [&b"\x1b(I!"[..], CSI, cmd].concat();
        for kind in KINDS {
            assert_eq!(
                kind.from_contents(&body, body.len()).is_ok(),
                kind == GeneralString
            );
        }
        assert!(accepts(&[&body, b"_"]));
        assert!(!accepts(&[&body, b"`"]));
    }
}

#[test]
fn repeat_needs_a_complete_preceding_graphic_and_never_expands() {
    let initial = b"\x1b\"C\x85";
    for operand in [
        &b"A"[..],
        b" ",
        b"\x1b(I!",
        b"\x1b$B$\x22",
        b"\x1b-A\x1b~\xa1",
    ] {
        assert!(accepts(&[initial, operand, b"\x9b", &[b'9'; 300], b"b"]));
        assert!(!accepts(&[initial, operand, b"\x9b1;2b"]));
    }
    for bad in [
        &b"\x1b\"C\x9bb"[..],
        b"A\x1b\"C\x9bb",
        b"\x1b\"C\x85\x9bb",
        b"\x1b\"C\x85A\x7f\x9bb",
        b"\x1b\"C\x85A\x9b2b\x9b2b",
        b"\x1b\"C\x85\x1b(vB\x9b2b\x1b(ue",
        b"\x1b\"C\x85A\x08\x9bb",
    ] {
        assert!(!accepts(&[bad]), "{bad:?}");
    }
}

#[test]
fn iso6429_registered_defaults_private_envelopes_and_repetition() -> Result<(), &'static str> {
    use crate::GeneralStringProfile as Profile;
    let normal = Profile::STANDARD;
    let agreed = normal.with_private_iso6429();
    let wide = Profile::for_ir134(65, 65)
        .ok_or("display")?
        .with_private_iso6429();
    for setup in [&b""[..], b"\x1b!K\x1f@@"] {
        for chart in [&b"\x1b\"C"[..], b"\x1b\"@"] {
            for (tail, standard, private) in [
                (b"\x9b0;00H\x9b0000G\x9b00f".as_slice(), true, true),
                (b"\x9b2j\x9b3k\x9b0 P\x9b Q\x9b R", true, true),
                (b"\x9b1;3;0009 N\x9b1;2 O", true, true),
                (b"\x9b N", false, false),
                (b"\x9b1;00 N", false, false),
                (b"\x9b1; O", false, false),
                (b"\x9b3 O", false, false),
                (b"\x9b2;3 P", false, false),
                (b"\x9b0;3;21;29;39;49m", true, true),
                (b"\x9b10o\x9b21h\x9b21l", true, true),
                (b"\x9b9;426 D\x9b77c", true, true),
                (b"\x9b5 I", false, false), // not in the 1984 size unit table
                (b"\x9b26m", false, false),
                (b"\x9b?1;2h", false, true),
                (b"\x9b>?<:3;4 O", false, true),
                (b"\x9b4;5 !/p", false, true),
                (b"\x9b?1 J", false, false), // reserved standard final
                (b"\x9b?1!m", false, false),
                (b"\x9b?1\x7f", false, false),
                (b"\x9b?1/", false, false),
                (b"\x9b2?1h", false, false),
                (b"\x9b2:1~", false, false),
                (b"\x9b?1;\x1bh", false, false),
                (b"\x9b0m\x9b3b", false, false),
                (b"\x9b0m \x9b3b", true, true),
            ] {
                let wire = [setup, chart, tail].concat();
                for (p, ok) in [(normal, standard), (agreed, private), (wide, private)] {
                    assert_eq!(
                        p.from_contents(&wire, wire.len()).is_ok(),
                        ok,
                        "{p:?} {wire:?}"
                    );
                    assert!(p.from_contents(&wire, wire.len() - 1).is_err());
                }
            }
        }
        // Single-octet private functions need the same prior agreement.
        // IR 56 assigns these positions to presentation attributes instead.
        for code in [0x91, 0x92] {
            for (chart, public) in [(b'C', false), (b'@', true)] {
                let wire = [setup, &[27, 34, chart, code]].concat();
                assert_eq!(accepts(&[&wire]), public);
                assert!(agreed.from_contents(&wire, wire.len()).is_ok());
            }
        }
    }
    for (wire, ok) in [
        (b"\x1b!J\x1fAA\x1b\"C\x91".as_slice(), false),
        (b"\x1b!J\x1fAAAA\x1b\"C\x91", true),
        (b"\x1b!J\x1fAAAA\x1b\"C\x91\x9b2b", false),
    ] {
        assert_eq!(wide.from_contents(wire, wire.len()).is_ok(), ok);
        assert!(agreed.from_contents(wire, wire.len()).is_err());
    }
    Ok(())
}

#[test]
fn selected_positions_can_be_guarded_without_counting_a_command_as_text() {
    for (tail, ok) in [
        (&b"\x86\x96X\x97\x87"[..], true),
        (b"\x96\x86X\x97\x87", true),
        (b"\x96\x86X\x87", false),
        (b"\x86\x96X\x87\x87", false),
        (b"\x86\x86X\x87\x87", false),
        (b"\x86A\x96\x9b31m\x97\x87", false),
        (b"\x86A\x96\x9b31mB\x97\x87", true),
        (b"\x96\x9b0;4H\x90x\x9c\x97", false),
        (b"\x96\x9b0;4H\x90x\x9cY\x97", true),
    ] {
        assert_eq!(accepts(&[b"\x1b\"C", tail]), ok, "{tail:?}");
    }
    for shift in [0x8e, 0x8f] {
        for cell in 0..=u8::MAX {
            let item = [shift, cell];
            let assigned = if shift == 0x8e {
                matches!(cell,0x21..=0x3f|0x50..=0x7e)
            } else {
                matches!(cell,0x21..=0x3f|0x5f..=0x7e)
            };
            assert!(!accepts(&[b"\x1b\"C", &item]));
            assert_eq!(
                accepts(&[b"\x1b!K\x1f@@\x1b\"C\x86", &item, b"\x9b2b\x87"]),
                assigned
            );
        }
    }
}
