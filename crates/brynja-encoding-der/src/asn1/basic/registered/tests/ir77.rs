use super::{GeneralString, KINDS};

const CSI: &[u8] = b"\x1b\"C\x9b";

#[test]
fn all_51_table_entries_have_a_witness_and_no_unassigned_final_does() {
    // ECMA-48:1979 Tables 2 and 3. Include a graphic predecessor for REP.
    for (intermediate, finals) in [
        (&b""[..], &b"@ABCDEFGHIJKLMNOPQRSTUVWXYZ`abcdefghilmno"[..]),
        (b" ", b"@ABCDEFGHI"),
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
fn selector_domains_match_the_1979_edition() {
    // Enumerate the named values independently of the parser's ranges.
    let cases: &[(&[u8], &[u8])] = &[
        (b"W", &[0, 1, 2, 3, 4, 5, 6]),
        (b"g", &[0, 1, 2, 3, 4]),
        (b"o", &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
        (b"n", &[0, 1, 2, 3, 4, 5, 6]),
        (b"i", &[0, 1, 2, 3, 4, 5, 6, 7]),
        (b"Q", &[0, 1, 2, 3]),
        (
            b"h",
            &[1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19],
        ),
        (
            b"l",
            &[1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19],
        ),
        (
            b"m",
            &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 30, 31, 32,
                33, 34, 35, 36, 37, 40, 41, 42, 43, 44, 45, 46, 47,
            ],
        ),
        (b" F", &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
        (b" H", &[0, 1, 2, 3, 4, 5]),
        (b" I", &[1, 2, 3, 4, 5]),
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
        (b";200", true, false, false),
        (b"7;42", true, false, true),
        (b"0;10", true, false, false),
        (b"1", false, false, false),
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
    for bad in [&b"1c"[..], b";c", b"?0c", b"0;5c", b"001;42 D"] {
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
