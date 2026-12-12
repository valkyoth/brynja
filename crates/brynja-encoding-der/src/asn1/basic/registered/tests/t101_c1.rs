use super::{GeneralString, KINDS};

const I: &[u8] = b"\x1b\"D";
const III: &[u8] = b"\x1b\"F";

fn accepts(parts: &[&[u8]]) -> bool {
    let bytes = parts.concat();
    GeneralString.from_contents(&bytes, bytes.len()).is_ok()
}

#[test]
fn syntax_i_parameter_domains_and_forward_repeat() {
    for (command, selectors) in [
        (0x8b, &b"ADE"[..]),
        (0x90, b"HIJKLMNOPQRSTUVWXYZ[\\]^_"),
        (0x91, b"@ABCDEFGO"),
        (0x92, b"@O"),
    ] {
        for b in 0..=u8::MAX {
            let valid = selectors.contains(&b);
            assert_eq!(accepts(&[I, &[command, b]]), valid);
            assert_eq!(accepts(&[I, &[0x81, command, b]]), valid);
        }
        assert!(!accepts(&[I, &[command]]));
    }
    for count in 0..=u8::MAX {
        for graphic in 0..=u8::MAX {
            assert_eq!(
                accepts(&[I, &[0x98, count, graphic]]),
                (0x40..=0x7f).contains(&count) && (0x21..=0x7e).contains(&graphic)
            );
        }
    }
    assert!(!accepts(&[I, b"\x98@"]));
    assert!(accepts(&[b"\x1b(I!", I, b"\x98@A"])); // assigned Katakana cell
    assert!(!accepts(&[I, b"\x81\x1b(vB\x98@A\x1b(ue"])); // unfinished accent
}

#[test]
fn photo_definitions_keep_names_bodies_and_delimiters_separate() {
    for cmd in 0x40..=0x42 {
        for b in 0..=u8::MAX {
            let end = b"\x95O";
            assert_eq!(
                accepts(&[I, &[0x95, cmd, b], end]),
                (0x20..=0x7f).contains(&b)
            );
            assert_eq!(
                accepts(&[I, &[0x95, cmd, b'!', b], end]),
                matches!(b, 0..=13 | 16..=26 | 28..=31 | 0x20..=0x7e | 0x80..=0x8a | 0x8e..=0x8f | 0x99..=0x9a | 0x9e..=0x9f)
            );
        }
        for next in 0x40..=0x42 {
            assert!(accepts(&[
                I,
                &[0x95, cmd, b' ', 0x95, next, 0x7f],
                b"A\x95O"
            ]));
        }
    }
    for b in 0..=u8::MAX {
        assert_eq!(
            accepts(&[I, &[0x95, b, b'A'], b"\x95O"]),
            (0x40..=0x42).contains(&b)
        );
    }
    for bad in [
        &b"\x95O"[..],
        b"\x95@",
        b"\x95@A",
        b"\x95@A\x95",
        b"\x95@A\x95B",
        b"\x95@A\x95C",
        b"\x95@A\x85",
        b"\x95@A\x1bUO",
        b"\x95@A\x95O\x95O",
    ] {
        assert!(!accepts(&[I, bad]));
    }
    for setup in [&b"\x1b(I!"[..], b"\x1b-A\x0e!"] {
        assert!(accepts(&[setup, I, b"\x95@\x7f\x95O"]));
        assert!(accepts(&[setup, I, b"\x95@\x7fA\x95O"]));
        assert!(!accepts(&[setup, I, b"\x95@\x7fA\x85"]));
    }
    assert!(accepts(&[b"\x1b(I!", I, b"\x90_\x91F_"]));
    assert!(!accepts(&[b"\x1b(I!", I, b"\x90_\x91F`"])); // subsequent byte still uses Katakana
    for body in [b"\x95@Axyz\x95O".as_slice(), b"\x90I\x91E"] {
        let value = [I, body].concat();
        for kind in KINDS {
            assert_eq!(
                kind.from_contents(&value, value.len()).is_ok(),
                kind == GeneralString
            );
        }
        assert!(
            GeneralString
                .from_contents(&value, value.len() - 1)
                .is_err()
        );
        assert!(!accepts(&[I, b"\x81\x1b(vB", body, b"\x1b(ue"])); // pending accent
    }
    let many = b"\x95@A".repeat(4096);
    assert!(accepts(&[I, &many, b"\x95O"]));
    assert!(!accepts(&[I, &many]));
}

#[test]
fn forward_repeat_requires_a_complete_operand_in_its_invoked_set() {
    for cell in 0..=u8::MAX {
        let assigned = !matches!(cell | 0x80, 0xa5 | 0xae | 0xbe | 0xc3 | 0xd0 | 0xe3 | 0xf0);
        for (setup, ok) in [
            (&b"\x1b(I!"[..], (0x21..=0x5f).contains(&cell)),
            (b"\x1b-C\x0e!", (0x20..=0x7f).contains(&cell) && assigned),
            (
                b"\x1b-C\x1b~\xa1",
                (0x21..=0x7e).contains(&cell) || cell >= 0xa0 && assigned,
            ),
        ] {
            assert_eq!(
                accepts(&[setup, I, &[0x98, 0x40, cell]]),
                ok,
                "{setup:?} {cell}"
            );
        }
    }
    for (setup, operand, ok) in [
        (&b"\x1b$B$\""[..], &b"$\""[..], true),
        (b"\x1b$B$\"", b"$", false),
        (b"\x1b$B$\"", b"$\x7f", false),
        (b"\x1b-J\x1b~\xa0", b"\xc2e", true), // GR accent, primary base
        (b"\x1b-J\x1b~\xa0", b"\xc2 ", true),
        (b"\x1b-J\x1b~\xa0", b"\xc2", false),
        (b"\x1b-J\x1b~\xa0", b"\xc2!", false),
        (b"\x1b-J\x1b~\xa0", b"\xc2\x1b(@e", false), // no look through a switch
        (b"\x1b-J\x1b~\xa0", b"\xcc\xc2e", false),   // more than one prefix
        (b"\x1b-J\x0e!", b"Be", false),              // e is in G1, not IR 6
        (b"\x1b-C\x0e!\x0fA", b"\xa1", false),       // saved is not invoked
        (b"\x1b(I!", b"\x1b(BA", false),
    ] {
        assert_eq!(
            accepts(&[setup, I, b"\x98\x7f", operand]),
            ok,
            "{setup:?} {operand:?}"
        );
    }
}

#[test]
fn syntax_iii_definitions_use_local_names_and_an_explicit_end() {
    for cmd in 0x80..=0x83 {
        for b in 0..=u8::MAX {
            assert_eq!(accepts(&[III, &[cmd, b, 0x85]]), (0x20..=0x7f).contains(&b));
            assert_eq!(
                accepts(&[III, &[cmd, b'A', b, 0x85]]),
                matches!(b, 0..=13 | 16..=26 | 28..=31 | 0x20..=0x7e | 0x88..=0x90 | 0x95..=0x9f)
                    || (cmd == 0x83 && b == 0x83)
            );
            assert_eq!(accepts(&[III, &[cmd, b'A', b'X', b]]), b == 0x85);
        }
        assert!(accepts(&[b"\x1b(I!", III, &[cmd, b'A', 0x85], b"_"]));
        assert!(accepts(&[b"\x1b(I!", III, &[cmd, b'A', b'X', 0x85]]));
        assert!(!accepts(&[b"\x1b(I!", III, &[cmd, b'A', b'x', 0x85]]));
        assert!(accepts(&[III, &[cmd, b'A', 0x1b, b'(', b'I', b'!', 0x85]]));
        assert!(!accepts(&[III, &[cmd, b'A', 0x1b, b'(', b'I', b'x', 0x85]]));
        let body = [III, &[cmd, b'A'], &[b'X'; 2048], &[0x85]].concat();
        assert!(accepts(&[&body]));
        assert!(GeneralString.from_contents(&body, body.len() - 1).is_err());
    }
    for b in 0..=u8::MAX {
        assert_eq!(accepts(&[III, &[0x84, b, 0x85]]), b"ABCD".contains(&b));
    }
    for invalid in [&b"\x84A\x7f\x85"[..], b"\x84A", b"\x83\xff\x85", b"\x85"] {
        assert!(!accepts(&[III, invalid]));
    }
}

#[test]
fn syntax_iii_repeat_needs_a_spacing_byte_from_the_registered_repertoire() {
    for count in 0..=u8::MAX {
        assert_eq!(
            accepts(&[III, &[0x90, b' ', 0x86, count]]),
            (0x40..=0x7f).contains(&count)
        );
    }
    assert!(accepts(&[III, b"\x90 \x87"]));
    assert!(accepts(&[III, b"\x90\x1b-A\x0e!\x0f \x87"]));
    for body in [
        &b"\x90\x1b(I!\x87"[..],
        b"\x90 \x86",
        b"\x90 \x86@\x87",
        b"\x90 \x87\x87",
        b"\x90\x1b-A\x0e \x87",
        b"\x90\x1b(vB \x87",
        b"\x90\x80 A\x85\x87",
        b"\x90 \x1b!K\x1c  \x87",
    ] {
        assert!(!accepts(&[III, body]), "{body:?}");
    }
    assert!(!accepts(&[b" ", III, b"\x87"])); // designation itself intervened
}

#[test]
fn repeat_checks_primary_supplementary_and_both_mosaic_areas() {
    for byte in 0..=u8::MAX {
        let mosaic = |cell| matches!(cell, 0xa0..=0xbf | 0xdf..=0xff);
        for (setup, ok) in [
            (&b"\x90"[..], (0x20..=0x7e).contains(&byte)),
            (b"\x90\x1b(|!", matches!(byte, 0x20..=0x3f | 0x50..=0x7e)),
            (
                b"\x90\x1b-}\x0e!",
                (0x20..=0x7f).contains(&byte) && mosaic(byte | 0x80),
            ),
            (
                b"\x90\x1b-}\x1b~\xa1",
                (0x20..=0x7e).contains(&byte) || mosaic(byte),
            ),
        ] {
            for repeat in [&b"\x86\x7f"[..], b"\x87"] {
                assert_eq!(
                    accepts(&[III, setup, &[byte], repeat]),
                    ok,
                    "{setup:?} {byte}"
                );
            }
        }
    }
    for (wire, ok) in [
        (&b"\x90\x1b-}\x0e\x20\x87"[..], true), // first cell in GL is a mosaic, not SPACE
        (b"\x90\x1b-}\x1b~\xff\x87", true),
        (b"\x90\x1b-}\x0e!\x0fA\x0e\x7f\x87", true), // restored G1
        (b"\x90\x1b(|!\x86@", true),
        (b"\x90\x1b-A\x0e!\x87", false), // not the Syntax III mosaic
        (b"\x90\x1b(@A\x87", false),     // not its primary set
        (b"\x90\x1b(|B\x1b(Be\x87", true), // repeat the IR 6 byte, not the accent
        (b"\x90\x1b$B$A\x87", false),    // last byte of a multibyte cell
    ] {
        assert_eq!(accepts(&[III, wire]), ok, "{wire:?}");
    }
}

#[test]
fn glyph_continuations_are_nameless_and_only_follow_a_glyph() {
    for byte in 0..=u8::MAX {
        let body = &b"\x83\x7fX\x83"[..];
        assert_eq!(
            accepts(&[III, body, &[byte, 0x85]]),
            matches!(byte, 0..=13 | 16..=26 | 28..=31 | 0x20..=0x7e | 0x83 | 0x88..=0x90 | 0x95..=0x9f)
        );
        assert_eq!(
            accepts(&[III, b"\x84A", &[byte, 0x85]]),
            matches!(byte, 0..=13 | 16..=26 | 28..=31 | 0x20..=0x7e | 0x88..=0x90 | 0x95..=0x9f)
        );
    }
    // At 7F the next slot wraps to 20; no second identifier is present.
    // An empty glyph body is independent of which G-set is in GL.
    let many = [0x83; 4096];
    assert!(accepts(&[b"\x1b(I!", III, b"\x83\x7f", &many, b"\x85"]));
    assert!(!accepts(&[III, b"\x83\x7f", &many]));
    assert!(accepts(&[b"\x1b(I!", III, b"\x83\x7f\x83A\x85"]));
    assert!(!accepts(&[b"\x1b(I!", III, b"\x83\x7f\x83a\x85"]));
    assert!(accepts(&[b"\x1b(I!", III, b"\x84AX\x85"]));
    assert!(!accepts(&[b"\x1b(I!", III, b"\x84Ax\x85"]));
    assert!(!accepts(&[III, b"\x84A\x83\x85"])); // after DEFX, DEFD needs a name
}

#[test]
fn next_definition_is_a_delimiter_and_must_be_valid_in_its_own_right() {
    let definitions: &[&[u8]] = &[b"\x80 A", b"\x81\x7f", b"\x82Zok", b"\x83A", b"\x84D"];
    for first in definitions {
        for next in definitions {
            assert!(accepts(&[III, first, next, b"\x85"]));
            assert!(!accepts(&[III, first, next])); // no final terminator
        }
        for cmd in 0x80..=0x84 {
            // A DEFD immediately following DEFD is nameless. SOH
            // is then body text, not an invalid slot identifier.
            assert_eq!(
                accepts(&[III, first, &[cmd, 0x01, 0x85]]),
                first.starts_with(&[0x83]) && cmd == 0x83
            );
            assert!(!accepts(&[III, first, &[cmd, 0x0e, 0x85]]));
        }
    }
    // Chaining is iterative even for thousands of consecutive definitions.
    let many = b"\x81A".repeat(4096);
    assert!(accepts(&[III, &many, b"\x85"]));
    assert!(!accepts(&[III, &many, b"\x84E\x85"]));
}

#[test]
fn switching_syntax_does_not_transfer_an_operand_or_a_control_meaning() {
    for body in [
        [I, b"\x98~X", III, b"\x90 \x86@\x9f"].concat(),
        [III, b"\x82~test\x85", I, b"\x8bE\x91G\x92O"].concat(),
    ] {
        for kind in KINDS {
            assert_eq!(
                kind.from_contents(&body, body.len()).is_ok(),
                kind == GeneralString
            );
        }
    }
    assert!(!accepts(&[I, b"\x98@", III, b"\x90"]));
    assert!(!accepts(&[III, b"\x81A", I, b"\x85"]));
    assert!(!accepts(&[III, b"\x90 \x86", I, b"\x81"]));
    assert!(!accepts(&[III, b"\x91@"])); // IR 133 FLC is reserved in IR 136
}

#[test]
fn repeat_follows_the_spacing_byte_not_the_definition_or_glyph() {
    const RESET: &[u8] = b"\x1b!K\x1f@@";
    for repeat in [b"\x87".as_slice(), b"\x86@", b"\x86\x7f"] {
        for accent in 0x40..=0x4f {
            for base in 0x21..=0x7e {
                let ordinary = [III, b"\x88\x1b(|", &[accent], b"\x1b(B", &[base]].concat();
                let reset = [RESET, &[0x19, accent, base]].concat();
                let valid = accepts(&[&ordinary]);
                assert_eq!(accepts(&[&reset]), valid);
                assert_eq!(accepts(&[&ordinary, repeat]), valid);
                assert_eq!(accepts(&[&reset, repeat]), valid);
            }
            assert!(accepts(&[III, b"\x88\x1b(|", &[accent], b" ", repeat]));
            assert!(accepts(&[RESET, &[0x19, accent], b" ", repeat]));
        }
        for name in 0x20..=0x7f {
            let glyph = [0x83, name, b'A', 0x85];
            let designate = [0x1b, b'-', b'{', name | 0x80];
            for setup in [III, RESET] {
                assert!(accepts(&[setup, &glyph]));
                assert!(!accepts(&[setup, &glyph, repeat]));
                assert!(!accepts(&[setup, &glyph, &designate, repeat]));
            }
            let alt = [b"\x1b%A".as_slice(), &glyph, &designate, repeat, b"\x1b%@"].concat();
            assert!(
                crate::BasicType::VideotexString
                    .from_contents(&alt, alt.len())
                    .is_ok()
            );
        }
    }
}

#[test]
fn receiver_no_op_does_not_authorize_sending_reserved_edcs() {
    for edc in 0x91..=0x94 {
        for setup in [III, b"\x1b!K\x1f@@"] {
            assert!(!accepts(&[setup, &[edc]]));
            assert!(!accepts(&[setup, b"\x81A", &[edc], b"X\x85"]));
        }
        for item in [&[edc][..], &[0x1b, edc - 0x40]] {
            let wire = [b"\x1b%A".as_slice(), item, b"\x1b%@"].concat();
            assert!(
                crate::BasicType::VideotexString
                    .from_contents(&wire, wire.len())
                    .is_err()
            );
        }
    }
}

#[test]
fn definition_names_do_not_install_unregistered_g_sets() {
    for setup in [b"".as_slice(), b"\x1b!K\x1f@@"] {
        for intro in [b"\x1b\"D\x95AA!\x95O".as_slice(), b"\x1b\"D\x95@A!\x95O"] {
            for intermediate in b")*+-./" {
                for separator in [b"".as_slice(), b" "] {
                    let escape = [b"\x1b".as_slice(), &[*intermediate], separator].concat();
                    assert!(!accepts(&[setup, intro, &escape, b"z\xc1"]));
                    assert!(!accepts(&[
                        setup,
                        intro,
                        b"\x1b\"F\x83A!\x85",
                        &escape,
                        b"{\xc1"
                    ]));
                }
            }
        }
    }
}
