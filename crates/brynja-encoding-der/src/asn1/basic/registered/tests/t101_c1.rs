use super::{GeneralString, KINDS};

const I: &[u8] = b"\x1b\"D";
const III: &[u8] = b"\x1b\"F";

fn accepts(parts: &[&[u8]]) -> bool {
    let bytes = parts.concat();
    GeneralString.from_contents(&bytes, bytes.len()).is_ok()
}

#[test]
fn syntax_i_parameter_domains_and_forward_repeat() {
    for (command, selectors) in [(0x8b, &b"ADE"[..]), (0x91, b"@ABDGO"), (0x92, b"@O")] {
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
    assert!(!accepts(&[b"\x1b(I!", I, b"\x98@A"])); // supported profile is IR 6
    assert!(!accepts(&[I, b"\x81\x1b(vB\x98@A\x1b(ue"])); // unfinished accent
}

#[test]
fn syntax_iii_definitions_use_local_names_and_an_explicit_end() {
    for cmd in 0x80..=0x82 {
        for b in 0..=u8::MAX {
            assert_eq!(accepts(&[III, &[cmd, b, 0x85]]), (0x20..=0x7f).contains(&b));
            assert_eq!(
                accepts(&[III, &[cmd, b'A', b, 0x85]]),
                (0x20..=0x7e).contains(&b)
            );
            assert_eq!(accepts(&[III, &[cmd, b'A', b'X', b]]), b == 0x85);
        }
        assert!(accepts(&[b"\x1b(I!", III, &[cmd, b'A', 0x85], b"_"]));
        assert!(!accepts(&[b"\x1b(I!", III, &[cmd, b'A', b'X', 0x85]]));
        assert!(!accepts(&[III, &[cmd, b'A', 0x1b, b'(', b'I', b'!', 0x85]]));
        let body = [III, &[cmd, b'A'], &[b'X'; 2048], &[0x85]].concat();
        assert!(accepts(&[&body]));
        assert!(GeneralString.from_contents(&body, body.len() - 1).is_err());
    }
    for b in 0..=u8::MAX {
        assert_eq!(accepts(&[III, &[0x84, b, 0x85]]), b"ABCD".contains(&b));
    }
    for invalid in [&b"\x84AX\x85"[..], b"\x84A", b"\x83A\x85", b"\x85"] {
        assert!(!accepts(&[III, invalid]));
    }
}

#[test]
fn syntax_iii_repeat_needs_a_literal_space_not_an_operand_byte() {
    for count in 0..=u8::MAX {
        assert_eq!(
            accepts(&[III, &[0x90, b' ', 0x86, count]]),
            (0x40..=0x7f).contains(&count)
        );
    }
    assert!(accepts(&[III, b"\x90 \x87"]));
    assert!(accepts(&[III, b"\x90\x1b-A\x0e!\x0f \x87"]));
    for body in [
        &b"\x90A\x87"[..],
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
fn next_definition_is_a_delimiter_and_must_be_valid_in_its_own_right() {
    let definitions: &[&[u8]] = &[b"\x80 A", b"\x81\x7f", b"\x82Zok", b"\x84D"];
    for first in definitions {
        for next in definitions {
            assert!(accepts(&[III, first, next, b"\x85"]));
            assert!(!accepts(&[III, first, next])); // no final terminator
        }
        for cmd in [0x80, 0x81, 0x82, 0x84] {
            assert!(!accepts(&[III, first, &[cmd, 0x01, 0x85]]));
        }
        assert!(!accepts(&[III, first, b"\x83A\x85"]));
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
