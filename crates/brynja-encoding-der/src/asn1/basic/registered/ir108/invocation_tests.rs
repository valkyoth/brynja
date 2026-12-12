use crate::BasicType::VideotexString;

fn admits(items: &[u8]) -> bool {
    let wire = [&b"\x1b%A"[..], items, b"\x1b%@"].concat();
    VideotexString.from_contents(&wire, wire.len()).is_ok()
}

#[test]
fn all_picture_opcodes_have_the_same_grammar_in_either_half() {
    for opcode in 0xa0..=0xbf {
        let mut witnessed = false;
        // Include valid first fields for WAIT, DOMAIN and packed colours,
        // and a repeated diagonal move for incremental LINE/POLYGON.
        for field in [0xc0, 0xc1, 0xd5, 0xdc, 0xff] {
            for n in 0..=12 {
                let data = [field].repeat(n);
                let expected = admits(&[&[opcode][..], &data].concat());
                witnessed |= expected;
                let low = [field & 0x7f].repeat(n);
                let mut mixed = data.clone();
                for byte in mixed.iter_mut().skip(1).step_by(2) {
                    *byte &= 0x7f;
                }
                for operands in [&low, &mixed, &data] {
                    let wire = [&[0x0e, opcode & 0x7f][..], operands, b"\x0fA"].concat();
                    assert_eq!(admits(&wire), expected, "{opcode:x} {field:x} {n}");
                }
            }
        }
        assert!(witnessed, "missing admitted instruction {opcode:x}");
    }
}

#[test]
fn shift_out_preserves_independent_graphics_and_operand_boundaries() {
    for (items, valid) in [
        (&b"\x1b|\xff\x0e=\\A\xff\x87"[..], true), // WAIT then repeat a mosaic
        (b"\x1b|\xff\x0e=\\\xff", false),          // mosaic cannot finish WAIT
        (b"\x0e\xbd\xdc\xc1", false),              // SO must use GL
        (b"\x0e<\x0e<", false),
        (b"\x0e<\x87", false),
        (b"\x0e<\x0f \x87", true), // SPACE not RESET after SI
        (b"\x0e<\x19He", false),   // accent base cannot be a G1 cell
        (b"\x0e<\x19H\x0fe", true),
        (b"\x0e!@*AB\x1f@@A", true), // low DOMAIN sets one-byte coordinate width
        (b"\x0e<\x1b%@A\x1b%AA", false),
        (b"\x0e<\x1b%@A\x1b%A\x1f\xff@A", true),
        (b"\x0e<\x1bo\x7f\x87", true),    // LS3 replaces G1 in GL
        (b"\x1b|\xff\x0e<\x1b~=", false), // LS1R must use GR
        (b"\x1b|\xff\x0e<\x1b~\xbd\\A", true),
    ] {
        assert_eq!(admits(items), valid, "{items:?}");
    }
}

#[test]
fn interrupted_reset_dispatches_its_control_in_the_restored_state() {
    for first in (0x20..=0x7f).chain(0xa0..=0xff) {
        for (next, valid) in [
            (&b"\x0cA"[..], true),
            (b"\x87", false),
            (b"\x1c@@", true),
            (b"\x1c@", false),
            (b"\x19He", true),
            (b"\x19H", false),
        ] {
            let items = [&b"\x1bo!\x1b|\xff\x1f"[..], &[first], next].concat();
            assert_eq!(admits(&items), valid);
        }
    }
}

#[test]
fn macro_definitions_check_name_text_and_explicit_end_without_expansion() {
    for opcode in [0x80, 0x81, 0x82] {
        for byte in 0..=u8::MAX {
            assert_eq!(admits(&[opcode, byte, 0x85]), byte & 0x7f >= 0x20);
            assert_eq!(
                admits(&[opcode, b'!', byte, 0x85]),
                matches!(byte, 0x00..=0x0d | 0x10..=0x18 | 0x1a | 0x1e..=0x7f |
                    0x88..=0x90 | 0x95..=0x9f | 0xa0 | 0xb8 | 0xbc | 0xbe..=0xbf)
            );
        }
    }
    assert!(admits(b"\x80\xffhello\x85\x82\x7f\x85A\x87"));
    assert!(admits(b"\x1b|\xff\x80!abc\x85\xff\x87")); // GR unaffected
    for bad in [
        &b"\x80!abc"[..],
        b"\x80!a\x85\x87",
        b"\x81!x\x19H\x85",
        b"\x0e<\x82!abc\x85",
        b"\x80!a\x1b%@A\x1b%Ab\x85",
    ] {
        assert!(!admits(bad));
    }
}

#[test]
fn macro_boundaries_restore_stored_state_but_keep_presented_state() {
    for (code, live) in [(0x80, false), (0x81, true), (0x82, false)] {
        for intro in [&[code, b'!'][..], &[0x1b, code - 0x40, b'!']] {
            for boundary in [&b"\x85"[..], b"\x1bE", b"\x84A\x85", b"\x81!\x85"] {
                let check = |before: &[u8], data: &[u8], after: &[u8]| {
                    admits(&[before, intro, data, boundary, after].concat())
                };
                assert!(check(b"", b"A\x87\x19He\x1d\xff\x07", b"A"));
                // In the body, G2 is DRCS, not a pending supplementary accent.
                assert!(check(b"", b"\x1b.{\x19\xff\x19\xc8", b"A"));
                assert_eq!(check(b"", b"\x1b.{\x19\xff", b"\x19\xc8"), live);
                // Private NSR restores defaults inside the body, not in the caller.
                assert_eq!(check(b"\x1bo!", b"\x1f@@A", b"@"), live);
                // SET and LINE has two operands only at the new one-byte width.
                assert_eq!(check(b"", b"\xa1\xc0\xaa\xc1\xc2", b"\xaa\xc1\xc2"), live);
                assert_eq!(check(b"", b"\x1bo!", b"\x1b%@A\x1b%AA"), !live);
                for bad in [&b"\x87"[..], b"\x19H", b"\x1b.{", b"\xbd\xdc", b"\x1b%@"] {
                    assert!(!check(b"", bad, b""));
                }
            }
        }
    }
    // Drop the first snapshot before taking the next; definitions never nest.
    assert!(admits(b"\x80!\x1bo!\x82!@\x81!\x1bo!\x80!\x1f@@A\x85\x7f"));
    assert!(!admits(b"\x80!\x1bo!\x82!@\x81!\x1bo!\x80!\x1f@@A\x85@"));
}
