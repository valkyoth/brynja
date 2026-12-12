use super::GeneralString;

const RESET: &[u8] = b"\x1b!K\x1f@@";

#[test]
fn graphic_changes_have_definition_local_or_presented_lifetimes() {
    for setup in [b"".as_slice(), RESET] {
        let iii: &[u8] = if setup == RESET { b"" } else { b"\x1b\"F" };
        for intro in [0x40, 0x41, 0x42, 0x80, 0x81, 0x82, 0x83, 0x84] {
            let photo = intro < 0x80;
            let c1: &[u8] = if photo { b"\x1b\"D\x95" } else { iii };
            let start = [setup, c1, &[intro, b'A']].concat();
            let end: &[u8] = if photo { b"\x95O" } else { b"\x85" };
            let chain: &[u8] = if photo { b"\x95@A" } else { b"\x80A" };
            let stored = matches!(intro, 0x40 | 0x42 | 0x80 | 0x82);
            for change in [b"\x1b(I!".as_slice(), b"\x1b$B$\""] {
                for (boundary, finish) in [(end, b"".as_slice()), (chain, end)] {
                    // 'x' is plain ASCII, but neither a Katakana graphic nor a whole two-byte cell.
                    assert_eq!(admits(&[&start, change, boundary, b"x", finish]), stored);
                    assert_eq!(admits(&[&start, change, boundary, change, finish]), stored);
                }
                assert!(!admits(&[&start, change, change, end]));
            }
            // Withdraw Greek G1 into the saved state. Redesignation must
            // still be necessary; a real shift, not its name, changes GL.
            let locked = b"\x1b-F\x0e!\x0fA";
            assert_eq!(
                admits(&[&start, locked, end, locked]),
                stored,
                "{intro:x}/{setup:?}"
            );
            assert!(!admits(&[&start, locked, b"\x0e$", end])); // IR 126 A4 hole
            assert!(admits(&[&start, locked, b"\x0e!\x0fA", end]));
            assert!(!admits(&[&start, b"\x1b$B$", end]));
        }
    }
}

#[test]
fn each_graphic_after_a_boundary_uses_the_retained_chart() {
    for setup in [b"".as_slice(), RESET] {
        let greek: &[u8] = if setup == RESET {
            b"\x1b-F\xa1"
        } else {
            b"\x1b-F\x1b~\xa1"
        };
        for intro in [0x40, 0x41, 0x42, 0x80, 0x81, 0x82, 0x83, 0x84] {
            let (c1, end): (&[u8], &[u8]) = if intro < 0x80 {
                (b"\x1b\"D\x95", b"\x95O")
            } else if setup == RESET {
                (b"", b"\x85")
            } else {
                (b"\x1b\"F", b"\x85")
            };
            let start = [setup, greek, c1, &[intro, b'A']].concat();
            let changes = b"\x1b(I!\x1b-C\xa1"; // IR 13 in GL and IR 109 in GR
            let stored = matches!(intro, 0x40 | 0x42 | 0x80 | 0x82);
            for byte in (0x21..=0x7e).chain(0xa0..=0xff) {
                let old = !matches!(byte, 0xa4 | 0xa5 | 0xaa | 0xae | 0xd2 | 0xff);
                let new = !matches!(
                    byte,
                    0x60..=0x7e | 0xa5 | 0xae | 0xbe | 0xc3 | 0xd0 | 0xe3 | 0xf0
                );
                assert_eq!(admits(&[&start, changes, &[byte], end]), new);
                assert_eq!(
                    admits(&[&start, changes, end, &[byte]]),
                    if stored { old } else { new }
                );
            }
        }
    }
}

#[test]
fn photo_shifts_require_live_slots_and_cannot_turn_picture_data_into_text() {
    for intro in 0x40..=0x42 {
        let start = [0x95, intro, b'A'];
        for (setup, change, valid) in [
            (b"".as_slice(), b"\x19!".as_slice(), true), // EM, then IR 6
            (b"\x1b!L\x07", b"\x19!", false),            // SS2 without a designated G2
            (RESET, b"\x19!", true),
            (RESET, b"\x1d\x7f", true),
            (RESET, b"\x1bn!\x1bo\x7f", true),
            (RESET, b"\x1b}\xa1\x1b|\xff", true),
            (RESET, b"\x1bk\xa4", false), // alternative-system lock
            (RESET, b"\x0e$\xc0", false), // picture instruction
            (RESET, b"\x19H", false),     // incomplete supplementary accent
            (b"\x1b!G\x1b(I!", b"\x0e!", false), // C0 is ESC-only
            (b"", b"\x1b-J\x1b~\xc2e", true),
            (b"", b"\x1b-J\x1b~\xc2", false),
        ] {
            assert_eq!(
                admits(&[setup, b"\x1b\"D", &start, change, b"\x95O"]),
                valid
            );
        }
    }
}

fn admits(parts: &[&[u8]]) -> bool {
    let b = parts.concat();
    GeneralString.from_contents(&b, b.len()).is_ok()
}

#[test]
fn photo_commands_use_their_own_selector_and_a_whole_graphic() {
    for setup in [b"".as_slice(), RESET] {
        for intro in 0x40..=0x42 {
            let start = [0x95, intro, b'!'];
            for byte in 0..=u8::MAX {
                for (command, valid) in [
                    (0x8b, matches!(byte, 0x41 | 0x44 | 0x45)),
                    (0x90, (0x48..=0x5f).contains(&byte)),
                    (0x91, matches!(byte, 0x40..=0x47 | 0x4f)),
                    (0x92, matches!(byte, 0x40 | 0x4f)),
                    (0x98, (0x40..=0x7f).contains(&byte)),
                ] {
                    assert_eq!(
                        admits(&[setup, b"\x1b\"D", &start, &[command, byte], b"A\x95O"]),
                        valid,
                        "{intro:x}/{command:x}/{byte:x}"
                    );
                }
            }
            let japanese = b"\x1b$B$\"";
            for (inside, ok) in [
                (b"\x98@$\"".as_slice(), true),
                (b"\x98@$", false),
                (b"\x98@\x90H", false),
                (b"\x91", false),
                (b"\x94", false),
            ] {
                assert_eq!(
                    admits(&[setup, japanese, b"\x1b\"D", &start, inside, b"\x95O"]),
                    ok
                );
            }
        }
    }
    // Inside a stored IR 136 macro the collection-time delimiter must
    // still be visible even when nested photo parsing consumed that byte.
    for (intro, stored) in [
        (0x80, true),
        (0x81, false),
        (0x82, true),
        (0x83, false),
        (0x84, false),
    ] {
        for cmd in 0x80..=0x85 {
            assert_eq!(
                admits(&[
                    RESET,
                    &[intro, b'A'],
                    b"\x1b\"D\x95@M",
                    &[cmd],
                    b"\x95O\x1b\"F\x85"
                ]),
                !stored
            );
        }
    }
    let chain = b"\x95@A\x81\x8bA\x91G\x98@X".repeat(4096);
    assert!(admits(&[b"\x1b\"D", &chain, b"\x95O"]));
    assert!(!admits(&[b"\x1b\"D", &chain, b"\x95@"]));
}

#[test]
fn backwards_repeat_cannot_borrow_a_name_selector_or_previous_definition() {
    for cmd in 0x80..=0x84 {
        let start = [cmd, b'A'];
        for count in 0..=u8::MAX {
            assert_eq!(
                admits(&[b"\x1b\"F", &start, b"\x88A\x86", &[count], b"\x85"]),
                (0x40..=0x7f).contains(&count)
            );
        }
        for (setup, body, ok) in [
            (b"".as_slice(), b"\x87".as_slice(), false),
            (b"", b"A\x88\x87", false),
            (b"", b"A\x86@\x87", false),
            (b"", b"A\x87\x87", false),
            (b"", b"A\x88B\x87", true),
            (b"", b" \x87", true),
            (b"\x1b-}\x0e!", b"\x7f\x87", true),
            (b"\x1b-}\x1b~\xff", b"\xff\x87", true),
            (b"\x1b-J\x1b~\xa0", b"\xc2e\x87", false),
            (b"\x1b$B$\"", b"$\"\x87", false),
            (b"\x1b(I!", b"A\x87", false),
            (b"\x1b(I!", b"A \x87", true),
        ] {
            assert_eq!(admits(&[setup, b"\x1b\"F", &start, body, b"\x85"]), ok);
        }
        assert!(!admits(&[b"\x1b\"F", &start, b"X\x80B\x87\x85"]));
    }
    assert!(!admits(&[b"\x1b\"F\x83AX\x83\x87\x85"])); // nameless glyph continuation
}
