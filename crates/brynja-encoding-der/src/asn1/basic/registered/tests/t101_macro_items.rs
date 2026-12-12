use super::GeneralString;

const RESET: &[u8] = b"\x1b!K\x1f@@";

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
