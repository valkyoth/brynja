use super::GeneralString;

fn admits(items: &[u8]) -> bool {
    let bytes = [b"\x1b!K\x1f@@".as_slice(), items].concat();
    GeneralString.from_contents(&bytes, bytes.len()).is_ok()
}

#[test]
fn primary_changes_preserve_graphics_and_use_the_new_control_meaning() {
    for (items, ok) in [
        (&b"\x1b!K\x07"[..], false),
        (b"\x1b!@X", false),
        (b"\x1b!@\x1b!D\x07", false),
        (b"\x1b!@\x1f", true), // separator, not NSR
        (b"\x1b!I\x1f@@", true),
        (b"\x1b!I\x1f@ ", false),
        (b"\x1b!J\x1f@@", false), // APA width needs display context
        (b"\x1b!A\x0e", true),    // rail, not a shift needing a graphic
        (b"\x1b!C\x0e", false),
        (b"\x1b!C\x0e$\xc0", true),           // POINT in GL
        (b"\x1b!A\x0e\x1b-A\x0e!", false),    // rail can't be an embedded LS1
        (b"\x1b!G\x1bn!\xc8", false),         // high byte is still pictorial data
        (b"\x1b!G\x1bn!H\x0fe", false),       // accent cannot consume SI under IR 104
        (b"\x1b!G\x1b\"A\x81", true),         // ESC first use of minimal C0
        (b"\x1b\"A\x81\x1b!@\x07\x86", true), // changing C0 doesn't reset C1
        (b"\x1b\"A\x81\x1b!@\x07\x1b!K\x1f@@\x86", false),
        (b"A\x1b!J\x12@", true),
        (b"\xa4\xc0\x1b!J\x12@", false), // picture operand is not a character
        (b"\x1b(@'\x1b!@\x08e", true),   // BS completes a national overstrike
        (b"\x1b(@'\x1b!@\x08x", true),
        (b"\x1b(R'\x1b!@\x08e", false),
        (b"\x1b(@'\x08x", true), // APB does not overstrike
        (b"\x1b!C\x0cX\x0b", true),
        (b"\x1b!C\x0c\xa4\xc0\x0b", false),
        (b"\x1b!C\x0c\x1b!@\x07\x0b", false),
        (b"\x80A\x1b!@\x07\x85", true),
        (b"\x1b!D\x1cHe", true),  // SS2, not APS
        (b"\x1b!F\x1cHe", false), // JIS CEX, not SS2
        (b"\x1b!B\x1d", true),    // standalone separator, not SS3
    ] {
        assert_eq!(admits(items), ok, "{items:?}");
    }
    let chain = b"\x1b!@\x1f\x1b!K\x1f@@".repeat(4096);
    assert!(admits(&chain)); // repeated restore/re-entry stays iterative
}

#[test]
fn each_single_shift_uses_its_own_introducer_and_operand_area() {
    for (set, shift, mosaic) in [
        (b'D', 28, false),
        (b'E', 25, false),
        (b'E', 29, true),
        (b'L', 25, false),
        (b'I', 25, false),
        (b'I', 29, true),
        (b'J', 25, false),
        (b'J', 29, true),
        (b'K', 25, false),
        (b'K', 29, true),
    ] {
        for b in 0..=u8::MAX {
            let cell = b & 0x7f;
            let spacing = if mosaic {
                matches!(cell, 0x20..=0x3f | 0x5f..=0x7f)
            } else {
                matches!(cell, 0x21..=0x3f | 0x50..=0x7e)
            };
            let item = [27, 33, set, shift, b];
            // First select IR 1 so that all changes are necessary.
            let body = [b"\x1b!@\x07".as_slice(), &item].concat();
            assert_eq!(
                admits(&body),
                spacing && (set == b'K' || b < 128) && (set != b'E' || (0x21..=0x7e).contains(&b)),
                "{set}/{shift}/{b}"
            );
        }
    }
}
