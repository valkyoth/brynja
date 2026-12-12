use super::GeneralString;

fn admits(suffix: &[u8]) -> bool {
    let body = [b"\x1b!K\x1f@@".as_slice(), suffix].concat();
    GeneralString.from_contents(&body, body.len()).is_ok()
}

#[test]
fn graphic_changes_use_the_lowest_slot_and_need_a_complete_graphic() {
    for (suffix, ok) in [
        (&b"\x1b(BA"[..], false), // primary already in G0
        (b"\x1b(|!", false),      // supplementary already in G2
        (b"\x1b-}\xa0", false),   // mosaic already in G3
        (b"\x1b(I!\x1b(I!", false),
        (b"\x1b(I!\x1b(BA\x87", true),
        (b"\x1b(I!\x87", false),   // Katakana is not an IR 136 repeat operand
        (b"\x1b(I! \x87", true),   // SPACE remains an ordinary repeatable space
        (b"\x1b(I!\x19HA", false), // Katakana is not the primary accent base
        (b"\x1b(I ", false),
        (b"\x1b(I\x7f", false),
        (b"\x1b$B$\x22", true),
        (b"\x1b$B$", false),
        (b"\x1b-A\xa0", true),
        (b"\x1b-A\x1b~\xa0", false), // G1 was already locked into GR
        (b"\x1b|\xff\x1b-A\x1b~\xa0", true),
        (b"\x1b|\xff\x1b-A\x1bm\xa0", false),
        (b"\x1b-A\x19!", false), // SS2 does not use newly designated G1
        (b"\x0e<\x1b(I\x0f ", false),
        (b"\x1b(I!\x1f@@A\x87", true),
    ] {
        assert_eq!(admits(suffix), ok, "{suffix:?}");
    }
}

#[test]
fn stored_and_presented_bodies_treat_graphic_designations_differently() {
    // The following backtick is valid in primary but not in Katakana.
    for (intro, restored) in [(0x80, true), (0x81, false), (0x82, true)] {
        for end in [&b"\x85"[..], b"\x80B!\x85"] {
            let body = [&[intro, b'A'][..], b"\x1b(I!", end, b"\x60"].concat();
            assert_eq!(admits(&body), restored);
        }
    }
}
