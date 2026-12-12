use super::GeneralString;

fn admits(suffix: &[u8]) -> bool {
    let body = [b"\x1b!K\x1f@@".as_slice(), suffix].concat();
    GeneralString.from_contents(&body, body.len()).is_ok()
}

#[test]
fn c1_changes_use_the_selected_set_until_reset() {
    for (suffix, ok) in [
        (&b"\x1b\"F\x88"[..], false), // reset already designated IR 136
        (b"\x1b\"A", false),
        (b"\x1b\"AA\x81", false),
        (b"\x1b\"A\x9b2R", true),
        (b"\x1b\"A\x9b3R", false),
        (b"\x1b\"A\x81\x1b\"A\x86", false),
        (b"\x1b\"A\x81\x1b\"F\x80X\x85", true),
        (b"\x1b\"A\x81\x1f@@\x80X\x85", true),
        (b"\x1b\"A\x81\x1f@\x81", false), // interrupt is now DEFP without a name
        (b"\x1b\"C\x85X\x94", true),      // CCH after primary text
        (b"\x1b\"C\x85\xa4\xc0\x94", false), // CCH after a POINT
        (b"\x1b\"D\x95@X\x95O", true),    // empty photo definition
        (b"\x1b\"D\x98@A", true),
        (b"\x1b\"D\x98@\xa4\xc0", false), // no RPC of a picture opcode
        (b"\x1bo!\x1b\"D\x98@A", false),  // A is an unassigned mosaic cell
        (b"\x1b\"D\x95@XABC\x95O", true),
        (b"\x1b(I!\x1b\"D\x95@XABC\x95O", true),
        (b"\x1b(I!\x1b\"D\x95@XABc\x95O", false),
        (b"\x1b(I!\x1b\"D\x95@X\x95O", true), // empty needs no primary text
        (b"\x80X\x1b\"A\x81\x85", false),     // don't reinterpret a definition's END
        (b"\x1b\"H\x8b\x1b\"F\x86A", false),
        (b"\x1b\"H\x8b\x1b\"F\x88A\x86A", true),
        (b"\x1b&@\x1b\"B\x8b", true),
        (b"\x1b&@\x1b\"B", false),
    ] {
        assert_eq!(admits(suffix), ok, "{suffix:?}");
    }
}

#[test]
fn post_reset_spans_require_characters_from_the_live_registers() {
    for (suffix, ok) in [
        (&b"\x1b\"B\x88X\x89"[..], true),
        (b"\x1b\"B\x88\x89", false),
        (b"\x1b\"B\x88X", false),
        (b"\x1b\"B\x88\xa4\xc0\x89", false),
        (b"\x1b\"B\x88\x0e$\xc0\x89", false), // the same POINT via GL
        (b"\x1b-A\xa4\x1b\"B\x88\xa4\x89", true), // GR now Latin-1
        (b"\x1b\"B\x88\x1b$B$\x22\x89", true),
        (b"\x1b\"B\x88\x1b$B$\x89", false),
        (b"\x1b\"B\x88\x19He\x1d\x7f\x89", true), // accent and mosaic
        (b"\x1b\"B\x88\x19H\x89", false),
        (b"\x1b\"B\x88\x1b|\xff\x89", true),
        (b"\x1b\"B\x88\x1b|\xff\x1b~\xa4\xc0\x89", false), // picture, not text
        (b"\x1b\"B\x88\x1b\"A\x81\x89", false),
        (b"\x1b\"B\x88\x1f@@X\x89", false),
        (b"X\x1b\"B\x87Y", true), // filing join preserves the preceding character
        (b"X\x1b\"B\x87\xa4\xc0", false),
        (b"\xa4\xc0\x1b\"B\x87Y", false),
        (b"X\x1b\"B\x9eY", true), // cyclic permutation may run to the end
        (b"X\x1b\"B\x9e", false),
    ] {
        assert_eq!(admits(suffix), ok, "{suffix:?}");
    }
}
