use super::{BasicError, GeneralString};

fn accepted(bytes: &[u8]) -> bool {
    GeneralString.from_contents(bytes, bytes.len()).is_ok()
}

#[test]
fn span_graphics_obey_the_designated_chart_in_both_invocation_areas() {
    for cell in 0..=u8::MAX {
        // All three candidates are inside an explicitly delimited IR 40
        // permutation. IR 13 is a 94-cell set; IR 109 has seven holes.
        let body = &[0x9e, cell, 0x9f];
        let katakana = [&b"\x1b(I!\x1b\"E"[..], body].concat();
        let left = [&b"\x1b-C\x0e!\x1b\"E"[..], body].concat();
        let right = [&b"\x1b-C\x1b~\xa1\x1b\"E"[..], body].concat();
        let assigned = !matches!(cell | 0x80, 0xa5 | 0xae | 0xbe | 0xc3 | 0xd0 | 0xe3 | 0xf0);
        assert_eq!(accepted(&katakana), (0x20..=0x5f).contains(&cell));
        assert_eq!(accepted(&left), (0x20..=0x7f).contains(&cell) && assigned);
        assert_eq!(
            accepted(&right),
            (0x20..=0x7e).contains(&cell) || cell >= 0xa0 && assigned
        );
    }
}

#[test]
fn span_switches_consume_graphics_and_preserve_the_outer_state() {
    for (wire, ok) in [
        (&b"\x1b\"C\x86\x1b(I!\x87_"[..], true),
        (b"\x1b\"C\x86\x1b(I!\x87\x60", false), // no implicit IR 6 restore
        (b"\x1b\"C\x86\x1b(I\x87", false),
        (b"\x1b\"C\x86\x1b$B$\x22\x87$\x22", true),
        (b"\x1b\"C\x86\x1b$B$\x87", false),
        (b"\x1b\"C\x86\x1b&@\x1b$Bt%\x87", true),
        (b"\x1b\"C\x86\x1b-A\x0e\x7f\x0fA\x87\x0e ", true),
        (b"\x1b-A\x0e!\x1b\"C\x86\x0f\x7f\x87", false), // LS0 to DELETE
        (b"\x1b\"C\x86\x1b-J\x1b~\xc2e\x87", true),
        (b"\x1b\"C\x86\x1b-J\x1b~\xc2\x87e", false),
        (b"\x1b\"C\x85\x1b-J\x1b~\xc2\x86e\x87", false),
        (b"\x1b\"C\x86X\x87\x94", false), // CCH sees the delimiter, not X
        (b"\x1b\"C\x86X\x87\x9b2b", false), // likewise REP
        (b"\x1b\"C\x86X\x96Y\x97\x87", false), // nested
        (b"\x1b\"B\x88X\x1b&@\x1b\"B\x8bY\x89", false), // C1 switch
        (b"\x1b\"B\x9eX\x9eY\x9f", false), // no implicit filing boundary
    ] {
        assert_eq!(accepted(wire), ok, "{wire:?}");
    }
}

#[test]
fn long_span_requires_its_last_delimiter_and_the_full_contents_budget() {
    let text = [b'X'; 4096];
    let mut wire = [&b"\x1b&@\x1b\"B\x9e"[..], &text].concat();
    assert!(!accepted(&wire));
    let short = wire.len();
    wire.push(0x9f);
    assert!(accepted(&wire));
    assert_eq!(
        GeneralString.from_contents(&wire, short).err(),
        Some(BasicError::ContentsLimit)
    );
}
