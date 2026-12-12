use super::GeneralString;

const RESET: &[u8] = b"\x1b!K\x1f@@";

fn ok(parts: &[&[u8]]) -> bool {
    let b = parts.concat();
    GeneralString.from_contents(&b, b.len()).is_ok()
}

#[test]
fn photo_collection_and_presentation_must_agree_on_the_delimiter() {
    for setup in [b"".as_slice(), RESET] {
        for kind in 0x40..=0x42 {
            let header = [setup, b"\x1b\"D\x95", &[kind, b'A']].concat();
            for byte in 0x20..=0x7e {
                // In IR 73, 95 is a display attribute and this byte is text.
                // Only four second bytes delimit in the collection grammar.
                assert_eq!(
                    ok(&[&header, b"\x1b\"A\x95", &[byte], b"\x1b\"D\x95O"]),
                    kind == 0x41 || !matches!(byte, 0x40..=0x42 | 0x4f)
                );
            }
            // Check across consumption of an entire command, not just between
            // items: a foreign area opener uses 95 followed by its first letter.
            assert_eq!(
                ok(&[&header, b"\x1b\"B\x95A\x96\x1b\"D\x95O"]),
                kind == 0x41
            );
            assert!(!ok(&[&header, b"\x1b\"B\x88A\x1b\"D\x95O"]));
            assert!(!ok(&[&header, b"\x1b\"A\x88\x95O"])); // wrong active C1 at EOF
            assert!(!ok(&[&header, b"\x1b\"F\x80B\x85\x1b\"D\x95O"])); // foreign nesting
        }
    }
}

#[test]
fn primary_switches_bind_operands_and_preserve_macro_scope() {
    for intro in [0x40, 0x41, 0x42, 0x80, 0x81, 0x82, 0x83, 0x84] {
        let photo = intro < 0x80;
        let start = [
            if photo {
                b"\x1b\"D\x95".as_slice()
            } else {
                b"\x1b\"F"
            },
            &[intro, b'A'],
        ]
        .concat();
        let end: &[u8] = if photo { b"\x95O" } else { b"\x85" };
        let stored = matches!(intro, 0x40 | 0x42 | 0x80 | 0x82);
        for (middle, valid) in [
            (b"A\x1b!J\x12\x7f".as_slice(), true), // C0 designation does not break adjacency
            (b"\x1b!J\x12\x7f", false),            // name isn't a graphic
            (b"\x1b!C\x0cTEXT\x0b", true),
            (b"\x1b!C\x0c\x0b", false),
            (b"\x1b!C\x0cTEXT", false),
            (b"\x1b!K\x1c\xa0\xff", true), // actual two-octet APS
            (b"\x1b!K\x1c\xa0", false),
            (b"\x1b!K\x1f@@", false), // do not hand the caller's suffix to a reset
            (b"\x1b!E\x1b!I\x07", false), // unused C0
            (b"\x1b!G\x1b(I!", true), // ESC is IR 104's only control
            (b"\x1b!G\x07", false),
            (b"\x1b!G\x1b(I!\x0e!", false),
            (b"\x1b!J\x00\x1b!@\x07", true),
        ] {
            assert_eq!(ok(&[&start, middle, end]), valid, "{intro:x}/{middle:?}");
        }
        assert_eq!(ok(&[&start, b"\x1b!E\x1a", end, b"\x07"]), stored);
        assert_eq!(ok(&[&start, b"\x1b!E\x1a", end, b"\x1a"]), !stored);
        assert!(ok(&[&start, b"\x1b(@'\x08e", end]));
        assert!(!ok(&[&start, b"\x1b(@'\x08q", end]));
    }
}

#[test]
fn syntax_three_stored_definitions_reject_each_foreign_raw_boundary() {
    for kind in 0x80..=0x84 {
        for byte in 0x80..=0x85 {
            for setup in [b"\x1b\"F".as_slice(), RESET] {
                assert_eq!(
                    ok(&[
                        setup,
                        &[kind, b'A'],
                        b"\x1b\"A\x88",
                        &[byte],
                        b"\x1b\"F\x85"
                    ]),
                    !matches!(kind, 0x80 | 0x82)
                );
            }
        }
    }
    let body = b"\x95@A\x1b!E\x1a\x1b\"H\x8b\x1b\"D\x88".repeat(4096);
    assert!(ok(&[b"\x1b\"D", &body, b"\x95O"]));
    assert!(!ok(&[b"\x1b\"D", &body]));
}
