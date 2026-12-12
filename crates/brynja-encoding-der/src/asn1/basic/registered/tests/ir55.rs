use super::{GeneralString, GraphicString, KINDS, ObjectDescriptor};

// Each list contains IR 55 chart cells, not Unicode or transliteration.
// In particular small omega is 7D, not an ASCII letter.
#[test]
fn ir55_mark_clusters_require_an_eligible_base_in_the_selected_chart() {
    let vowels: &[u8] = b"AFJLRY]afjlry}";
    let smooth: &[u8] = b"AFJLR]afjlry}u";
    let rough: &[u8] = b"AFJLRUY]afjlruy}";
    let below: &[u8] = b"AJ]aj}";
    for (prefix, allowed) in [
        (&[0x21][..], vowels),
        (&[0x22], vowels),
        (&[0x23], b"LYly"),
        (&[0x24], b"AJLY]ajly}"),
        (&[0x25], smooth),
        (&[0x26], rough),
        (&[0x23, 0x21], b"LYly"),
        (&[0x23, 0x22], b"LYly"),
        (&[0x24, 0x23], b"LYly"),
        (&[0x24, 0x25], b"AJL]ajly}"),
        (&[0x24, 0x26], b"AJLY]ajly}"),
        (&[0x24, 0x25, 0x27], below),
        (&[0x24, 0x26, 0x27], below),
        (&[0x25, 0x24], b""),
        (&[0x26, 0x24], b""),
        (&[0x27], below),
        (&[0x25, 0x22], &b"AFJLR]afjlry}"[..]),
        (&[0x25, 0x21], b"AFJLR]afjlry}"),
        (&[0x26, 0x21], vowels),
        (&[0x26, 0x22], vowels),
        (&[0x21, 0x27], below),
        (&[0x22, 0x27], below),
        (&[0x24, 0x27], below),
        (&[0x25, 0x27], below),
        (&[0x26, 0x27], below),
        (&[0x25, 0x21, 0x27], below),
        (&[0x25, 0x22, 0x27], below),
        (&[0x26, 0x21, 0x27], below),
        (&[0x26, 0x22, 0x27], below),
        (&[0x27, 0x21], b""),
        (&[0x25, 0x25], b""),
        (&[0x21, 0x22], b""),
    ] {
        for &start in &[&b"\x1b(S"[..], b"\x1b(SA"] {
            let incomplete = [start, prefix].concat();
            assert!(
                GeneralString
                    .from_contents(&incomplete, incomplete.len())
                    .is_err()
            );
            for base in 0..=u8::MAX {
                let body = [start, prefix, &[base]].concat();
                for kind in KINDS {
                    let broad = matches!(kind, GeneralString | GraphicString | ObjectDescriptor);
                    assert_eq!(
                        kind.from_contents(&body, body.len()).is_ok(),
                        broad && allowed.contains(&base),
                        "{kind:?} {body:?}"
                    );
                }
            }
        }
    }
    // Neither an escape nor a control between the marks and the base is a letter.
    for body in [
        &b"\x1b(S\x22\x1b(BA"[..],
        b"\x1b(S\x25\x22\x08a",
        b"\x1b(S\x27 a",
        b"\x1b(S\x22a\x43",
        b"\x1b(S\x23\x27a",
    ] {
        assert!(
            GeneralString.from_contents(body, body.len()).is_err(),
            "{body:?}"
        );
    }
}
