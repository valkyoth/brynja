use super::{BasicError, GeneralString, GraphicString, KINDS, ObjectDescriptor};

#[test]
fn over_letter_marks_are_transmitted_before_the_ir31_base() {
    // All fifteen cells in column 2. Chart letters are independent of
    // IR 55: eta = G, iota = I, upsilon = T, omega = X.
    let vowels: &[u8] = b"AEGIOTXaegiotx";
    let iota: &[u8] = b"AGXagx";
    for (prefix, allowed) in [
        (&[0x21][..], vowels),
        (&[0x22], vowels),
        (&[0x23], b"ITit"),
        (&[0x24], b"AGITXagitx"),
        (&[0x25], b"aegioqtx"),
        (&[0x26], b"aegioqtx"),
        (&[0x27], b"aegiotx"),
        (&[0x28], b"aegiotx"),
        (&[0x29], b"ITit"),
        (&[0x2a], iota),
        (&[0x2b], b"aegiotx"),
        (&[0x2c], b"aegiotx"),
        (&[0x2d], b"agitx"),
        (&[0x2e], b"agitx"),
        (&[0x2f], b"ITit"),
        (&[0x24, 0x29], b"ITit"),
        (&[0x21, 0x2a], iota),
        (&[0x22, 0x2a], iota),
        (&[0x24, 0x2a], iota),
        (&[0x25, 0x2a], b"agx"),
        (&[0x2d, 0x2a], b"agx"),
        (&[0x2e, 0x2a], b"agx"),
        (&[0x38, 0x2a], b"AGX"),
        (&[0x3e, 0x2a], b"AGX"),
        (&[0x25, 0x21], b""),
        (&[0x2a, 0x21], b""),
        (&[0x2a, 0x2a], b""),
    ] {
        for &start in &[&b"\x1b(X"[..], b"\x1b(XY"] {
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
}

#[test]
fn ir31_capital_breathings_use_their_own_case_and_cells() {
    // Independent wire lists in IR 31 alphabet order. Each accent/breathing
    // combination is ONE registered graphic, not two successive marks.
    for (mark, capitals) in [
        (0x35, &b"AEGIOX"[..]),
        (0x36, b"AEGIOQTX"),
        (0x37, b"AEGIOX"),
        (0x38, b"AEGIOTX"),
        (0x3b, b"AEGIOX"),
        (0x3c, b"AEGIOTX"),
        (0x3d, b"AGIX"),
        (0x3e, b"AGITX"),
    ] {
        for base in 0..=u8::MAX {
            let first = [27, b'(', b'X', mark, base];
            let later = [27, b'(', b'X', b'Y', mark, base];
            for kind in KINDS {
                let broad = matches!(kind, GeneralString | GraphicString | ObjectDescriptor);
                for body in [&first[..], &later[..]] {
                    assert_eq!(
                        kind.from_contents(body, body.len()).is_ok(),
                        broad && capitals.contains(&base),
                        "{kind:?} {body:?}"
                    );
                }
            }
        }
    }
    for body in [
        &b"\x1b(X7"[..],
        b"\x1b(XA7",
        b"\x1b(X7 a",
        b"\x1b(X5\x22A",
        b"\x1b(X7\x1b(BA",
        b"\x1b(X6\x08Q",
        b"\x1b(X7A^",
        b"\x1b(X\x27A",
        b"\x1b(X\x22Q",
    ] {
        assert_eq!(
            GeneralString.from_contents(body, body.len()).err(),
            Some(BasicError::UnsupportedRepertoire),
            "{body:?}"
        );
    }
    // IR 31's '5' is a capital breathing; IR 55's '5' is a thousands sign.
    for (body, ok) in [
        (&b"\x1b(X5X"[..], true),
        (b"\x1b(S5X", false),
        (b"\x1b(X5a", false),
        (b"\x1b(S5a", true),
        (b"\x1b(XA\x1b-A\x0e!\x0f6Q", true),
        (b"\x1b(XA\x1b-A\x0e!\x0f6q", false),
    ] {
        assert_eq!(
            GeneralString.from_contents(body, body.len()).is_ok(),
            ok,
            "{body:?}"
        );
    }
}
