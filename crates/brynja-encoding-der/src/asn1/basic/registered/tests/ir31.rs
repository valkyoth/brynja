use super::{BasicError, GeneralString, GraphicString, KINDS, ObjectDescriptor};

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
        b"\x1b(X\x22a",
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
