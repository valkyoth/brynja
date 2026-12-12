use super::{GeneralString, GraphicString, KINDS, ObjectDescriptor};

#[test]
fn greek_numeric_signs_follow_their_own_chart_and_operand_order() {
    // Independent operand lists in wire order, including the archaic digits.
    for (selector, sign, prefix, letters, separator) in [
        (
            b'X',
            b'^',
            false,
            &b"ABCDEFGHIJKLMNOPQRSTUVWXabcdefghijklmnopqrstuvwxz{}"[..],
            b'Y',
        ),
        (b'X', b'_', false, &b"ABCDEFGHabcdefghz|}"[..], b'Y'),
        (
            b'S',
            b'4',
            false,
            &b"ABDEFGHIJKLMNOPQRSTUVXYZ[\\]^abdefghijklmnopqrstuvxyz{|}~"[..],
            b';',
        ),
        (b'S', b'5', true, &b"ABDEFGHIJKabdefghijk"[..], b';'),
    ] {
        for kind in KINDS {
            let broad = matches!(kind, GeneralString | GraphicString | ObjectDescriptor);
            for byte in 0..=u8::MAX {
                let [a, b] = if prefix { [sign, byte] } else { [byte, sign] };
                let first = [27, b'(', selector, a, b];
                let later = [27, b'(', selector, separator, a, b];
                for text in [&first[..], &later[..]] {
                    assert_eq!(
                        kind.from_contents(text, text.len()).is_ok(),
                        broad && letters.contains(&byte),
                        "{kind:?} {text:?}"
                    );
                }
            }
        }
    }
    for bad in [
        &b"\x1b(X_a"[..],
        b"\x1b(Sa5",
        b"\x1b(Xa^^",
        b"\x1b(S55a",
        b"\x1b(S5 a",
        b"\x1b(S\x22a4",
        b"\x1b(Xa\x1b(S4",
        b"\x1b(S5\x1b(Xa",
        b"\x1b(Xa^\x7e",
        b"\x1b(SA\x1b-A\x0e!\x0f4",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
    let restored = b"\x1b(SA\x1b-A\x0e!\x0f5a";
    assert!(
        GeneralString
            .from_contents(restored, restored.len())
            .is_ok()
    );
}
