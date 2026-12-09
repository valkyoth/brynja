use super::{GeneralString, GraphicString, KINDS, ObjectDescriptor};

#[test]
fn ansel_single_marks_require_a_letter_in_the_invoked_alphabet() {
    // IR 231's 7-bit chart. Neither half of either spanning mark is a
    // complete one-letter diacritic. Some ASCII-shaped ANSEL cells are symbols.
    let letters = b"!\x22#$%&,-1234568:<="; // '<' and '=' are the small horn letters
    for mark in (0x60..=0x7b).chain([0x7e]) {
        let single = ![0x6b, 0x6c, 0x7a, 0x7b].contains(&mark);
        for base in 0..=u8::MAX {
            let ansel = [27, 40, 33, 69, mark, base];
            let ascii = [27, 40, 33, 69, mark, 27, 40, 66, base];
            for kind in KINDS {
                let broad = matches!(kind, GeneralString | GraphicString | ObjectDescriptor);
                for (wire, allowed) in [
                    (&ansel[..], letters.contains(&base)),
                    (&ascii[..], base.is_ascii_alphabetic()),
                ] {
                    assert_eq!(
                        kind.from_contents(wire, wire.len()).is_ok(),
                        single && broad && allowed,
                        "{kind:?} {wire:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn ansel_spanning_marks_require_matching_halves_and_two_bases() {
    for (left, right) in [(0x6b, 0x6c), (0x7a, 0x7b)] {
        for first in [&b"%"[..], b"\x1b(Bi"] {
            let back: &[u8] = if first.len() == 1 { b"" } else { b"\x1b(!E" };
            for last in [&b"<"[..], b"\x1b(Ba"] {
                let wire = [&b"\x1b(!E"[..], &[left], first, back, &[right], last].concat();
                for kind in KINDS {
                    assert_eq!(
                        kind.from_contents(&wire, wire.len()).is_ok(),
                        matches!(kind, GeneralString | GraphicString | ObjectDescriptor)
                    );
                }
                let mut prefix = wire.as_slice();
                while let Some((_, shorter)) = prefix.split_last() {
                    if !shorter.is_empty() {
                        assert!(GeneralString.from_contents(shorter, shorter.len()).is_err());
                    }
                    prefix = shorter;
                }
            }
        }
        for other in 0..=u8::MAX {
            let wire = [27, 40, 33, 69, left, b'%', other, b'<'];
            assert_eq!(
                GraphicString.from_contents(&wire, wire.len()).is_ok(),
                other == right
            );
        }
    }
    for wire in [
        &b"\x1b(!Eb\x1b(Sa"[..],
        b"\x1b(!Eb\x1b(ua",
        b"\x1b(!Eb \x1b(Be",
        b"\x1b(!Ebb\x1b(Be",
        b"\x1b(!Eb\x08\x1b(Be",
        b"\x1b(!Ek\x1b(BilA",
        b"\x1b(!Ek%\x7fl<",
        b"\x1b(!Ek%l\x1b(Sa",
        b"\x1b(!El%k<",
        b"\x1b(!Eb\x1b-A\x0e!",
        b"\x1b(!Eb\x1b$B!!",
    ] {
        assert!(
            GeneralString.from_contents(wire, wire.len()).is_err(),
            "{wire:?}"
        );
    }
}

#[test]
fn ansel_two_marks_follow_visual_order_without_crossing_a_base() {
    let marks = (0x60..=0x7b).chain([0x7e]);
    for hi in marks.clone() {
        for lo in marks.clone() {
            let expected = b"`abcdefghij".contains(&hi) && b"pqrstuvwxy".contains(&lo);
            for kind in KINDS {
                let broad = matches!(kind, GeneralString | GraphicString | ObjectDescriptor);
                for base in [&b"%"[..], b"\x1b(Ba"] {
                    let body = [&b"\x1b(!E"[..], &[hi, lo], base].concat();
                    assert_eq!(
                        kind.from_contents(&body, body.len()).is_ok(),
                        broad && expected,
                        "{body:?}"
                    );
                }
            }
        }
    }
    for wire in [
        &b"\x1b(!Ecr"[..],
        b"\x1b(!Ecr ",
        b"\x1b(!Ecr\x1b(Sa",
        b"\x1b(!Ecrr%",
        b"\x1b(!Eccr%",
        b"\x1b(!Ek%lcr%",
        b"\x1b(!Ecr\x1b(B1",
    ] {
        assert!(
            GeneralString.from_contents(wire, wire.len()).is_err(),
            "{wire:?}"
        );
    }
}
