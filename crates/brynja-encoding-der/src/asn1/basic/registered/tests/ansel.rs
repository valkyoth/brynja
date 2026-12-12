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
            assert_eq!(super::after_nsr(&ansel), single && letters.contains(&base));
            assert_eq!(
                super::after_nsr(&ascii),
                single && base.is_ascii_alphabetic()
            );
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
            assert_eq!(super::after_nsr(&wire), other == right);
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
        b"\x1b(!Ebb\x1b(B-",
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
            let upper = b"`abcdefghijmno~";
            let lower = b"pqrstuvwxy";
            let ordered = (upper.contains(&hi) && (upper.contains(&lo) || lower.contains(&lo)))
                || (lower.contains(&hi) && lower.contains(&lo));
            for kind in KINDS {
                let broad = matches!(kind, GeneralString | GraphicString | ObjectDescriptor);
                for base in [&b"%"[..], b"\x1b(Ba"] {
                    let body = [&b"\x1b(!E"[..], &[hi, lo], base].concat();
                    assert_eq!(
                        kind.from_contents(&body, body.len()).is_ok(),
                        broad && ordered,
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
        b"\x1b(!Ercr%",
        b"\x1b(!Ercc%",
        b"\x1b(!Ek%lrc%",
        b"\x1b(!Ecr\x1b(B1",
    ] {
        assert!(
            GeneralString.from_contents(wire, wire.len()).is_err(),
            "{wire:?}"
        );
    }
}

fn ansel_above(base: u8, first: u8, second: u8) -> bool {
    let pairs: &[[u8; 2]] = match base.to_ascii_uppercase() {
        b'A' => &[
            *b"`c", *b"`f", *b"ac", *b"af", *b"bc", *b"bf", *b"bj", *b"dc", *b"df", *b"eg", *b"eh",
        ],
        b'E' => &[*b"`c", *b"ac", *b"ae", *b"bc", *b"be", *b"dc"],
        b'I' => &[*b"bh"],
        b'O' => &[
            *b"`c", *b"ac", *b"ae", *b"bc", *b"bd", *b"be", *b"dc", *b"ed", *b"eg", *b"eh", *b"hd",
        ],
        b'S' => &[*b"gb", *b"gi"],
        b'U' => &[*b"ah", *b"bd", *b"bh", *b"eh", *b"he", *b"ih"],
        _ => &[],
    };
    pairs.contains(&[first, second])
}

#[test]
fn ansel_two_above_marks_bind_their_ascii_letter() {
    let mut witnesses = 0;
    for base in (b'A'..=b'Z').chain(b'a'..=b'z') {
        for first in 0x60..=0x6a {
            for second in 0x60..=0x6a {
                let body = [27, 40, 33, 69, first, second, 27, 40, 66, base];
                witnesses += usize::from(ansel_above(base, first, second));
                assert!(
                    GraphicString.from_contents(&body, body.len()).is_ok(),
                    "{body:?}"
                );
            }
        }
    }
    assert_eq!(witnesses, 74);
    for body in [
        &b"\x1b(!Ebc"[..],
        b"\x1b(!Ebc ",
        b"\x1b(!Ebc(",
        b"\x1b(!Ebc\x1b(@a",
        b"\x1b(!Ebc\x08\x1b(Ba",
        b"\x1b(!Ebrc\x1b(Ba",
        b"\x1b(!Ek!llbc\x1b(Ba",
    ] {
        for kind in KINDS {
            assert!(
                kind.from_contents(body, body.len()).is_err(),
                "{kind:?} {body:?}"
            );
        }
    }
}

#[test]
fn ansel_below_marks_preserve_each_spanning_half_and_base() {
    let below = || core::iter::once(None).chain((0x70..=0x79).map(Some));
    for (left, right) in [(0x6b, 0x6c), (0x7a, 0x7b)] {
        for first in below() {
            for second in below() {
                for (left_base, right_base) in [
                    (&b"!"[..], &b"1"[..]),
                    (&b"\x1b(Bi\x1b(!E"[..], &b"\x1b(Ba"[..]),
                ] {
                    let wire = [
                        &b"\x1b(!E"[..],
                        &[left],
                        first.as_slice(),
                        left_base,
                        &[right],
                        second.as_slice(),
                        right_base,
                    ]
                    .concat();
                    for kind in KINDS {
                        assert_eq!(
                            kind.from_contents(&wire, wire.len()).is_ok(),
                            matches!(kind, GeneralString | GraphicString | ObjectDescriptor),
                            "{kind:?} {wire:?}"
                        );
                    }
                }
            }
        }
    }
    // After selecting ASCII, 'r' is the second letter, not an ANSEL mark.
    let ascii = b"\x1b(!Eks!l\x1b(Br1";
    assert!(GraphicString.from_contents(ascii, ascii.len()).is_ok());
    for suffix in [
        &b"ks"[..],
        b"ks!",
        b"ks!lr",
        b"ks!{r1",
        b"ks!lr(",
        b"ks(!lr1",
        b"sk!lr1",
        b"ks!rl1",
        b"ksb!lr1",
        b"ks!lrb1",
        b"ls!",
        b"ks!l\x1b(B1",
        b"zs!\x1b(Or1",
        b"ks!lr\x1b(B1",
    ] {
        let body = [&b"\x1b(!E"[..], suffix].concat();
        for kind in [GraphicString, GeneralString, ObjectDescriptor] {
            assert!(
                kind.from_contents(&body, body.len()).is_err(),
                "{kind:?} {body:?}"
            );
        }
    }
}
