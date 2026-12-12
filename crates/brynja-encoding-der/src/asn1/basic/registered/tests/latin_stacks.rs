use super::{GeneralString, GraphicString, KINDS, ObjectDescriptor, after_nsr};

fn check(body: &[u8], valid: bool) {
    for kind in KINDS {
        let broad = matches!(kind, GeneralString | GraphicString | ObjectDescriptor);
        assert_eq!(
            kind.from_contents(body, body.len()).is_ok(),
            valid && broad,
            "{kind:?} {body:?}"
        );
    }
    assert_eq!(after_nsr(body), valid, "reset: {body:?}");
}

#[test]
fn din_and_iso_registered_bases_and_long_stacks() {
    for (selector, companion) in [(b'O', b'K'), (b'P', b'@'), (b'P', b'B')] {
        for mark in 0x40..=0x5b {
            for i in 0..=u8::MAX {
                let extended =
                    b"abhijlqrsuxyz{|".contains(&i) || (selector == b'P' && b"fv".contains(&i));
                let national =
                    i.is_ascii_alphabetic() || (selector == b'O' && b"[\\]{|}~".contains(&i));
                check(&[27, 40, selector, mark, i], extended);
                check(&[27, 40, selector, mark, 27, 40, companion, i], national);
            }
        }
        let marks = b"@ABCDEFGHIJKLMNO".repeat(1024);
        let lowers = b"PQRSTUVWXYZ[".repeat(1024);
        let wire = [
            &[27, 40, selector][..],
            &marks,
            &lowers,
            &[27, 40, companion, b'e'],
        ]
        .concat();
        for kind in [GraphicString, GeneralString, ObjectDescriptor] {
            assert!(kind.from_contents(&wire, wire.len()).is_ok());
            assert!(kind.from_contents(&wire, wire.len() - 1).is_err());
        }
        assert!(after_nsr(&wire));
    }
    check(b"\x1b(OVIEB\x1b(K~", true);
    check(b"\x1b(PVIEB\x1b(@a", false);
    check(b"\x1b(PB]VaE^q", true);
    check(b"\x1b(PB]VaEVq", false);
}

#[test]
fn ansel_long_stacks_keep_both_halves_and_reject_truncation() {
    for (left, right) in [(b'k', b'l'), (b'z', b'{')] {
        for first in [b"!" as &[u8], b"\x1b(Be\x1b(!E"] {
            for last in [b"<" as &[u8], b"\x1b(Bi"] {
                let wire = [
                    &b"\x1b(!Eab"[..],
                    &[left],
                    b"~prs",
                    first,
                    b"im",
                    &[right],
                    b"ntxy",
                    last,
                ]
                .concat();
                check(&wire, true);
                let mut prefix = wire.as_slice();
                while let Some((_, shorter)) = prefix.split_last() {
                    if !shorter.is_empty() {
                        check(shorter, false);
                    }
                    prefix = shorter;
                }
            }
        }
    }
    let long = b"abc".repeat(8192);
    let wire = [&b"\x1b(!E"[..], &long, b"pry<"].concat();
    check(&wire, true);
    for suffix in [
        b"pqa<" as &[u8],
        b"kb!c{r<",
        b"kz!l<",
        b"k!b<",
        b"k!rl<",
        b"bz!b{{<",
    ] {
        check(&[&b"\x1b(!E"[..], suffix].concat(), false);
    }
}
