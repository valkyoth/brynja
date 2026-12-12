use super::{GeneralString, GraphicString, KINDS, ObjectDescriptor};

#[test]
fn single_marks_require_the_witnessed_letter_in_ir21() {
    // Independent by-letter expectations from the Unicode 3.2 witnesses.
    // Mark bytes are in IR 38 GL, not literal ASCII accents.
    let pairs: [&[u8]; 26] = [
        b"ABCDEFGJOSTV",
        b"GV",
        b"BCGOP",
        b"GOPV[",
        b"ABCDEFGHOPSV[",
        b"G",
        b"BCEFGOP",
        b"CGHOPV",
        b"ABCDEFHOSV",
        b"C",
        b"BOPV",
        b"BOPV[",
        b"BGV",
        b"ABDGOPV[",
        b"ABCDEFGMNOSV",
        b"BG",
        b"",
        b"BGOPV",
        b"BCGOPV",
        b"GOPV[",
        b"ABCDEFJMNOSV[",
        b"DV",
        b"ABCGHV",
        b"GH",
        b"ABCDEGHV",
        b"BCGOV",
    ];
    let mut admitted = 0;
    for (capital, marks) in (b'A'..=b'Z').zip(pairs) {
        for letter in [capital, capital.to_ascii_lowercase()] {
            for mark in 0x40..=0x5b {
                let expected = marks.contains(&mark)
                    || matches!(
                        (letter, mark),
                        (b'I', b'G') | (b'j', b'O') | (b't', b'H') | (b'w' | b'y', b'J')
                    );
                admitted += usize::from(expected);
                assert_eq!(
                    super::after_nsr(&[27, 40, b'O', mark, 27, 40, b'K', letter]),
                    expected
                );
                for kind in KINDS {
                    for chart in *b"K@BP" {
                        let wire = [27, 40, b'O', mark, 27, 40, chart, letter];
                        assert_eq!(
                            kind.from_contents(&wire, wire.len()).is_ok(),
                            expected
                                && chart == b'K'
                                && matches!(kind, GraphicString | GeneralString | ObjectDescriptor),
                            "{kind:?} {wire:?}"
                        );
                    }
                }
            }
        }
    }
    assert_eq!(admitted, 301);
}

#[test]
fn unfinished_marks_and_direct_umlaut_letters_are_distinct() {
    for kind in [GraphicString, GeneralString, ObjectDescriptor] {
        for &cell in b"[\\]{|}" {
            let direct = [27, 40, b'K', cell];
            assert!(kind.from_contents(&direct, direct.len()).is_ok());
        }
        for base in b"AOUaou" {
            let alias = [27, 40, b'O', b'H', 27, 40, b'K', *base];
            assert!(kind.from_contents(&alias, alias.len()).is_err());
        }
        let valid = b"\x1b(OB\x1b(Ke";
        assert!(kind.from_contents(valid, valid.len()).is_ok());
        let mut prefix = valid.as_slice();
        while let Some((_, shorter)) = prefix.split_last() {
            if !shorter.is_empty() {
                assert!(kind.from_contents(shorter, valid.len()).is_err());
            }
            prefix = shorter;
        }
        for bad in [
            &b"\x1b(OBa"[..],
            b"\x1b(OB ",
            b"\x1b(OB\x08\x1b(Ke",
            b"\x1b(OB\x1b(K1",
            b"\x1b(OBB\x1b(Ke",
            b"\x1b(OB\x1b(PB\x1b(Ke",
            b"\x1b(OI\x1b(Ku",
            b"\x1b(OW\x1b(Ku",
            b"\x1b(OB\x1b-A\x0e!",
        ] {
            assert!(
                kind.from_contents(bad, bad.len()).is_err(),
                "{kind:?} {bad:?}"
            );
        }
    }
}
