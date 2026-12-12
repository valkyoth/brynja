use crate::BasicType::VideotexString;

fn admits(items: &[u8]) -> bool {
    let wire = [&b"\x1b%A"[..], items, b"\x1b%@"].concat();
    VideotexString.from_contents(&wire, wire.len()).is_ok()
}

#[test]
fn c1_spellings_share_operands_not_just_the_opcode() {
    for code in 0x80..=0x9f {
        let escaped = [0x1b, code - 0x40];
        for n in 0..=u8::MAX {
            let first = [n];
            let end = [n, 0x85];
            for args in [&[][..], &first, &end] {
                for prefix in [&b""[..], b"A", b"\x1b|\xff"] {
                    let direct = [prefix, &[code], args].concat();
                    let other = [prefix, &escaped, args].concat();
                    assert_eq!(admits(&direct), admits(&other), "{code:x} {n:x}");
                }
            }
        }
    }
    assert!(admits(b"\x1bP\x1b_A\x1bF\xff")); // protect, unprotect, repeat
    for bad in [
        &b"\x1bP\x1bG"[..],
        b"\x1bE",
        b"\x1bQ",
        b"\x1bT",
        b"A\x1bF!",
        b"\x19H\x1bPe",
    ] {
        assert!(!admits(bad));
    }
}

#[test]
fn named_clears_and_chained_definitions_validate_the_next_command() {
    for name in 0..=u8::MAX {
        for (code, eligible) in [
            (0x83, name & 0x7f >= 0x20),
            (0x84, (0x41..=0x44).contains(&(name & 0x7f))),
        ] {
            for end in [&b"\x85"[..], b"\x1bE"] {
                assert_eq!(admits(&[&[code, name], end].concat()), eligible);
                assert_eq!(
                    admits(&[&[0x1b, code - 0x40, name], end].concat()),
                    eligible
                );
            }
        }
    }
    assert!(admits(b"\x1b@!abc\x81\xffXYZ\x1bB~\x84\xc4\x1bE"));
    assert!(admits(b"\x0e<\x81!\x85\x1bC\xa0\x85\x0fA")); // empty definitions don't use GL
    for bad in [
        &b"\x80!abc\x80"[..],
        b"\x80!\x84E\x85",
        b"\x80!\x1b%@A\x85",
        b"\x83!\x7f\x87\x85", // DELETE is not repeatable
        b"\x84A\x83\x85",
        b"\x1b@!\x1b",
        b"\x81!a\x85\x87",
    ] {
        assert!(!admits(bad));
    }
    let chain = b"\x1b@!A".repeat(512);
    assert!(admits(&[chain.as_slice(), b"\x1bE"].concat()));
    assert!(!admits(&chain));
}

#[test]
fn alternate_right_locks_select_the_same_set_and_cannot_relock_it() {
    for (old, new) in [(b'l', b'}'), (b'm', b'|')] {
        for cell in 0..=u8::MAX {
            assert_eq!(
                admits(&[0x1b, old, cell, b'e']),
                admits(&[0x1b, new, cell, b'e'])
            );
        }
        for (a, b) in [(old, new), (new, old)] {
            assert!(!admits(&[0x1b, a, 0xa1, 0x1b, b, 0xa1]));
        }
    }
    for restore in *b"k~" {
        assert!(admits(&[0x1b, b'm', 0xff, 0x1b, restore, 0xbd, 0xdc, 0xff]));
        assert!(!admits(&[0x1b, b'm', 0xff, 0x1b, restore, 0xbd, 0xdc]));
        assert!(!admits(&[0x1b, restore, 0xbc]));
    }
}

#[test]
fn graphic_definitions_use_the_active_picture_grammar_and_keep_domain() {
    for (open, name) in [(0x83, 0x7f), (0x84, 0x41)] {
        for opcode in 0xa0..=0xbf {
            for n in 0..=12 {
                for field in [0xc1, 0xd5, 0xdc] {
                    let operands = [field].repeat(n);
                    let item = [&[opcode][..], &operands].concat();
                    let wrapped = [&[open, name][..], &item, b"\x85"].concat();
                    assert_eq!(admits(&wrapped), admits(&item));
                }
            }
        }
        assert!(admits(&[open, name, 0xa1, 0xc0, 0x85, 0xaa, 0xc1, 0xc2]));
        assert!(!admits(&[open, name, 0xa1, 0xc0, 0x85, 0xaa, 0xc1]));
    }
    // An implicit next slot (including wrap after 7F) starts with body data,
    // not another name. A texture-to-glyph transition does need a name.
    assert!(admits(b"\x83\x7f\xb8\x1bC\xa4\xff\x84A\xbc\x85"));
    assert!(admits(b"\x83\x7f\xb8\x1bC!\x85"));
    assert!(!admits(b"\x83\x7f\xb8\x1bC\xbd\x85"));
    assert!(admits(b"\x84B\x83!\xbd\xdc\xff\x85"));
    assert!(!admits(b"\x83!\xbd\xdc\x84A\x85"));
    assert!(admits(b"\x1bm\xff\x0e<\x83!$@\x85\x0fA"));
    assert!(!admits(b"\x1bm\xff\x0e<\x83!$\xff\x85"));
}

#[test]
fn graphic_definitions_stream_text_shifts_and_controls_without_leaking_boundaries() {
    for intro in [&b"\x83!"[..], b"\x1bC!", b"\x84A", b"\x1bDA"] {
        for end in [&b"\x85"[..], b"\x1bE"] {
            let wrap = |data: &[u8], after: &[u8]| admits(&[intro, data, end, after].concat());
            assert!(wrap(b"A\x87\x19He\x1d\xff\xb8\x1c@@", b"A"));
            // After END, G2 is still DRCS: C8 is now a complete glyph,
            // not a supplementary accent waiting for its base.
            assert!(wrap(b"\x1b.{\x19\xff", b"\x19\xc8"));
            assert!(!wrap(b"A", b"\x19\xc8"));
            assert!(wrap(b"\x1bo!", b"\x7f"));
            assert!(!wrap(b"\x1bo!", b"@")); // mosaic hole, valid in primary
            assert!(wrap(b"\x1bo!\x1f@@", b"@")); // NSR restores primary
            for bad in [&b"\x87"[..], b"\x19H", b"\x1b.{", b"\x1b%@", b"\x1c@"] {
                assert!(!wrap(bad, b""));
            }
            assert!(!wrap(b"A", b"\x87"));
            assert!(!admits(&[intro, b"\x1f@@"].concat())); // NSR is not END
        }
    }
    // Crossing definition boundaries still requires a complete shifted graphic.
    assert!(admits(b"\x83!A\x80!text\x84A\x1d\xff\x85"));
    assert!(admits(b"\x83!A\x80!\x1d\xff\x85"));
    assert!(!admits(b"\x83!A\x80!\x1d@\x85"));
    assert!(!admits(b"\x83!A\x84A\x83\x07\x85"));
    let slots = b"\x83A".repeat(4096);
    assert!(admits(&[&b"\x83!"[..], &slots, b"\x85"].concat()));
    assert!(!admits(&[&b"\x83!"[..], &slots].concat()));
}
