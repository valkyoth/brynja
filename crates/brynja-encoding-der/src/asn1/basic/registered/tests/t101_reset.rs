use super::{BasicError, GeneralString, KINDS};

// T.101 Figs D.8 and D.63: assigned spacing cells, in either half.
fn shifted_spacing(shift: u8, byte: u8) -> bool {
    let cell = byte & 0x7f;
    match shift {
        0x19 => matches!(cell, 0x21..=0x3f | 0x50..=0x7e),
        0x1d => matches!(cell, 0x20..=0x3f | 0x5f..=0x7f),
        _ => false,
    }
}

#[test]
fn ir135_reset_address_and_interruptions_use_the_restored_sets() {
    let ok = |wire: &[u8]| GeneralString.from_contents(wire, wire.len()).is_ok();
    let graphic = |b| matches!(b, 0x20..=0x7f | 0xa0..=0xff);
    let standalone = |b| matches!(b, 7..=13 | 24 | 26 | 30 | 0x88..=0x90 | 0x95..=0x9f);
    let empty_picture = |gr| matches!(gr, 0xa0 | 0xb8 | 0xbc | 0xbe | 0xbf);
    for row in 0..=u8::MAX {
        assert_eq!(ok(&[27, 33, b'K', 31, row]), standalone(row));
        for col in 0..=u8::MAX {
            let expected = if graphic(row) {
                graphic(col) || standalone(col)
            } else if standalone(row) {
                (0x20..=0x7f).contains(&col) || empty_picture(col) || standalone(col)
            } else {
                (row == 31 && standalone(col))
                    || shifted_spacing(row, col)
                    || (row == 14 && col < 0x80 && empty_picture(col | 0x80))
            };
            assert_eq!(ok(&[27, 33, b'K', 31, row, col]), expected);
            assert_eq!(ok(&[27, 33, b'K', 7, 31, row, col]), expected);
        }
    }
    // G0 Katakana, G1 Latin-1, C1 Syntax I all differ from reset defaults.
    let prefix = b"\x1b(I!\x1b-A\x1b~\xa1\x1b\"D\x91F\x1b!K";
    let terminal = [prefix.as_slice(), b"\x1f@\x7f"].concat();
    for kind in KINDS {
        assert_eq!(
            kind.from_contents(&terminal, terminal.len()).is_ok(),
            kind == GeneralString
        );
        assert!(kind.from_contents(&terminal, terminal.len() - 1).is_err());
    }
    for b in 0..=u8::MAX {
        assert_eq!(
            ok(&[terminal.as_slice(), &[b]].concat()),
            (0x20..=0x7f).contains(&b) || empty_picture(b) || standalone(b)
        );
    }
    for (suffix, valid) in [
        (&b"`\x90"[..], true), // primary Latin (not Katakana); PRO has no operand
        (b"\x91F", false),     // pre-reset FLC would accept this
        (b"\xa4", false),      // not a Latin-1 character; POINT needs data
        (b"\xa4\xc0A", true),
        (b"\xa4A", false),  // low-half text cannot supply picture data
        (b"\x1b%@", false), // no alternative-code segment to leave
        (b"\x87", false),   // address byte is not a preceding graphic
        (b" \x87", true),
        (b"X\x7f\x87", false),
        (b"\xa4\xc0\x87", false),
        (b"\x1f@\x1c!!A", true),
        (b"\x1f@\x1c!", false),
        (b"\x0fX", false),
    ] {
        assert_eq!(
            ok(&[terminal.as_slice(), suffix].concat()),
            valid,
            "{suffix:?}"
        );
    }
    assert!(!ok(b"\x1b!K\x07\x1b(vB\x1f@@")); // cannot finish an accent
    // G1 was locked into GL: 30 was a hole in IR 155, now a primary digit.
    assert!(!ok(b"\x1b-Q\x0e@0"));
    assert!(ok(b"\x1b-Q\x0e@\x1b!K\x1f@@0"));
    assert!(ok(b"\x1b!I\x1f@@A")); // IR 132 can continue under the original registers
    assert!(ok(b"A")); // a new value starts independently
}

#[test]
fn ir135_resets_picture_width_at_each_reset() {
    let check = |parts: &[&[u8]]| {
        let body = [b"\x1b!K\x1f@@".as_slice(), &parts.concat()].concat();
        GeneralString.from_contents(&body, body.len()).is_ok()
    };
    for width in 1u8..=8 {
        let format = [0xa1, 0xc0 + (width - 1) * 4];
        let mut line = [0xaa].to_vec();
        for count in 0..=32 {
            // Each pair needs a full start and at least one endpoint byte.
            let paired = |w| count > 0 && (count - 1) % (2 * w) >= w;
            assert_eq!(check(&[&format, &line]), paired(usize::from(width)));
            assert_eq!(check(&[&format, b"\x1f@@", &line]), paired(3));
            line.push(0xc1);
        }
    }
    let chain = b"\x1f@@".repeat(4096);
    assert!(check(&[&chain, b"A"]));
    assert!(!check(&[&chain, b"\x1f@"]));
}

#[test]
fn ir135_single_shifts_use_one_restored_cell() {
    for shift in [0x19, 0x1d] {
        for byte in 0..=u8::MAX {
            let wire = [27, 33, b'K', 31, 64, 64, shift, byte, 0x87];
            assert_eq!(
                GeneralString.from_contents(&wire, wire.len()).is_ok(),
                shifted_spacing(shift, byte)
            );
        }
    }
    for (suffix, ok) in [
        (&b"\x19He\x87\x1d\xff0\xa4\xc0"[..], true), // ë, repeat, mosaic, primary, POINT
        (b"\x19\xc8e", true),
        (b"\x19\xc8\xe5", false), // bit 8 is ignored on the shifted cell, not the base
        (b"\x19HQ", false),
        (b"\x19H\x1f@@e", false),
        (b"\x19H", false),
        (b"\x1d", false),
        (b"\x1d\x07", false), // no terminal recovery for an interrupted single shift
        (b"\x1d\xff\xff", false), // GR is still picture, not mosaic
        (b"\xa1\xc0\x1d!\xb2\xc0\xc1", true), // shift does not reset DOMAIN
    ] {
        let body = [b"\x1b!K\x1f@@".as_slice(), suffix].concat();
        assert_eq!(GeneralString.from_contents(&body, body.len()).is_ok(), ok);
    }
}

#[test]
fn ir135_shape_operands_follow_domain_width_in_gr_only() {
    for (format, width) in (0xc0..=0xdc).step_by(4).zip(1usize..=8) {
        for opcode in 0xac..=0xb8 {
            for n in 0..=5 * width {
                let expected = match opcode {
                    0xac | 0xad | 0xb0 | 0xb1 => n > 0,
                    0xae | 0xaf | 0xb4 | 0xb5 => n > width,
                    0xb2 | 0xb3 => {
                        (n > width && n <= 2 * width) || (n > 3 * width && n <= 4 * width)
                    }
                    0xb6 | 0xb7 => n > 2 * width,
                    0xb8 => n <= 2 * width,
                    _ => unreachable!(),
                };
                let body = [
                    b"\x1b!K\x1f@@".as_slice(),
                    &[0xa1, format, opcode],
                    &[0xc0].repeat(n),
                    b"A\x87", // GL ends the operands; repeat applies to the letter
                ]
                .concat();
                assert_eq!(
                    GeneralString.from_contents(&body, body.len()).is_ok(),
                    expected,
                    "{format:x} {opcode:x} {n}"
                );
            }
        }
    }
    // An empty FIELD is a command, not a graphic predecessor.
    let wire = b"\x1b!K\x1f@@X\xb8\x87";
    assert!(GeneralString.from_contents(wire, wire.len()).is_err());
}

#[test]
fn ir134_address_does_not_infer_screen_size_from_remaining_input() {
    // 41 41 41 41 can mean (1,1) followed by AA, or (65,65).
    // No lookahead distinguishes the display formats. The alternate coding
    // switch is not ordinary text either, even if its suffix looks valid.
    for body in [&b"\x1fAA"[..], b"\x1fAAAA", b"\x1fAAAAA", b"\x1f\x21AA"] {
        for start in [&b"\x1b!J"[..], b"\x1b!J\x11X"] {
            let wire = [start, body].concat();
            assert_eq!(
                GeneralString.from_contents(&wire, wire.len()).err(),
                Some(BasicError::UnsupportedRepertoire)
            );
        }
    }
}
