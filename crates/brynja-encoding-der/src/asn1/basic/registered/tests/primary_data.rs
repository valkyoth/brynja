use super::{GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString};

#[test]
fn transport_controls_are_data_and_do_not_escape_or_truncate_text() {
    // ISO 646 transmission/device functions, NUL, CAN, EM and SUB.
    for b in (0..=6).chain(16..=26) {
        let data = [b'X', b, 27, b'(', b'I', b'!', b, b'_'];
        for kind in [GeneralString, VideotexString] {
            assert!(
                kind.from_contents(&data, data.len())
                    .is_ok_and(|v| v.contents() == data)
            );
            let bad = [b'X', b, 27, b'(', b'I', b'\x60'];
            assert!(kind.from_contents(&bad, bad.len()).is_err());
        }
        for kind in [GraphicString, ObjectDescriptor] {
            assert!(kind.from_contents(&data, data.len()).is_err());
        }
        let interrupt = [27, b'(', b'v', b'B', b, 27, b'(', b'u', b'e'];
        assert!(
            GeneralString
                .from_contents(&interrupt, interrupt.len())
                .is_err()
        );
        assert_eq!(TeletexString.from_contents(&[b], 1).is_ok(), b == 26);
    }
    for bad in [
        &b"\x10\x1b"[..], // even DLE does not quote an incomplete ESC
        b"\0\x1b$B!",     // truncated multibyte character
        b"\x1a\x0eA",     // no G1
        b"\x1b!L\x19!",   // IR 140 has SS2 in the EM position
        b"\x1b!H\x0e",    // IR 130 leaves both locking shifts empty
    ] {
        assert!(GeneralString.from_contents(bad, bad.len()).is_err());
    }
}

#[test]
fn newspaper_super_shift_uses_the_unique_other_set_once() {
    let ok = |s: &[u8]| GeneralString.from_contents(s, s.len()).is_ok();
    for set in *b"AC" {
        let news = [27, b'!', set];
        // IR 164 has exactly 27 letters. After SS the next byte again
        // belongs to Katakana, which ends at 5F.
        for cell in 0..=u8::MAX {
            let from_right = [
                b"\x1b(I!\x1b-S\x1b~\xe0".as_slice(),
                &news,
                &[28, cell, b'_', 0xe0],
            ]
            .concat();
            let from_saved = [&news[..], b"\x07\x1b-S", &[28, cell, b'A']].concat();
            assert_eq!(ok(&from_right), (0x60..=0x7a).contains(&cell));
            assert_eq!(ok(&from_saved), (0x60..=0x7a).contains(&cell));
        }
        for (setup, body, valid) in [
            (b"".as_slice(), b"\x1c!".as_slice(), false), // no alternative
            (b"\x1b-S\x0e\x60", b"\x1cA\x60", true),      // G0 temporarily in GL
            (b"\x1b-S\x0e\x60", b"\x1cAA", false),
            (b"\x1b-S\x0e\x60", b"\x07\x1b$B\x1c!!\x60", true),
            (b"\x1b-S\x0e\x60", b"\x07\x1b$B\x1c!", false),
            (b"\x1b(I!\x1b-S\x1b~\xe0", b"\x1c\x60\x60", false),
            (b"\x1b-S\x1b~\xe0", b"\x1c", false),
            (b"\x1b-S\x1b~\xe0", b"\x0c\x1c\x60\x0b", true),
            (b"\x1b!K\x1f@@", b"\x1c!", false), // multiple possible targets
        ] {
            let input = [setup, &news, body].concat();
            assert_eq!(ok(&input), valid, "{input:?}");
        }
    }
}

#[test]
fn ir134_address_width_and_bounds_are_explicit() -> Result<(), &'static str> {
    use crate::{BasicError, GeneralStringProfile};
    let display = GeneralStringProfile::for_ir134;
    for args in [(0, 40), (24, 0), (4096, 40), (1, 4096)] {
        assert!(display(args.0, args.1).is_none());
    }
    let small = display(24, 40).ok_or("small")?;
    let boundary = display(63, 63).ok_or("boundary")?;
    let tall = display(64, 40).ok_or("tall")?;
    let wide = display(24, 64).ok_or("wide")?;
    let full = display(4095, 4095).ok_or("full")?;
    for row in 0..=u8::MAX {
        for col in 0..=u8::MAX {
            let b = [27, 33, b'J', 31, row, col];
            assert_eq!(
                small.from_contents(&b, 6).is_ok(),
                (0x41..=0x58).contains(&row) && (0x41..=0x68).contains(&col)
            );
            assert_eq!(
                boundary.from_contents(&b, 6).is_ok(),
                (0x41..=0x7f).contains(&row) && (0x41..=0x7f).contains(&col)
            );
            assert!(full.from_contents(&b, 6).is_err());
        }
    }
    for raw in 0..=u16::MAX {
        let [upper, lower] = raw.to_be_bytes();
        let row = [27, 33, b'J', 31, upper, lower, 64, 65];
        let col = [27, 33, b'J', 31, 64, 65, upper, lower];
        let valid = (64..=127).contains(&upper)
            && (64..=127).contains(&lower)
            && (upper, lower) != (64, 64);
        assert_eq!(full.from_contents(&row, 8).is_ok(), valid);
        assert_eq!(full.from_contents(&col, 8).is_ok(), valid);
        let to_64 = valid && (upper, lower) <= (65, 64);
        assert_eq!(tall.from_contents(&row, 8).is_ok(), to_64);
        assert_eq!(wide.from_contents(&col, 8).is_ok(), to_64);
    }
    let ambiguous = b"\x1b!J\x1fAAAA";
    assert!(full.from_contents(ambiguous, 8).is_ok());
    assert!(small.from_contents(ambiguous, 8).is_ok());
    assert!(tall.from_contents(ambiguous, 8).is_err());
    assert_eq!(
        full.from_contents(ambiguous, 7).err(),
        Some(BasicError::ContentsLimit)
    );
    assert_eq!(
        GeneralString.from_contents(ambiguous, 8).err(),
        Some(BasicError::UnsupportedRepertoire)
    );
    Ok(())
}

#[test]
fn ir134_dimensions_survive_control_changes_and_remain_local() -> Result<(), &'static str> {
    let profile = crate::GeneralStringProfile::for_ir134(64, 40).ok_or("display")?;
    for setup in [
        &b""[..],
        b"\x1b!L\x07",
        b"\x1b!K\x1f@@",
        b"\x1b!K\x1f@@\x1b!@\x07",
        b"\x1b!J\x1fA@@A\x1b!K\x1f@@",
    ] {
        for (address, valid) in [
            (b"A@@A".as_slice(), true), // row 64, column 1
            (b"@A@h", true),
            (b"@A@i", false),     // column 41
            (b"AA@A", false),     // row 65
            (b"@A", false),       // too short
            (b"A@@A\x1b", false), // no ignored suffix
        ] {
            let b = [setup, b"\x1b!J\x1f", address].concat();
            assert_eq!(profile.from_contents(&b, b.len()).is_ok(), valid, "{b:?}");
            assert!(GeneralString.from_contents(&b, b.len()).is_err());
        }
    }
    for intro in 0x80..=0x84 {
        let start = [27, 34, b'F', intro, b'A'];
        for (body, valid) in [
            (b"\x1b!J\x1fA@@A".as_slice(), true),
            (b"\x1b!J\x1fA@@", false), // cannot borrow END as an operand
        ] {
            let b = [&start[..], body, &[0x85]].concat();
            assert_eq!(profile.from_contents(&b, b.len()).is_ok(), valid, "{b:?}");
        }
    }
    Ok(())
}
