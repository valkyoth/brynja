use crate::{BasicError, BasicType::*};

#[test]
fn mosaic_arabic_and_supplementary_cells_match_register_charts() {
    // Columns 2 through 7, one bit per row in the registration chart.
    for (designator, first, columns, count) in [
        (b'd', b'@', [0u16, 0, 0xffff, 0x7fff, 0x3fff, 0x3fff], 59),
        (
            b'k',
            b'!',
            [0xfffe, 0xffff, 0xffff, 0xffff, 0xffff, 0x7807],
            86,
        ),
        (b'|', b'!', [0xfffe, 0xffff, 0, 0xffff, 0xffff, 0x7fff], 78),
    ] {
        assert_eq!(
            columns.iter().map(|mask| mask.count_ones()).sum::<u32>(),
            count
        );
        for kind in [
            VideotexString,
            TeletexString,
            GraphicString,
            GeneralString,
            ObjectDescriptor,
        ] {
            for byte in 0..=u8::MAX {
                let bit = usize::from(byte / 16)
                    .checked_sub(2)
                    .and_then(|col| columns.get(col))
                    .is_some_and(|mask| mask & (1 << (byte % 16)) != 0);
                let expected = kind != TeletexString && bit;
                let input = [27, b'(', designator, byte];
                assert_eq!(
                    kind.from_contents(&input, input.len()).is_ok(),
                    expected,
                    "{input:?} {kind:?}"
                );
                if (0x21..=0x7e).contains(&byte) {
                    let input = [27, b'(', designator, first, byte];
                    assert_eq!(kind.from_contents(&input, input.len()).is_ok(), expected);
                }
            }
        }
    }
}

#[test]
fn videotex_designations_preserve_boundaries() {
    for set in *b"dk|" {
        for mark in *b"BL" {
            let body = [27, b'(', b'v', mark, 27, b'(', set, b'A'];
            assert!(GraphicString.from_contents(&body, body.len()).is_err());
        }
    }
    for byte in 0x40..=0x4f {
        let body = [27, b'(', b'|', byte, 27, b'(', b'u', b'a'];
        assert_eq!(
            VideotexString.from_contents(&body, body.len()).err(),
            Some(BasicError::UnsupportedRepertoire)
        );
    }
    // A switch changes the meaning of the next graphic; controls and SPACE do not reset the set.
    for body in [
        &b"\x1b(d@"[..],
        b"\x1b(d@\x81 \x1b(k!",
        b"\x1b(k~\x1b(|!\x1b(d@",
    ] {
        assert!(VideotexString.from_contents(body, body.len()).is_ok());
    }
    for body in [
        &b"\x1b(d@\x81 !"[..],
        b"\x1b(k!\x1b(k~",
        b"\x1b(d@\x1b(|",
        b"\x1b)|!",
        b"\x1b(d ",
        b"\x1b(|\x7f",
    ] {
        assert!(VideotexString.from_contents(body, body.len()).is_err());
    }
}
