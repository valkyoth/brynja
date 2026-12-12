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
        for kind in [
            VideotexString,
            TeletexString,
            GraphicString,
            GeneralString,
            ObjectDescriptor,
        ] {
            // IR 173 supersedes IR 72 with the same final. Only the broad
            // tags admit its added cells. X.680 names IR 72 for VideotexString.
            let (columns, count) = if designator == b'd'
                && matches!(kind, GraphicString | GeneralString | ObjectDescriptor)
            {
                ([0xbffe, 0xffff, 0xffff, 0xffff, 0xffff, 0x3fff], 92)
            } else {
                (columns, count)
            };
            assert_eq!(
                columns.iter().map(|mask| mask.count_ones()).sum::<u32>(),
                count
            );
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
    for byte in [0x40, 0x49, 0x4c] {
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

#[test]
fn videotex_marks_require_a_complete_repertoire_character() {
    for mark in 0x40..=0x4f {
        let space = [27, b'(', b'|', mark, b' '];
        for kind in [
            VideotexString,
            GeneralString,
            GraphicString,
            ObjectDescriptor,
            TeletexString,
        ] {
            assert_eq!(kind.from_contents(&space, 5).is_ok(), kind != TeletexString);
        }
        for interrupt in [8, 13, 0x7f, 0x80, 0x9b, 0x9f, 0xa0] {
            let interrupted = [27, b'(', b'|', mark, interrupt, b' '];
            assert!(VideotexString.from_contents(&interrupted, 6).is_err());
        }
    }
    for bad in [
        &b"\x1b(|B"[..],
        b"\x1b(|BB ",
        b"\x1b(|B\x1b(kA",
        b"\x1b(|B\x1b$B!!",
        b"\x1b(|B\x1b-}\x1b~\xa0",
        b"\x1b(|B\x1b(u!",
        b"\x1b(|@B ",
        b"\x1b%Adata\x0e!\x1b%@",
    ] {
        assert!(VideotexString.from_contents(bad, bad.len()).is_err());
    }
}

#[test]
fn ir108_primary_text_and_standard_return() {
    for kind in [
        VideotexString,
        TeletexString,
        ObjectDescriptor,
        GraphicString,
        GeneralString,
    ] {
        for byte in 0..=u8::MAX {
            let first = [27, 37, 65, byte, 27, 37, 64];
            let next = [27, 37, 65, b'~', byte, 27, 37, 64];
            // BEL, CAN, SDC and NSR immediately before the return are also complete.
            let standalone = matches!(byte, 0x07..=0x0d | 0x18 | 0x1a | 0x1e..=0x1f | 0x88..=0x90 | 0x95..=0x9f | 0xa0 | 0xb8 | 0xbc | 0xbe..=0xbf);
            assert_eq!(
                kind.from_contents(&first, first.len()).is_ok(),
                kind == VideotexString && (standalone || (0x20..=0x7f).contains(&byte))
            );
            assert_eq!(
                kind.from_contents(&next, next.len()).is_ok(),
                kind == VideotexString
                    && (standalone
                        || byte == 0x87
                        || matches!(byte, 0..=6 | 0x10..=0x17 | 0x20..=0x7f))
            );
        }
    }
    let run = b"\x1b%A~ x\x1b%@";
    assert_eq!(
        VideotexString.from_contents(run, run.len() - 1).err(),
        Some(BasicError::ContentsLimit)
    );
    let mut prefix = run.as_slice();
    while let Some((_, shorter)) = prefix.split_last() {
        if shorter.is_empty() {
            break; // An empty VideotexString needs no switch.
        }
        assert!(
            VideotexString
                .from_contents(shorter, shorter.len())
                .is_err()
        );
        prefix = shorter;
    }
    // Katakana G0 and mosaic G1 before and after the switch, then a C1 attribute.
    let mixed = b"\x1b(I!\x1b-}\x1b~\xa0\x1b%A~ x\x1b%@_\xa0\x81";
    assert!(VideotexString.from_contents(mixed, mixed.len()).is_ok());
    for bad in [
        &b"\x1b%A\x1b%@"[..],
        b"\x1b%@",
        b"\x1b%AX\x1b%AY\x1b%@",
        b"\x1b%AX\x1b%@\x1b%AY",
        b"\x1b%AX\x1b(BY\x1b%@",
        b"\x1b%AX\x81\x1b%@",
        b"\x1b(|B\x1b%AX\x1b%@",
        b"\x1b(I!\x1b%AX\x1b%@a",
    ] {
        assert!(VideotexString.from_contents(bad, bad.len()).is_err());
    }
}

#[test]
fn ir73_c1_designation_is_local_to_general_string() {
    for byte in 0..=u8::MAX {
        let first = [27, b'"', b'A', byte];
        let assigned = byte >> 5 == 4 && byte != 155;
        for kind in [
            GeneralString,
            VideotexString,
            GraphicString,
            ObjectDescriptor,
            TeletexString,
        ] {
            assert_eq!(
                kind.from_contents(&first, 4).is_ok(),
                kind == GeneralString && assigned
            );
        }
        if (128..160).contains(&byte) {
            let next = [27, b'"', b'A', 128, byte];
            assert_eq!(GeneralString.from_contents(&next, 5).is_ok(), assigned);
            assert!(GeneralString.from_contents(&[byte], 1).is_err());
        }
    }
    for bad in [
        &b"\x1b\x22"[..],
        b"\x1b\x22A",
        b"\x1b\x22A\x80\x1b\x22A\x81",
        b"\x1b\x22A\x80\x9b31m",
        b"\x1b\x22A\x1bA",
        b"\x1b\x22B\x81",
        b"\x1b(|B\x1b\x22A\x81\x1b(ue",
        b"\x1b\x22A\x80\x1b(|B\x81\x1b(ue",
        b"\x1b(I!\x1b\x22A\x80a",
    ] {
        assert!(GeneralString.from_contents(bad, bad.len()).is_err());
    }
    let mixed = b"\x1b(I!\x1b-L\x1b~\xb0\x1b\x22A\x80_\xb1\x9f";
    assert!(GeneralString.from_contents(mixed, mixed.len()).is_ok());
}

#[test]
fn csi_parameter_and_final_matrix_is_scoped_to_ir73() {
    // ETS 300 072 Part 1 pp. 89–92, listed by final byte.
    let commands: &[(u8, &[u8])] = &[
        (0x40, b"0123"),
        (0x41, b"0123456"),
        (0x50, b"012"),
        (0x51, b"012"),
        (0x52, b"2"),
        (0x53, b"012"),
        (0x54, b"012"),
        (0x60, b"0123"),
    ];
    let mut count = 0;
    for param in 0..=u8::MAX {
        for end in 0..=u8::MAX {
            let expected = commands
                .iter()
                .any(|(f, p)| *f == end && p.contains(&param));
            let implicit = [155, param, end];
            let first = [27, b'"', b'A', 155, param, end];
            let later = [27, b'"', b'A', 128, 155, param, end];
            assert_eq!(VideotexString.from_contents(&implicit, 3).is_ok(), expected);
            assert_eq!(GeneralString.from_contents(&first, 6).is_ok(), expected);
            assert_eq!(GeneralString.from_contents(&later, 7).is_ok(), expected);
            if expected {
                count += 1;
                for kind in [
                    GraphicString,
                    ObjectDescriptor,
                    GeneralString,
                    TeletexString,
                ] {
                    assert!(kind.from_contents(&implicit, 3).is_err());
                }
            }
        }
    }
    assert_eq!(count, 28);
}

#[test]
fn csi_scrolling_rows_and_stream_boundaries() {
    for body in [
        &b"\x9b1;1U"[..],
        b"\x9b1;99V",
        b"\x9b10;100U",
        b"\x9b99;100V",
        b"\x9b999;999U",
        b"\x9b7;24V\x9b0A",
        b"\x1b(I!\x1b-L\x1b~\xb0\x9b3@_\xb1",
        b"\x9b2P\x9b2R",
    ] {
        assert!(VideotexString.from_contents(body, body.len()).is_ok());
    }
    for bad in [
        &b"\x9b"[..],
        b"\x9b6",
        b"\x9bB",
        b"\x1b[0A",
        b"\x9b00A",
        b"\x9b2;24",
        b"\x9b;24U",
        b"\x9b1;U",
        b"\x9b0;1U",
        b"\x9b000;024U",
        b"\x9b2;000V",
        b"\x9b0002;024U",
        b"\x9b2;0024V",
        b"\x9b10;9U",
        b"\x9b100;99V",
        b"\x9b1;24W",
        b"\x9b1;24;30U",
        b"\x9b1000;999U",
        b"\x9b1;1000V",
        b"\x9b1;2\x813U",
        b"\x1b(I!\x9b0Aa",
        b"\x1b(|B\x9b1A\x1b(ue",
        b"\x1b$B!\x9b1A!",
    ] {
        assert!(VideotexString.from_contents(bad, bad.len()).is_err());
    }
    let wire = b"\x9b123;456V";
    let mut prefix = wire.as_slice();
    while let Some((_, shorter)) = prefix.split_last() {
        if !shorter.is_empty() {
            assert!(
                VideotexString
                    .from_contents(shorter, shorter.len())
                    .is_err()
            );
        }
        prefix = shorter;
    }
}

#[test]
fn csi_scrolling_compares_row_values_independently_of_padding() {
    // ETS 300 072 Part 1 §3.5.5: either row has hundreds, tens and
    // units positions; leading zeros may be omitted independently.
    let rows = [
        (7, &b"7"[..]),
        (7, b"07"),
        (7, b"007"),
        (24, b"24"),
        (24, b"024"),
        (100, b"100"),
    ];
    for (a, upper) in rows {
        for (b, lower) in rows {
            for end in *b"UV" {
                let body = [&b"\x9b"[..], upper, b";", lower, &[end]].concat();
                for (kind, prefix) in [(VideotexString, &b""[..]), (GeneralString, b"\x1b\"A")] {
                    let wire = [prefix, &body].concat();
                    assert_eq!(
                        kind.from_contents(&wire, wire.len()).is_ok(),
                        a <= b,
                        "{wire:?}"
                    );
                }
            }
        }
    }
}
