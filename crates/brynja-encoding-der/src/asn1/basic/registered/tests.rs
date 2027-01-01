use crate::{Asn1Error, BasicError, BasicType, DerLimits};
use BasicType::{GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString};
mod ansel;
mod areas;
mod bliss_kps;
mod chinese;
mod cns;
mod controls;
mod din31624;
mod greek_numbers;
mod ir31;
mod ir55;
mod ir77;
mod japanese;
mod jis;
mod latin_stacks;
mod national;
mod primary_data;
mod regional;
mod spacing_charts;
mod supplementary;
mod t101_c1;
mod t101_controls;
mod t101_definition;
mod t101_designation;
mod t101_macro_controls;
mod t101_macro_items;
mod t101_marks;
mod t101_picture;
mod t101_primary;
mod t101_reset;
mod vietnamese;

fn after_nsr(contents: &[u8]) -> bool {
    let b = [b"\x1b!K\x1f@@".as_slice(), contents].concat();
    GeneralString.from_contents(&b, b.len()).is_ok()
}

const KINDS: [BasicType; 5] = [
    ObjectDescriptor,
    TeletexString,
    VideotexString,
    GraphicString,
    GeneralString,
];

#[test]
fn graphic_profiles_keep_tag_state_and_output_boundaries() -> Result<(), &'static str> {
    let l = (|| {
        DerLimits::builder()
            .input_bytes(64)?
            .depth(1)?
            .nodes(1)?
            .children(1)?
            .identifier_octets(1)?
            .length_octets(1)?
            .value_bytes(62)?
            .work(64)?
            .build()
    })()
    .map_err(|_| "limits")?;
    for (kind, wire) in [
        (ObjectDescriptor, &b"\x07\x05Jones"[..]),
        (ObjectDescriptor, b"\x07\x08\x1b(uA\x1b(B~"),
        (TeletexString, b"\x14\x05A\x1b(B$"),
        (VideotexString, b"\x15\x03A \x7f"),
        (GraphicString, b"\x19\x04\x1b(u!"),
        (GeneralString, b"\x1b\x05\x1b(u!\x7f"),
        (TeletexString, b"\x14\x08\x1b(v\x26\x28\x0d\x8b\x8c"),
        (TeletexString, b"\x14\x0a\x1b(vL\x8bB\x1b(ue"),
        (ObjectDescriptor, b"\x07\x05\x1b(v\x26\x28"),
        (GeneralString, b"\x1b\x04A\x09\x0aB"),
        (VideotexString, b"\x15\x03A\x0bB"),
        (VideotexString, b"\x15\x0a\x1b(|@ B\x1b(ue"),
        (GeneralString, b"\x1b\x06\x1b\x22A\x81X\x89"),
        (GeneralString, b"\x1b\x07\x1b\x22A\x9b6AX"),
        (VideotexString, b"\x15\x09\x9b1;24U\x9b2R"),
        (VideotexString, b"\x15\x0c\x81\x1b(I1\x89_\x1b(ua\x9f"),
        (GraphicString, b"\x19\x05\x1b(I!_"),
        (GraphicString, b"\x19\x09\x1b-R\x1b~\xc2g\xd5\xff"),
        (GraphicString, b"\x19\x0d\x1b$B$\x22\x1b&@\x1b$Bt%"),
        (TeletexString, b"\x14\x08\x1b$(EVP&\\"),
        (GraphicString, b"\x19\x0c\x1b(!@A\x1b-S\x1b~\xe0\xfa"),
        (TeletexString, b"\x14\x09\x1b(vB\x1b(!@a"),
        (VideotexString, b"\x15\x0b\x1b-}\x1b~\xa0A\x1b-L\xff"),
        (VideotexString, b"\x15\x0c\x1b(d@\x1b(kG\x1b(|e"),
    ] {
        let contents = wire.get(2..).ok_or("contents")?;
        let decoded = kind.decode_exact::<1>(wire, l).map_err(|_| "decode")?;
        assert_eq!((decoded.kind(), decoded.contents()), (kind, contents));
        for other in KINDS {
            if other != kind {
                assert!(other.decode_exact::<1>(wire, l).is_err());
            }
        }
        let value = kind
            .from_contents(contents, contents.len())
            .map_err(|_| "construct")?;
        let plan = value.plan::<1>(l).map_err(|_| "plan")?;
        let mut dest = [0xa5; 16];
        assert!(plan.write_exact(&mut dest).is_err());
        assert_eq!(dest, [0xa5; 16]);
        let out = dest.get_mut(..wire.len()).ok_or("size")?;
        plan.write_exact(out).map_err(|_| "write")?;
        assert_eq!(out, wire);
        assert_eq!(
            kind.from_contents(contents, contents.len() - 1).err(),
            Some(BasicError::ContentsLimit)
        );
    }
    Ok(())
}

#[test]
fn greek_primary_cells_and_extended_designation() {
    let columns = [0xfffeu16, 0xffff, 0xffff, 0xfbfb, 0xfffe, 0x7bff];
    for kind in KINDS {
        for byte in 0..=u8::MAX {
            let assigned = usize::from(byte / 16)
                .checked_sub(2)
                .and_then(|col| columns.get(col))
                .is_some_and(|mask| mask & (1 << (byte % 16)) != 0);
            let first = [27, b'(', b'!', b'@', byte];
            assert_eq!(kind.from_contents(&first, first.len()).is_ok(), assigned);
            if (0x21..=0x7e).contains(&byte) {
                let later = [27, b'(', b'!', b'@', b'A', byte];
                assert_eq!(kind.from_contents(&later, later.len()).is_ok(), assigned);
            }
        }
        for final_byte in 0..=u8::MAX {
            let wire = [27, b'(', b'!', final_byte, b'A'];
            assert_eq!(
                kind.from_contents(&wire, wire.len()).is_ok(),
                final_byte == b'@'
                    || (matches!(kind, GraphicString | GeneralString | ObjectDescriptor)
                        && (b'A'..=b'F').contains(&final_byte))
            );
        }
        for bad in [
            &b"\x1b(!"[..],
            b"\x1b(!@",
            b"\x1b(!@A\x1b(!@A",
            b"\x1b)!@A",
            b"\x1b(!@\x1b(uA",
            b"\x1b(!@ ",
            b"\x1b(!@\x7f",
        ] {
            assert!(kind.from_contents(bad, bad.len()).is_err());
        }
        assert_eq!(
            kind.from_contents(b"\x1b(!@R", 5).err(),
            Some(BasicError::UnsupportedRepertoire)
        );
        assert!(kind.from_contents(b"\x1b(!@S\x1b(uR", 9).is_ok());
    }
}

#[test]
fn all_initial_octets_and_designated_graphic_cells() {
    // Independent row-by-row transcription of the reviewed IR 102 cells:
    // bit n of row r represents column r, row n of the register chart.
    const IR102: [u16; 6] = [0xffe6, 0xffff, 0xffff, 0xafff, 0xfffe, 0x17ff];
    for kind in KINDS {
        assert!(kind.from_contents(b"", 0).is_ok());
        for b in 0..=u8::MAX {
            let graphic = (0x21..=0x7e).contains(&b);
            let admitted_102 = graphic
                && IR102
                    .get(usize::from(b / 16) - 2)
                    .is_some_and(|mask| mask & (1 << (b % 16)) != 0);
            let starts_102 = matches!(kind, TeletexString | VideotexString);
            let fixed = b == 0x20
                || (b == 0x7f && matches!(kind, TeletexString | VideotexString | GeneralString));
            let control = match kind {
                TeletexString => [8, 10, 12, 13, 26, 139, 140].contains(&b),
                VideotexString => matches!(b, 0..=13 | 16..=26 | 28..=31 | 128..=154 | 156..=159),
                GeneralString => matches!(b, 0..=13 | 16..=26 | 28..=31),
                _ => false,
            };
            assert_eq!(
                kind.from_contents(&[b], 1).is_ok(),
                fixed || control || if starts_102 { admitted_102 } else { graphic }
            );
            assert_eq!(
                kind.from_contents(&[27, b'(', b'u', b], 4).is_ok(),
                !starts_102 && admitted_102
            );
            assert_eq!(
                kind.from_contents(&[27, b'(', b'B', b], 4).is_ok(),
                kind == TeletexString && graphic
            );
        }
    }
}

#[test]
fn katakana_cells_and_videotex_attributes_are_set_scoped() {
    for kind in KINDS {
        for cell in 0..=u8::MAX {
            let input = [27, b'(', b'I', cell];
            // The JIS X 0201 half-width chart starts at U+FF61 and ends at
            // U+FF9F, one consecutive character per GL cell starting at 2/1.
            let expected = (0xff61..=0xff9f).contains(&(0xff40 + u32::from(cell)));
            assert_eq!(
                kind.from_contents(&input, 4).is_ok(),
                expected && kind != TeletexString
            );
        }
    }
    // Both the C1 attributes and the initial C0 effectors preserve Katakana
    // G0. 6/1 is not a Katakana graphic, but is valid after restoring IR 102.
    for control in (0x80..=0x9f).chain(8..=13) {
        let expected = control != 0x9b;
        let body = [27, b'(', b'I', b'!', control, b'_'];
        assert_eq!(
            VideotexString.from_contents(&body, body.len()).is_ok(),
            expected
        );
        let invalid = [27, b'(', b'I', b'!', control, b'a'];
        assert!(
            VideotexString
                .from_contents(&invalid, invalid.len())
                .is_err()
        );
    }
    for bad in [
        &b"\x1b(I"[..],
        b"\x1b(I ",
        b"\x1b(I\x81",
        b"\x1b(I!\x1b(I!",
        b"\x1b)I\x0e!",
        b"\x1b\x22A\x81",
        b"\x9b31m",
        b"\xb1",
    ] {
        assert!(
            VideotexString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
    // ASCII-shaped cells in Katakana cannot complete a T.61 modifier.
    for bad in [&b"\x1b(vB\x1b(IA"[..], b"\x1b(vL\x1b(IA"] {
        assert!(GraphicString.from_contents(bad, bad.len()).is_err());
    }
}

#[test]
fn supplementary_positions_controls_and_g0_switches() {
    // Independent masks transcribed from the IR 103 chart; nonspacing
    // positions in column 4 cannot be admitted as standalone graphics.
    let rows = [0x09feu16, 0xf9ff, 0, 0, 0xffdf, 0x7fff];
    for kind in KINDS {
        for b in 0..=u8::MAX {
            let assigned = (0x21..=0x7e).contains(&b)
                && rows
                    .get(usize::from(b / 16) - 2)
                    .is_some_and(|mask| mask & (1 << (b % 16)) != 0);
            assert_eq!(
                kind.from_contents(&[27, b'(', b'v', b], 4).is_ok(),
                assigned && kind != VideotexString
            );
        }
    }
    let unsupported = Some(BasicError::UnsupportedRepertoire);
    for alias in [0x23, 0x24] {
        assert_eq!(TeletexString.from_contents(&[alias], 1).err(), unsupported);
        assert_eq!(
            GraphicString
                .from_contents(&[27, b'(', b'u', alias], 4)
                .err(),
            unsupported
        );
    }
    for bad in [
        &b"\x1b(v\x26\x1b(v\x28"[..],
        b"\x1b(vA",
        b"\x1b(vB",
        b"\x1b(v ",
        b"\x1b(v\x0a!",
        b"\x1b(v)",
    ] {
        assert_eq!(
            TeletexString.from_contents(bad, 16).err(),
            Some(BasicError::Value(Asn1Error::InvalidCharacterString))
        );
    }
    // Controls do not reset G0. 0x29 is graphic in IR 102, unassigned in IR 103.
    assert!(TeletexString.from_contents(b"\x1b(v!\x0a)", 16).is_err());
    assert!(
        TeletexString
            .from_contents(b"\x1b(v!\x0a\x1b(u)", 16)
            .is_ok()
    );
    for b in [14, 15, 25, 27, 29, 155] {
        assert!(TeletexString.from_contents(&[b], 1).is_err());
    }
    for b in [9, 11, 139, 140] {
        assert!(GraphicString.from_contents(&[b], 1).is_err());
    }
}

#[test]
fn escapes_are_scoped_and_never_treated_as_text() {
    let bad = Some(BasicError::Value(Asn1Error::InvalidCharacterString));
    for body in [
        &b"\x1b"[..],
        b"abc\x1b(",
        b"\x1b(Bx",
        b"\x1b(u",
        b"\x1b(u x",
        b"\x1b(u\x7f",
        b"\x1b(u~",
        b"\x1b(uA\x1b(uA",
        b"\x1b(uA\x1b(B",
        b"\x7f",
    ] {
        assert_eq!(
            ObjectDescriptor.from_contents(body, 32).err(),
            bad,
            "{body:?}"
        );
    }
    assert_eq!(VideotexString.from_contents(b"\x1b(B~", 4).err(), bad);
    // R is not a final in ISO-IR section 2.4; P designates IR 229.
    for body in [&b"\x1b$(R!!"[..], b"\x1b(u$", b"\x1b(u#", b"\xc3\xa9"] {
        assert_eq!(
            GraphicString.from_contents(body, 32).err(),
            Some(BasicError::UnsupportedRepertoire)
        );
    }
    assert!(GraphicString.from_contents(b"\x1b(ua", 4).is_ok());
    assert!(GraphicString.from_contents(b"~", 1).is_ok()); // New value starts in IR 6.
}

#[test]
fn japanese_cells_distinguish_editions() {
    // Independent EUC-JP decoder bitmap for the 1990 chart, low bit = cell 1.
    // The registration notice identifies exactly two additions to IR 87.
    for kind in KINDS {
        let mut totals = [0; 3];
        for row in 0x21..=0x7e {
            let mask: u128 = match row {
                0x21 | 0x30..=0x4e | 0x50..=0x73 => (1 << 94) - 1,
                0x22 => 0x21fe_03ff_f800_fe01_fe00_3fff,
                0x23 => 0x03ff_ffff_03ff_ffff_01ff_8000,
                0x24 => (1 << 83) - 1,
                0x25 => (1 << 86) - 1,
                0x26 => 0x00ff_ffff_00ff_ffff,
                0x27 => 0x0001_ffff_ffff_0001_ffff_ffff,
                0x28 => 0xffff_ffff,
                0x4f => (1 << 51) - 1,
                0x74 => 0x3f,
                _ => 0,
            };
            for col in 0x21..=0x7e {
                let new = mask & (1 << (col - 0x21)) != 0;
                let old = new && !(row == 0x74 && col >= 0x25);
                // IR 42 predates the added symbols, ruled lines and row 84.
                let earliest = old && !(row == 0x22 && col > 0x2e || matches!(row, 0x28 | 0x74));
                let allowed = earliest && !matches!(kind, TeletexString | VideotexString);
                let first = [27, b'$', b'@', row, col];
                let later = [27, b'$', b'@', b'!', b'!', row, col];
                for wire in [&first[..], &later] {
                    assert_eq!(kind.from_contents(wire, wire.len()).is_ok(), allowed);
                }
                let body = [27, b'&', b'@', 27, b'$', b'B', row, col];
                assert_eq!(kind.from_contents(&body, 8).is_ok(), new);
                assert_eq!(kind.from_contents(&body[3..], 5).is_ok(), old);
                totals[0] += usize::from(old);
                totals[1] += usize::from(new);
                totals[2] += usize::from(earliest);
            }
        }
        assert_eq!(totals, [6877, 6879, 6802]);
    }
}

#[test]
fn japanese_designation_and_pair_boundaries() {
    for kind in KINDS {
        let first = b"\x1b&@\x1b$Bt&";
        let mut prefix = first.as_slice();
        while let Some((_, shorter)) = prefix.split_last() {
            if !shorter.is_empty() {
                assert!(kind.from_contents(shorter, shorter.len()).is_err());
            }
            prefix = shorter;
        }
        for bad in [
            &b"\x1b$B!"[..],
            b"\x1b$B!!$",
            b"\x1b$B! ",
            b"\x1b$B!\x7f",
            b"\x1b$B!\x1b(uA",
            b"\x1b$B!\xff",
            b"\x1b$B!!\x1b$B!!",
            b"\x1b&@\x1b$Bt%\x1b&@\x1b$Bt&",
            b"\x1b$(B!!",
            b"\x1b$)B!!",
            b"\x1b&@\x1b(B!!",
            b"\x1b$B t",
            b"\x1b&@\x1b$Bt%\x1b$Bt%",
            b"\x1b(vL\x1b$B!!",
            b"\x1b(vB\x1b$B!!",
        ] {
            assert!(kind.from_contents(bad, bad.len()).is_err());
        }
        for good in [
            &b"\x1b$B!! !!\x1b(uA"[..],
            b"\x1b-L\x1b~\xb0\x1b$B!!\xb1!!",
            b"\x1b&@\x1b$Bt%\x1b$Bt$",
        ] {
            assert!(kind.from_contents(good, good.len()).is_ok());
        }
    }
}
