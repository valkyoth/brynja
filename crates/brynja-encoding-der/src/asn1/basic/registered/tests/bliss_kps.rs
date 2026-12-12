use super::{Asn1Error, BasicError, GraphicString, KINDS, TeletexString, VideotexString};

// Independent KPS_1997 conversion table, corrected at row 12 cell 65
// against registration sheet 6. Bit zero denotes cell 1.
const KPS_SYMBOLS: [u128; 12] = [
    0x0007_ffff_ffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff_ffff_ffff,
    0x03ff_ffff_03ff_ffff_01ff_8000,
    0x0000_1f81_ffff_ffff_ffff_ffff,
    0x0001_ffff_ffff_0001_ffff_ffff,
    0x03ff_03ff_00ff_ffff_00ff_ffff,
    0x3fff_bfff_bfff_3fff_3fff_ffff,
    0x3fff_ffff_ffff_ffff_ffff_ffff,
    0x0000_000f_ffff_ffff_ffff_ffff,
    0x0007_ffff_ffff_ffff_ffff_ffff,
    0x003f_ffff_ffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff_ffff_ffff,
];

#[test]
fn bliss_and_kps_grids_at_first_and_subsequent_use() {
    let full = (1_u128 << 94) - 1;
    for (selector, total) in [(b'F', 2285), (b'N', 8259)] {
        let mut count = 0;
        for row in 1u8..=94 {
            let mask = match (selector, row) {
                (b'F', 1) => 0x01ff_80ff,
                (b'F', 16..=39) => full,
                (b'F', 40) => (1 << 11) - 1,
                (b'N', 1..=12) => KPS_SYMBOLS.get(usize::from(row) - 1).copied().unwrap_or(0),
                (b'N', 16..=43 | 45..=93) => full,
                (b'N', 44 | 94) => (1 << 47) - 1,
                _ => 0,
            };
            count += mask.count_ones();
            for col in 1..=94 {
                let first = [27, b'$', b'(', selector, 32 + row, 32 + col];
                let later = [27, b'$', b'(', selector, b'!', b'!', 32 + row, 32 + col];
                for kind in KINDS {
                    let allowed = !matches!(kind, TeletexString | VideotexString)
                        && mask & (1 << (col - 1)) != 0;
                    for body in [&first[..], &later] {
                        assert_eq!(
                            kind.from_contents(body, body.len()).is_ok(),
                            allowed,
                            "{kind:?} {body:?}"
                        );
                    }
                }
            }
        }
        assert_eq!(count, total);
    }
}

#[test]
fn bliss_indicator_exclusions_and_complete_pairs() {
    // All 2,267 symbols, including those without a note licensing an
    // indicator. An independent consumer checks each cell's exact list.
    for (col, count) in (0x21..=0x33).zip([
        1463, 1595, 1595, 1587, 1592, 1542, 1595, 1595, 1595, 1595, 1594, 1595, 1595, 1595, 1595,
        1595, 1586, 1595, 1588,
    ]) {
        let mut accepted = 0;
        for row in 0x30..=0x48 {
            let last = if row == 0x48 { 0x2b } else { 0x7e };
            for cell in 0x21..=last {
                let body = [27, b'$', b'(', b'F', row, cell, b'#', col];
                if GraphicString.from_contents(&body, body.len()).is_ok() {
                    accepted += 1;
                }
            }
        }
        assert_eq!(accepted, count, "{col}");
    }
    for kind in KINDS {
        let broad = !matches!(kind, TeletexString | VideotexString);
        for body in [
            &b"\x1b$(F0!#!"[..], // note 3 does not rule out Action
            b"\x1b$(F0\"#&H+#3", // two separate composites
            b"\x1b$(F0!#!0\"\x1b(BA",
        ] {
            assert_eq!(kind.from_contents(body, body.len()).is_ok(), broad);
        }
        for body in [
            &b"\x1b$(F0!#&"[..], // note 3: directly coded
            b"\x1b$(F0-#!",      // note 4
            b"\x1b$(F00#!",      // blank notes
            b"\x1b$(F!!#!",      // punctuation/general row
            b"\x1b$(F0!#!#3",    // orphan after a complete composite
            b"\x1b$(F0! #!",
            b"\x1b$(F0!#",
        ] {
            assert!(
                kind.from_contents(body, body.len()).is_err(),
                "{kind:?}: {body:?}"
            );
        }
    }
}

#[test]
fn bliss_indicators_and_kps_boundaries_do_not_pass_through() {
    for col in 0x21..=0x33 {
        for body in [
            &[27, b'$', b'(', b'F', 0x23, col][..],
            &[27, b'$', b'(', b'F', 0x34, 0x46, 0x23, col],
            &[27, b'$', b'(', b'F', 0x23, col, 0x30, 0x21],
        ] {
            assert_eq!(
                GraphicString.from_contents(body, body.len()).err(),
                Some(BasicError::UnsupportedRepertoire)
            );
        }
    }
    for bad in [
        &b"\x1b$(F#4"[..],
        b"\x1b$(FH,",
        b"\x1b$(N,a",
        b"\x1b$(N/!",
        b"\x1b$(NLP",
        b"\x1b$(N~P",
        b"\x1b$(N!\x1b$(F!!",
        b"\x1b$(F\xb0\xa1",
        b"\x1b$(N\xa1\xa1",
        b"\x1b$(F!!\x1b$(F!!",
    ] {
        assert_eq!(
            GraphicString.from_contents(bad, bad.len()).err(),
            Some(BasicError::Value(Asn1Error::InvalidCharacterString)),
            "{bad:?}"
        );
    }
    for selector in *b"FN" {
        for bad in [
            &[27, b'$', b'(', selector, b'!'][..],
            &[27, b'$', b')', selector, b'!', b'!'],
        ] {
            assert!(GraphicString.from_contents(bad, bad.len()).is_err());
        }
        for outside in (0..=u8::MAX).filter(|b| !(0x21..=0x7e).contains(b)) {
            for [row, col] in [[outside, b'!'], [b'!', outside]] {
                let body = [27, b'$', b'(', selector, row, col];
                assert!(GraphicString.from_contents(&body, body.len()).is_err());
            }
        }
    }
    let switch = b"\x1b$(FH+\x1b$(N~O";
    assert!(GraphicString.from_contents(switch, switch.len()).is_ok());
}
