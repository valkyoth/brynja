use super::{KINDS, TeletexString, VideotexString};

const FULL: u128 = (1 << 94) - 1;

// Occupied positions from Python's gb2312 and iso2022_kr decoders. For the
// latter subtract the two later allocations at row 2 columns 70 and 71:
// IR 149 sheet 3.474 leaves both blank.
fn reference_row(korean: bool, row: u8) -> u128 {
    if korean {
        return match row {
            0x21 | 0x23 | 0x24 | 0x29 | 0x30..=0x48 | 0x4a..=0x7d => FULL,
            0x22 => (1 << 69) - 1,
            0x25 => 0x00ff_ffff_00ff_ffff_01ff_83ff,
            0x26 => (1 << 68) - 1,
            0x27 => (1 << 79) - 1,
            0x28 => 0x3fff_ffff_ffff_ffff_ffff_7faf,
            0x2a => (1 << 83) - 1,
            0x2b => (1 << 86) - 1,
            0x2c => 0x0001_ffff_ffff_0001_ffff_ffff,
            _ => 0,
        };
    }
    match row {
        0x21 | 0x23 | 0x30..=0x56 | 0x58..=0x77 => FULL,
        0x22 => 0x0fff_3ff3_ffff_ffff_ffff_0000,
        0x24 => (1 << 83) - 1,
        0x25 => (1 << 86) - 1,
        0x26 => 0x00ff_ffff_00ff_ffff,
        0x27 => 0x0001_ffff_ffff_0001_ffff_ffff,
        0x28 => 0x0000_01ff_ffff_fff0_03ff_ffff,
        0x29 => 0x0000_7fff_ffff_ffff_ffff_fff8,
        0x57 => (1 << 89) - 1,
        _ => 0,
    }
}

#[test]
fn gb2312_and_korean_registered_cells_are_type_scoped() {
    for (korean, prefix, total) in [(false, &b"\x1b$A"[..], 7445), (true, b"\x1b$(C", 8224)] {
        let mut count = 0;
        for row in 0x21..=0x7e {
            let mask = reference_row(korean, row);
            count += mask.count_ones();
            for col in 0x21..=0x7e {
                let pair = [row, col];
                let first = [prefix, &pair].concat();
                let later = [prefix, b"!!", &pair].concat();
                for kind in KINDS {
                    let allowed = !matches!(kind, TeletexString | VideotexString)
                        && mask & (1 << (col - 0x21)) != 0;
                    for body in [&first, &later] {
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
fn gb2312_and_korean_do_not_accept_transfer_aliases_or_partial_pairs() {
    use super::GraphicString;
    for bad in [
        &b"\x1b$(AVP"[..],
        b"\x1b$)A\x0eVP",
        b"\x1b$C0!",
        b"\x1b$)C\x0e0!",
        b"\x1b$AV",
        b"\x1b$(C0",
        b"\x1b$(C0\x1b$AVP",
        b"\x1b$(C0\x7f",
        b"\x1b-L\x1b~\xb0\x1b$(C0\xb0",
        b"\x1b$A\xd6\xd0",
        b"\x1b$(C\xb0\xa1",
        b"\x1b$AVP\x1b$AVP",
        b"\x1b$(C0!\x1b$(C0!",
        b"\x1b$A&\\",
        b"\x1b$(C\x22f",
        b"\x1b$(C\x22g",
        b"\x1b$(CI!",
        b"\x1b$(C~~",
    ] {
        assert!(
            GraphicString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
    let mixed = b"\x1b-L\x1b~\xb0\x1b$AVP\x1b$(C0!\xb1\x1b$(E&\\";
    assert!(GraphicString.from_contents(mixed, mixed.len()).is_ok());
}
