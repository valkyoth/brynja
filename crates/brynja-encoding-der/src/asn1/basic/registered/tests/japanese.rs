use super::{GraphicString, KINDS, TeletexString, VideotexString};

#[test]
fn supplementary_japanese_grid_matches_euc_jp_plane_two() {
    // Independent EUC-JP SS3 decoder, low bit = first column.
    let mut total = 0;
    for row in 0x21..=0x7e {
        let mask: u128 = match row {
            0x22 => 0x0001_fc00_0000_000e_01ff_c000,
            0x26 => 0x0fff_0b5f_0000_0000_0000_0000,
            0x27 => 0x3ffe_0000_0000_3ffe_0000_0000,
            0x29 => 0xffff_0000_ddab,
            0x2a => 0x007f_ffff_ffff_ffff_feff_ffff,
            0x2b => 0x007f_ffff_ffff_fff7_f7ff_ffff,
            0x30..=0x6c => (1 << 94) - 1,
            0x6d => (1 << 67) - 1,
            _ => 0,
        };
        total += mask.count_ones();
        for col in 0x21..=0x7e {
            let first = [27, b'$', b'(', b'D', row, col];
            let later = [27, b'$', b'(', b'D', b'0', b'!', row, col];
            for kind in KINDS {
                let allowed = !matches!(kind, TeletexString | VideotexString)
                    && mask & (1 << (col - 0x21)) != 0;
                for wire in [&first[..], &later] {
                    assert_eq!(
                        kind.from_contents(wire, wire.len()).is_ok(),
                        allowed,
                        "{kind:?} {wire:?}"
                    );
                }
            }
        }
    }
    assert_eq!(total, 6067);
}

#[test]
fn japanese_designations_preserve_pair_boundaries() {
    for bad in [
        &b"\x1b$@!"[..],
        b"\x1b$(D0",
        b"\x1b$(D0\x1b$@!!",
        b"\x1b$@!!\x1b$@!!",
        b"\x1b$(D0!\x1b$(D0!",
        b"\x1b$(@!!",
        b"\x1b$D0!",
        b"\x1b$)D0!",
        b"\x1b$(D\xb0\xa1",
    ] {
        assert!(
            GraphicString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
    let switched = b"\x1b$@!!\x1b$(D0!\x1b$B(!";
    assert!(
        GraphicString
            .from_contents(switched, switched.len())
            .is_ok()
    );
}
