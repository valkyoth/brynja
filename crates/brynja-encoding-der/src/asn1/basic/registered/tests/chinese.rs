use super::KINDS;

#[test]
fn chinese_cells_match_converter_and_chart() {
    for kind in KINDS {
        let (mut converted, mut chart_only) = (0, 0);
        for row in 0x21..=0x7e {
            // GNU libc 2.44 ISO-2022-CN-EXT -> UTF-32BE, fresh decoder per
            // pair, with the converter's G1 designation and shift-out.
            let mask: u128 = match row {
                0x22 => 0x0fff_3ff3_ffff_ffff_ffff_0000,
                0x24 => (1 << 83) - 1,
                0x25 => (1 << 86) - 1,
                0x26 => 0x00ff_ffff_00ff_ffff,
                0x27 => 0x0001_ffff_ffff_0001_ffff_ffff,
                0x28 => 0x0000_01ff_ffff_fff0_bfff_ffff,
                0x29 => 0x0000_7fff_ffff_ffff_ffff_fff8,
                0x2a => 0x3fff_ffbf_ffff_ffff_ffff_ffff,
                0x2b => 1 << 31,
                0x2e => (1 << 92) - 1,
                0x57 => (1 << 89) - 1,
                0x78 | 0x79 => 0,
                _ => (1 << 94) - 1,
            };
            for col in 0x21..=0x7e {
                let mapped = mask & (1 << (col - 0x21)) != 0;
                let extra = matches!(
                    (row, col),
                    (0x26, 0x5c..=0x71) | (0x28, 0x3f) | (0x2a, 0x67) | (0x2b, 0x21..=0x3f)
                );
                assert!(!(mapped && extra));
                converted += usize::from(mapped);
                chart_only += usize::from(extra);
                for body in [
                    &[27, b'$', b'(', b'E', row, col][..],
                    &[27, b'$', b'(', b'E', b'V', b'P', row, col],
                ] {
                    assert_eq!(
                        kind.from_contents(body, body.len()).is_ok(),
                        mapped || extra
                    );
                }
            }
        }
        assert_eq!((converted, chart_only), (8388, 55));
    }
}

#[test]
fn chinese_pairs_and_designations_are_indivisible() {
    for kind in KINDS {
        for bad in [
            &b"\x1b$("[..],
            b"\x1b$(E",
            b"\x1b$(EV",
            b"\x1b$(EVP!",
            b"\x1b$(EV\x1b$B!!",
            b"\x1b$(EV ",
            b"\x1b$(EV\x7f",
            b"\x1b$(EV\xff",
            b"\x1b$(E VP",
            b"\x1b$(EVP\x1b$(EVP",
            b"\x1b$)E\x0eVP",
            b"\x1b$EVP",
            b"\x1b&@\x1b$(EVP",
            b"\x1b(vL\x1b$(EVP",
            b"\x1b$(Ex!",
            b"\x1b$(Ey~",
        ] {
            assert!(kind.from_contents(bad, bad.len()).is_err());
        }
        let mixed = b"\x1b-L\x1b~\xb0\x1b$(EVP\xb1&\\\x1b$B!!\x1b$(E+!";
        assert!(kind.from_contents(mixed, mixed.len()).is_ok());
    }
}
