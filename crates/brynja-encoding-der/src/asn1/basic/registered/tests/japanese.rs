use super::{GraphicString, KINDS, TeletexString, VideotexString};

#[test]
fn jis_control_extension_is_not_a_separator_or_graphic_prefix() {
    use super::{BasicError, GeneralString};
    for graphics in [&b""[..], b"\x1b(I!", b"\x1b$B$\x22"] {
        for start in [&b"\x1b!F"[..], b"\x1b!F\x07"] {
            let cex = [graphics, start, &[0x1c]].concat();
            let error = |wire: &[u8]| GeneralString.from_contents(wire, wire.len()).err();
            assert_eq!(error(&cex), Some(BasicError::UnsupportedRepertoire));
            for next in 0..=u8::MAX {
                assert_eq!(
                    error(&[&cex[..], &[next]].concat()),
                    Some(BasicError::UnsupportedRepertoire)
                );
            }
        }
    }
    // The identical byte really is a standalone separator under IR 1.
    let restored = b"\x1b!F\x1d\x1b!@\x1cA";
    assert!(
        GeneralString
            .from_contents(restored, restored.len())
            .is_ok()
    );
}

const JIS_1990: &[u8] = b"\x1b&@\x1b$B!!";
const RESET: &[u8] = b"\x1b!K\x1f@@";

fn cataloguing(body: &[u8]) -> bool {
    crate::GeneralStringProfile::STANDARD
        .with_japan_marc_cex()
        .from_contents(body, body.len())
        .is_ok()
}

#[test]
fn japan_marc_cex_consumes_only_the_six_parameterless_controls() {
    use crate::{BasicError, GeneralStringProfile};
    for start in [&b""[..], RESET] {
        for first in [&b"\x1b!F"[..], b"\x1b!F\x07"] {
            let prefix = [start, JIS_1990, first, &[0x1c]].concat();
            assert!(!cataloguing(&prefix));
            for selector in 0..=u8::MAX {
                let body = [&prefix[..], &[selector]].concat();
                let valid = b"NOPQRS".contains(&selector);
                assert_eq!(cataloguing(&body), valid, "{body:?}");
                assert_eq!(
                    GeneralStringProfile::STANDARD
                        .from_contents(&body, body.len())
                        .err(),
                    Some(BasicError::UnsupportedRepertoire)
                );
                for kind in KINDS {
                    assert!(kind.from_contents(&body, body.len()).is_err());
                }
                // Follow with a complete graphic or another control. A
                // parameterless identifier must not consume any of either.
                for suffix in [&b"t%"[..], b"\x1cS", b"\x1b(BA"] {
                    assert_eq!(
                        cataloguing(&[&body[..], suffix].concat()),
                        valid,
                        "{body:?}"
                    );
                }
                for suffix in [&b"!"[..], b"\x1c", b"!\x1cN!", b"\x1b$"] {
                    assert!(!cataloguing(&[&body[..], suffix].concat()));
                }
            }
        }
    }
}

#[test]
fn japan_marc_cex_requires_ir74_and_ir168_in_the_live_left_area() {
    let cex = &b"\x1b!F\x1cN"[..];
    for start in [&b""[..], RESET] {
        for wrong in [
            &b""[..],
            b"\x1b(I!",
            b"\x1b(JA",
            b"\x1b$@!!",
            b"\x1b$B!!",
            b"\x1b$A!!",
            b"\x1b$(D0!",
            b"\x1b$(O!!",
        ] {
            let lead = [start, wrong].concat();
            // The same C0 selection with a plain separator is valid.
            assert!(
                cataloguing(&[&lead[..], b"\x1b!F\x1e"].concat()),
                "{lead:?}"
            );
            assert!(!cataloguing(&[&lead[..], cex].concat()), "{lead:?}");
        }
        let prefix = [start, JIS_1990].concat();
        for (suffix, ok) in [
            (&b"\x1b!F\x1cN!!\x1cO"[..], true),
            (b"\x1b!F\x1cN\x1b(BA\x1cO", false),
            (b"\x1b!F\x1cN\x1b!@\x1c!!", true),
            (b"\x1b!F\x1cN\x1b!@\x1cN", false),
            (b"\x1b!F\x07!\x1cN!", false),
            (b"\x1b!F\x1cN\x1b!F\x1cO", false),
            (b"\x1b-A\x0e!\x1b!F\x1cN", false),
            (b"\x1b-A\x0e!\x0f!!\x1b!F\x1cN", true),
            // Reset has already invoked G1 on the right.
            (b"\x1b-A\x1b~\xa1\x1b!F\x1cN", start.is_empty()),
            (b"\x1b-A\xa1\x1b!F\x1cN", start == RESET),
            (b"\x1b!K\x1f@@\x1b!F\x1cN", false),
        ] {
            let wire = [&prefix[..], suffix].concat();
            assert_eq!(cataloguing(&wire), ok, "{wire:?}");
        }
    }
}

#[test]
fn japan_marc_cex_obeys_saved_and_presented_definition_state() {
    for start in [&b"\x1b\x22F"[..], RESET] {
        for (intro, live) in [(&b"\x80A"[..], false), (b"\x81A", true), (b"\x82A", false)] {
            let prefix = [start, intro, JIS_1990, b"\x1b!F\x1cN"].concat();
            for (end, ok) in [
                (&b"\x85"[..], true),
                (b"\x1c\x85", false),
                (b"!\x85", false),
                // Restored IR 1 reads a separator plus ASCII N; restored
                // IR 135 needs two APS coordinates. Live IR 74 takes N.
                (b"\x85\x1cN", live || start != RESET),
                (b"\x85\x1cT", !live && start != RESET),
                (b"\x85\x1cTT", !live),
                (b"\x85\x1cN!", !live),
                (b"\x85\x1b!F\x1cN", false),
            ] {
                let wire = [&prefix[..], end].concat();
                assert_eq!(cataloguing(&wire), ok, "{wire:?}");
            }
        }
    }
}

// Row masks from strict ISO-2022-JP-3 and ISO-2022-JP-2004 decoding.
// The low bit denotes column 1; do not treat EUC compatibility aliases
// as occupied cells on the registered plane.
fn x0213_reference(final_byte: u8, row: u8) -> u128 {
    let full = (1 << 94) - 1;
    if final_byte == b'P' {
        return match row {
            1 | 3..=5 | 8 | 12..=15 | 78..=93 => full,
            94 => (1 << 86) - 1,
            _ => 0,
        };
    }
    match (row, final_byte) {
        (4, _) => (1 << 91) - 1,
        (8, _) => 0x0fff_ffc0_3fff_ffff_ffff_ffff,
        (12, _) => 0x3007_ffff_ffff_ffff_ffff_ffff,
        (13, _) => 0x3184_7fff_c07f_ffff_ffff_ffff,
        (14, b'O') => full - 1,
        (15, b'O') => (1 << 93) - 1,
        (47, b'O') => 0x1fff_ffff_fff7_ffff_ffff_ffff,
        (84, b'O') => full ^ (1 << 6),
        (94, b'O') => (1 << 89) - 1,
        _ => full,
    }
}

#[test]
fn x0213_registered_grids_and_pair_boundaries() {
    for (selector, total) in [(b'O', 8787), (b'P', 2436), (b'Q', 8797)] {
        let mut count = 0;
        for row in 1..=94 {
            let mask = x0213_reference(selector, row);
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
        for bad in [
            &[27, b'$', b'(', selector, b'!'][..],
            &[27, b'$', b'(', selector, b'!', 27, b'(', b'B', b'A'],
            &[27, b'$', b'(', selector, 0xa1, 0xa1],
            &[27, b'$', b')', selector, 14, b'!', b'!'],
            &[
                27, b'$', b'(', selector, b'!', b'!', 27, b'$', b'(', selector, b'!', b'!',
            ],
        ] {
            assert!(GraphicString.from_contents(bad, bad.len()).is_err());
        }
    }
    let switch = b"\x1b$(O!!\x1b$(P!!\x1b$(Q\x2e\x21";
    assert!(GraphicString.from_contents(switch, switch.len()).is_ok());
}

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
