//! JIS C 6225:1979 CEX wire examples. The narrow catalogue agreement
//! and the default rejection sweep are independent tests in japanese.rs.
use crate::{BasicError, GeneralStringProfile as Profile};

const JIS: Profile = Profile::STANDARD.with_jis_c6225_cex();
const PREFIX: &[u8] = b"\x1b!F\x1c";
const KANJI: &[u8] = b"\x1b&@\x1b$B!!";

fn accepts(data: &[u8]) -> bool {
    JIS.from_contents(data, data.len()).is_ok()
}

fn command(suffix: &[u8]) -> bool {
    accepts(&[PREFIX, suffix].concat())
}

#[test]
fn jis_c6225_all_assigned_selectors() -> Result<(), &'static str> {
    let grid = Profile::STANDARD.with_jis_c6225_grid(4, 1).ok_or("grid")?;
    let mut count = 0;
    for id in 0..=u8::MAX {
        // One valid context and a complete operand for each assigned entry.
        let after = match id {
            0x21..=0x28 | 0x2a..=0x31 | 0x34 => &b"q"[..],
            0x29 => b"aq",
            0x32 => b"pA?",
            0x33 => b"qAB",
            0x5a => b"ABC\x1c[",
            0x5c | 0x5f => b"AB",
            0x5e => b"A",
            _ => b"",
        };
        let before = if id == 0x5b { &b"ZABC\x1c"[..] } else { b"" };
        let body = [PREFIX, before, &[id], after].concat();
        let assigned = matches!(id, 0x21..=0x34 | 0x40..=0x5f);
        let value = grid.from_contents(&body, body.len());
        assert_eq!(value.is_ok(), assigned, "{body:?}");
        if assigned {
            count += 1;
            let value = value.map_err(|_| "command")?;
            assert!(value.uses_agreement());
            assert_eq!(value.contents(), body);
            assert_eq!(
                grid.from_contents(&body, 1).err(),
                Some(BasicError::ContentsLimit)
            );
        }
        for other in [
            Profile::STANDARD,
            grid.with_japan_marc_cex(),
            Profile::STANDARD.with_private_iso6429(),
        ] {
            assert!(other.from_contents(&body, body.len()).is_err());
        }
    }
    assert_eq!(count, 52);
    // The JIS agreement must not reinterpret FS under another C0.
    assert!(accepts(b"\x1b!F\x1c@\x1b!@\x1c~"));
    assert!(!command(b"~"));
    assert!(!command(b""));
    assert!(!command(b"@ \x1c!"));
    Ok(())
}

#[test]
fn jis_c6225_decimal_arity_and_selection() -> Result<(), &'static str> {
    // Selection parameters are decimal, not binary or ASCII. Exercise valid and
    // invalid choices independently of the parser's digit conversion.
    for n in 0..=99 {
        let tens = 0x20 + n / 10;
        let digit = 0x70 + n % 10;
        for (id, valid) in [
            (0x28, n < 4),
            (0x2a, n < 8 || (11..18).contains(&n)),
            (0x2b, n < 7),
            (0x2c, n < 9),
            (0x2d, (1..5).contains(&n)),
            (0x2e, (1..5).contains(&n)),
            (0x2f, n < 3),
            (0x30, n > 0),
            (0x31, n < 12),
            (0x34, n < 3),
        ] {
            assert_eq!(command(&[id, 0x20, tens, digit]), valid, "{id:x} {n}");
        }
    }

    // Lengths are selected so that every operand would be legal in
    // isolation. Reject an extra separator even with a valid last digit.
    for (id, min, max) in [
        (0x21, 1, 1),
        (0x22, 1, 2),
        (0x23, 1, 9),
        (0x24, 1, 1),
        (0x25, 1, 1),
        (0x26, 1, 2),
        (0x27, 1, 2),
        (0x28, 1, 2),
        (0x29, 2, 4),
        (0x2a, 1, 9),
        (0x2b, 1, 1),
        (0x2c, 1, 2),
        (0x2d, 1, 9),
        (0x2e, 1, 9),
        (0x2f, 1, 2),
        (0x30, 1, 4),
        (0x31, 1, 9),
        (0x32, 1, 1),
        (0x33, 1, 2),
        (0x34, 1, 1),
    ] {
        for len in 0..=9 {
            let suffix = if id == 0x32 { &b"AB0"[..] } else { b"AB" };
            let params = b"aaaaaaaaaq".get(10 - len..).ok_or("params")?;
            let setup = if id == 0x32 { &b"0q\x1c"[..] } else { b"" };
            let bytes = [setup, &[id], params, suffix].concat();
            assert_eq!(command(&bytes), (min..=max).contains(&len), "{bytes:?}");
        }
    }
    for bad in [
        &b"*a!x"[..],
        b",ay",
        b"-ap",
        b".eu",
        b"/bp",
        b"0ap",
        b"0aaar",
        b"0aar",
        b"1a!r",
        b"2rAB0",
        b"3apA",
    ] {
        assert!(!command(bad), "{bad:?}");
    }
    Ok(())
}

#[test]
fn jis_c6225_follows_live_graphic_boundaries() {
    for start in [&b""[..], b"\x1b!K\x1f@@"] {
        for (tail, single, double) in [
            (&b"^A"[..], true, false),
            (b"^!!", true, true),
            (b"_!!", true, false),
            (b"_!!!!", true, true),
            (b"3q!!", true, true),
            (b"3aq!!", true, false),
            (b"3at!!!!", true, true),
            (b"3q!", false, false),
            (b"3q!\x1c@", false, false),
            (b"3q\x1b(BA", false, false),
            (b"Z!\x1c[", true, false),
            (b"Z!!\x1c[", true, true),
            (b"Z!!", false, false),
            (b"Z\x1c[", false, false),
            (b"Z!!\x1cZ!!\x1c[\x1c[", false, false),
            (b"Z!!\x1c@\x1c[", false, false),
            (b"[", false, false),
            (b"\\!", false, false),
            (b"\\!!", true, true),
            (b"/\x60q\x1c\\!", true, false), // graphic id, one byte
            (b"/aq\x1c\\!", true, true),     // one-byte code even under Kanji
            (b"/bq\x1c\\!", false, false),   // split two-byte code
            (b"/br\x1c\\!!", true, true),
            (b"/aq\x1c\\\x1c@", false, false),
            (b"/aq\x1c]\x1c\\!", false, false),
            (b"/aq\x1c]\x1c\\!!", true, true),
            (b"0q\x1c2p!!0", false, true), // exactly one id, one nibble
            (b"0q\x1c2p!0", true, false),
            (b"0q\x1c2q!!0", true, true), // external id, default two bytes
        ] {
            for (g0, valid) in [(&b""[..], single), (KANJI, double)] {
                let body = [start, g0, PREFIX, tail].concat();
                assert_eq!(accepts(&body), valid, "{body:?}");
            }
        }
    }
}

#[test]
fn jis_c6225_patterns_obey_grid_scan_and_packing() -> Result<(), &'static str> {
    assert!(JIS.with_jis_c6225_grid(0, 1).is_none());
    assert!(JIS.with_jis_c6225_grid(1, 0).is_none());
    let grid = JIS.with_jis_c6225_grid(5, 3).ok_or("grid")?;
    for (setup, count) in [
        (&b"0e\x73"[..], 6), // 5x3 horizontal, per-line rounding
        (b"0ecp", 6),
        (b"0ecq", 5),
        (b"0ecap", 5),
        (b"0ec\x60q", 4),
        (b"0ecaq", 4),
        (b"0u", 10), // default square
    ] {
        for n in 0..=count {
            let tail = [
                setup,
                b"\x1c2pA",
                b"0123456789".get(..n).ok_or("nibbles")?,
                b"\x1c@",
            ]
            .concat();
            assert_eq!(command(&tail), n == count, "{tail:?}");
        }
    }
    for setup in [&b""[..], b"0q\x1c]\x1c"] {
        let body = [PREFIX, setup, b"2pA01234?"].concat();
        assert!(grid.from_contents(&body, body.len()).is_ok());
        assert!(!accepts(&body));
    }
    for byte in 0..=u8::MAX {
        let body = [&b"0q\x1c2pA"[..], &[byte]].concat();
        assert_eq!(command(&body), (0x30..=0x3f).contains(&byte));
    }
    assert!(command(b"0q\x1c/aq\x1c2qA?"));
    assert!(!command(b"0q\x1c/aq\x1c2qAB?"));
    Ok(())
}

#[test]
fn jis_c6225_modes_are_scoped_to_values_and_definitions() {
    assert!(command(b"/aq\x1c\\A"));
    assert!(!command(b"\\A"));
    for (def, live) in [(0x80, false), (0x81, true), (0x82, false)] {
        let head = [
            b"\x1b!F\x1c@\x1b\x22F".as_slice(),
            &[def],
            b"A\x1c/aq\x1c0q",
        ]
        .concat();
        for tail in [&b"\x1c\\A"[..], b"\x1c2pA0"] {
            let during = [&head[..], tail, b"\x85"].concat();
            assert!(accepts(&during), "{during:?}");
            let after = [&head[..], b"\x85", tail].concat();
            assert_eq!(accepts(&after), live, "{after:?}");
        }
    }
}

#[test]
fn jis_c6225_large_operands_do_not_wrap_or_expand() {
    let nines = [0x29; 32768];
    let zeros = [0x20; 32768];
    for (id, suffix, ok) in [
        (b'!', &b"y"[..], true),
        (b'3', b"yAB", true),
        (b'4', b"p", false),
        (b'*', b"q", false),
        (b'0', b"y\x1c2pA0", false),
    ] {
        assert_eq!(command(&[&[id][..], &nines, suffix].concat()), ok);
    }
    assert!(command(&[&b"+"[..], &zeros, b"v"].concat()));
    assert!(command(&[&b"#"[..], &[0x69; 32768], b"p"].concat()));
    assert!(!command(&[&b"#"[..], &[0x69; 32768]].concat()));
    assert!(!command(&[&b"3a"[..], &nines, b"yAB"].concat()));
    assert!(!command(&[&b"/a"[..], &nines, b"y\x1c\\AB"].concat()));
}

#[test]
fn jis_c6225_pattern_addresses_do_not_extend_text_charts() {
    for (chart, id) in [
        (&b"\x1b(I!"[..], &b"~"[..]),
        (b"\x1b$@!!", b"~~"),
        (b"\x1b$B!!", b"~~"),
        (KANJI, b"~~"),
    ] {
        let header = [chart, PREFIX, b"0q\x1c2p"].concat();
        assert!(accepts(&[&header[..], id, b"0"].concat()), "{chart:?}");
        assert!(!accepts(&[&header[..], id, b"0", id].concat()));
        assert!(!accepts(&[&header[..], b"\x7f0"].concat()));
        assert!(!accepts(&[chart, PREFIX, b"^", id].concat()));
    }
    // A vacant GB 2312 address does not get the Japanese exception.
    assert!(!accepts(b"\x1b$A!!\x1b!F\x1c0q\x1c2p~~0"));
}
