use crate::BasicType::{
    GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString,
};

// Each register chart transcribed by column (bit zero = first row).
const CHARTS: [(u8, [u16; 6]); 6] = [
    (b'F', [0xbbcf, 0xffff, 0xffff, 0xfffb, 0xffff, 0x7fff]),
    (b'}', [0xffff, 0xffff, 0, 0x8000, 0xffff, 0xffff]),
    (b'L', [0xffff; 6]),
    (b'O', [0x2003, 0xffff, 0xffff, 0xffff, 0xffff, 0x0002]),
    // IR 156 spacing cells only; a nonspacing mark alone must fail.
    (b'R', [0xffaf, 0xffff, 0, 0xf0ff, 0xffdf, 0xffff]),
    (b'S', [0, 0, 0, 0, 0xffff, 0x07ff]),
];

#[test]
fn all_g1_graphics_at_first_use_and_after_replacement() {
    for kind in [
        GraphicString,
        GeneralString,
        ObjectDescriptor,
        TeletexString,
        VideotexString,
    ] {
        for (next, masks) in CHARTS {
            for byte in 0..=u8::MAX {
                let bit = usize::from(byte / 16)
                    .checked_sub(10)
                    .and_then(|col| masks.get(col))
                    .is_some_and(|mask| mask & (1 << (byte % 16)) != 0);
                let admits =
                    |set| !matches!((kind, set), (TeletexString, b'}') | (VideotexString, b'R'));
                let allowed = admits(next);
                let first = [27, b'-', next, 27, b'~', byte];
                assert_eq!(
                    kind.from_contents(&first, first.len()).is_ok(),
                    allowed && bit
                );
                for (prev, _) in CHARTS {
                    // E0 is assigned in every one of these charts.
                    let other = [27, b'-', prev, 27, b'~', 0xe0, 27, b'-', next, byte];
                    let ok = allowed && bit && prev != next && admits(prev);
                    assert_eq!(kind.from_contents(&other, other.len()).is_ok(), ok);
                }
                if byte >= 0xa0 {
                    let still_active = [27, b'-', next, 27, b'~', 0xe0, b'A', byte];
                    assert_eq!(
                        kind.from_contents(&still_active, still_active.len())
                            .is_ok(),
                        allowed && bit
                    );
                }
            }
        }
    }
}

#[test]
fn gl_and_gr_are_independent_and_reset_per_value() -> Result<(), &'static str> {
    // IR 72 in GL has no '!'. G1 remains in GR across G0 changes, controls and SPACE.
    let good = b"\x1b(d@\x1b-}\x1b~\xff\x81 @\x1b(u!\xdf";
    assert!(VideotexString.from_contents(good, good.len()).is_ok());
    // A designation and invocation cannot be truncated at any point.
    for len in 1..6 {
        let short = b"\x1b-}\x1b~\xff".get(..len).ok_or("prefix length")?;
        assert!(VideotexString.from_contents(short, len).is_err());
    }
    for bad in [
        &b"\xff"[..],
        b"\x1b~\xff",
        b"\x1b-}\xff",
        b"\x1b-}\x0e\x7f",
        b"\x1b.}\x1b}\xff",
        b"\x1b/}\x1b|\xff",
        b"\x1b-}\x1b~\x9f",
        b"\x1b-}\x1b~\xff\x1b~\xff",
        b"\x1b-}\x1b~\xff\x1b-L\x1b~\xff",
        b"\x1b(d@\x1b-}\x1b~\xff!",
        b"\x1b-}\x1b~\xff\x1b-L",
    ] {
        assert!(
            VideotexString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
    // Neither designation nor a previously active right half may swallow a pending T.61 mark.
    for mark in *b"BL" {
        let after = [27, b'-', b'L', 27, b'~', 0xe9, 27, b'(', b'v', mark, 0xe9];
        let before = [27, b'(', b'v', mark, 27, b'-', b'L', 27, b'~', 0xe9];
        assert!(GraphicString.from_contents(&before, before.len()).is_err());
        assert!(GraphicString.from_contents(&after, after.len()).is_err());
    }
    Ok(())
}
