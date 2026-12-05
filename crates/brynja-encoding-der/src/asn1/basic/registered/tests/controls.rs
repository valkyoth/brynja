use super::{GeneralString, KINDS, TeletexString, VideotexString};

#[test]
fn supplementary_controls_follow_the_current_registration() {
    for kind in KINDS {
        for b in 0..=u8::MAX {
            let first = [27, b'"', b'H', b];
            assert_eq!(
                kind.from_contents(&first, first.len()).is_ok(),
                kind == GeneralString && [139, 140].contains(&b)
            );
        }
    }
    // Both initial and explicitly selected IR 107 must parse the same CSI.
    // Each tuple gives the final, whether SP precedes it and the permitted digits.
    for digit in b'0'..=b'9' {
        for end in 0..=u8::MAX {
            for space in [false, true] {
                let accepted = [
                    (b'm', false, &b"04"[..]),
                    (b'J', true, b"01"),
                    (b'K', true, b"0"),
                    (b'L', true, b"0123"),
                ]
                .iter()
                .any(|&(f, s, digits)| f == end && s == space && digits.contains(&digit));
                let short = [155, digit, end];
                let long = [155, digit, b' ', end];
                let wire: &[u8] = if space { &long } else { &short };
                let tagged_short = [27, b'"', b'H', 155, digit, end];
                let tagged_long = [27, b'"', b'H', 155, digit, b' ', end];
                let tagged: &[u8] = if space { &tagged_long } else { &tagged_short };
                assert_eq!(
                    TeletexString.from_contents(wire, wire.len()).is_ok(),
                    accepted
                );
                assert_eq!(
                    GeneralString.from_contents(tagged, tagged.len()).is_ok(),
                    accepted
                );
            }
        }
    }
    for bad in [
        &b"\x1b\x22H"[..],
        b"\x1b\x22H\x9b",
        b"\x1b\x22H\x9b4",
        b"\x1b\x22H\x9b0 ",
        b"\x1b\x22H\x9b04m",
        b"\x1b\x22H\x9bm",
        b"\x1b\x22H\x9b L",
        b"\x1b\x22H\x9b4m\x81",
        b"\x1b\x22H\x9b31m",
        b"\x1b\x22H\x9b0;4m",
        b"\x1b\x22H\x8b\x1b\x22H\x8c",
        b"\x1b\x22A\x81\x1b\x22H\x8b\x81",
        b"\x1b\x22H\x8b\x1b\x22A\x9b4m",
        b"\x1b\x22H\x9b6A",
        b"\x1b(vB\x1b\x22H\x8b\x1b(ue",
        b"\x1b\x22H\x8b\x1b(vB\x8c\x1b(ue",
    ] {
        assert!(GeneralString.from_contents(bad, bad.len()).is_err());
    }
    // C0, G0 and G1 retain their meanings when C1 changes twice.
    let mixed =
        b"\x1b!E\x1a\x1b(I!\x1b-S\x1b~\xe0\x1b\x22A\x81\x1b\x22H\x8b_\x8c\x1b\x22A\x9b6A\xe1\x1a";
    assert!(GeneralString.from_contents(mixed, mixed.len()).is_ok());
    assert!(GeneralString.from_contents(b"\x8b", 1).is_err());
}

#[test]
fn primary_controls_follow_the_current_registration() {
    // Enumerate the first byte after designation, not only known-good controls.
    for kind in KINDS {
        for b in 0..=u8::MAX {
            let select = [27, b'!', b'E', b];
            let restore = [27, b'!', b'E', 26, 27, b'!', b'@', b];
            let ir106 = [8, 10, 12, 13, 26].contains(&b);
            let ir1 = [7, 8, 9, 10, 11, 12, 13, 28, 29, 30, 31].contains(&b);
            assert_eq!(
                kind.from_contents(&select, select.len()).is_ok(),
                kind == GeneralString && ir106
            );
            assert_eq!(
                kind.from_contents(&restore, restore.len()).is_ok(),
                kind == GeneralString && ir1
            );
        }
    }
    for body in [
        &b"\x1b!E"[..],
        b"\x1b!@\x07",
        b"\x1b!E\x08\x1b!E\x08",
        b"\x1b!E\x08\x07",
        b"\x1b!E\x1a\x1b!@\x07\x1a",
        b"\x1b!E\x1b!@\x07",
        b"\x1b!E\x19A",
        b"\x1b!F\x07",
        b"\x1b(vB\x1b!E\x08\x1b(ue",
    ] {
        assert!(GeneralString.from_contents(body, body.len()).is_err());
    }
    // The change to C0 must not change Katakana G0, Hebrew G1 or IR 73 C1.
    let mixed = b"\x1b(I!\x1b-S\x1b~\xe0\x1b\x22A\x81\x1b!E\x1a_\xe1\x89\x1b!@\x1f";
    assert!(GeneralString.from_contents(mixed, mixed.len()).is_ok());
    for b in [7, 28, 29, 30, 31] {
        // A control octet is data, but cannot split a pending Videotex accent.
        let body = [27, b'(', b'|', b'B', b, 27, b'(', b'u', b'e'];
        assert!(VideotexString.from_contents(&body, body.len()).is_err());
    }
}
