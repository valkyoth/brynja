use super::{GeneralString, KINDS, VideotexString};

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
