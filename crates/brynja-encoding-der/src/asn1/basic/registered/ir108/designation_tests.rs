use crate::BasicType::VideotexString;

fn admits(items: &[u8]) -> bool {
    let wire = [&b"\x1b%A"[..], items, b"\x1b%@"].concat();
    VideotexString.from_contents(&wire, wire.len()).is_ok()
}

#[test]
fn designation_table_checks_every_final_and_requires_immediate_use() {
    // Independent Table 1 rows: initial set, supported assignments and an
    // invocation of the selected slot. 3C is SET COLOR in the picture set
    // and a spacing character in every other set.
    for (i, default, finals, use_slot) in [
        (b'(', b'B', &b"B|"[..], &b"<"[..]),
        (b')', b'W', b"B|W}{", b"\xbc"),
        (b'-', b'W', b"W}{", b"\xbc"),
        (b'*', b'|', b"B|W}{", b"\x19<"),
        (b'.', b'|', b"W}{", b"\x19<"),
        (b'+', b'}', b"B|W}{", b"\x1d<"),
        (b'/', b'}', b"W}{", b"\x1d<"),
    ] {
        for f in 0..=u8::MAX {
            let prefix = [0x1b, i, f];
            assert_eq!(
                admits(&[&prefix[..], use_slot].concat()),
                f != default && finals.contains(&f)
            );
            assert!(!admits(&prefix));
        }
    }
    for bad in [
        &b"\x1b.B\x19A"[..],
        b"\x1b({A",
        b"\x1b*z\x19!",
        b"\x1b.}\x1d!",
        b"\x1b)B\x07\xc1",
        b"\x1b!@A",
    ] {
        assert!(!admits(bad));
    }
}

#[test]
fn active_designation_updates_both_halves_and_accent_base_selection() {
    // G1 invoked in both halves. Redesignate it to primary, then mosaic,
    // then back to pictures. Each immediate use occurs in a different half.
    assert!(admits(b"\x0e<\x1b)BA\xc1\x1b-}\xff\x7f\x1b)W=\\\xc1"));
    assert!(!admits(b"\x0e<\x1b)BA\x1b-}\xff@"));
    assert!(admits(b"\x1b)B\xc1\x1b(|H\xe5")); // G0 mark, G1 primary base
    assert!(!admits(b"\x1b)B\xc1\x1b(|He")); // e belongs to supplementary GL
    assert!(!admits(b"\x1b(|!\x1bo!\x19H\x0fe")); // SI no longer selects primary
    for cell in 0xa0..=u8::MAX {
        assert!(admits(&[27, b'-', b'{', cell, 0x87]));
        assert_eq!(
            admits(&[27, b')', b'B', cell, 0x87]),
            (0xa1..=0xfe).contains(&cell)
        );
    }
}

#[test]
fn single_shifted_pictures_and_saved_designations_do_not_leak() {
    for (i, shift) in [(b'.', 0x19), (b'/', 0x1d)] {
        for cell in 0..=u8::MAX {
            let is_complete =
                matches!(cell, 0x20 | 0x38 | 0x3c | 0x3e..=0x3f | 0xa0 | 0xb8 | 0xbc | 0xbe..=0xbf);
            assert_eq!(admits(&[27, i, b'W', shift, cell, b'A', 0x87]), is_complete);
        }
        assert!(!admits(&[27, i, b'W', shift, 0xbd, 0xdc, 0xff]));
    }
    assert!(!admits(b"\x1b.{\x19@\x1b%@A\x1b%AA")); // changed but no lock left active
    assert!(admits(b"\x1b.{\x19@\x1b%@A\x1b%A\x1f@@\x19He"));
    assert!(admits(b"\x1b.{\x19@\x1b*|\x19He\x1b%@A\x1b%AA"));
    assert!(!admits(b"\x1b.{\x19@\xa0\xc1\x1b%@A\x1b%AA")); // selective RESET is not NSR
}
