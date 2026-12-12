use crate::{BasicError, BasicType::VideotexString, VideotexStringProfile as Profile};

fn accepts(items: &[u8]) -> bool {
    let wire = [&b"\x1b%A"[..], items, b"\x1b%@"].concat();
    match VideotexString.from_contents(&wire, wire.len()) {
        Ok(value) => {
            assert_eq!(value.contents(), wire);
            true
        }
        Err(error) => {
            assert_eq!(error, BasicError::UnsupportedRepertoire);
            false
        }
    }
}

#[test]
fn transport_is_transparent_inside_commands_not_in_the_outer_string() {
    for (items, ok) in [
        (&b"\x1b.{\x19\x7f\x1bF\xff"[..], true),
        (b"\x1bnH\x0fe\x86@", true),
        (b"\x1b|\xff\x1b~\xbd\xdc\xc3", true),
        (b"\x19He\x1c\x20\xff\x1f\x7f\x19He", true),
        (b"\x1bC!\xb8\x1bDA\x1bE", true),
        (b"\x1b@!A\x87\x1bE\x1b.z\x19!", true),
        (b"\x81!\x1f@\x85\x83A\x1f\x85", true),
        (b"\xa1\xe0\xaa\xc0\xff\xba\xc1\xd5", true),
        (b"\xa1\xe0\xaa\xc0", false),
        (b"\x1c@", false),
        (b"\x19H\x07e", false),
        (b"\x1b@!A\x1bE\x1b.z\x19?", false),
        (b"\x80!X\x85\xa0\xc0\xd0\x1b.z\x19!", false),
        (b"\x81!\x19H\x85", false),
        (b"\xbd\xdc", false),
        (b"\xa1\xff\xbb\xc0\xc0\xc0\xc0\xc0\xc0\xc0\xc0\xc0", false),
    ] {
        for gap in 0..=items.len() {
            for b in (0x00..=0x06).chain(0x10..=0x17) {
                let mut wire = items.to_vec();
                wire.insert(gap, b);
                assert_eq!(accepts(&wire), ok, "{items:x?} {gap} {b:x}");
            }
        }
    }
    for items in [&b"\x1b\x00%A!"[..], b"\x1b%A!\x1b%\x10@"] {
        assert!(VideotexString.from_contents(items, items.len()).is_err());
    }
}

#[test]
fn raw_limits_do_not_discount_ignored_bytes_or_padding() {
    let payload = [
        &b"\x1b%A\x80!"[..],
        &[0x11].repeat(4096),
        b"X\x85\x1b.z\x19!\x1b%@",
    ]
    .concat();
    let n = payload.len();
    assert!(Profile::new(4097).from_contents(&payload, n).is_ok());
    assert_eq!(
        Profile::new(4096).from_contents(&payload, n).err(),
        Some(BasicError::MacroWorkLimit)
    );
    assert_eq!(
        Profile::new(4097).from_contents(&payload, n - 1).err(),
        Some(BasicError::ContentsLimit)
    );
    assert!(!accepts(b"\x80!X\x85\x80!\x00\x01\x02\x85\x1b.z\x19!"));
    assert!(!accepts(b"\x80!\xbc\x85\x1b.z\x19!\x00\xc0"));
    assert!(accepts(b"\x80!\xbc\x85\x1b.z\x19!\x00A"));
}

#[test]
fn both_domain_dimensions_keep_all_instruction_and_address_boundaries() {
    // At every width compare the XY and XYZ flag using the very same
    // payload. The geometry/colour suites check independent absolute sizes.
    for field in 0xc0..=0xdf {
        for opcode in 0xa0..=0xbf {
            for n in 0..=19 {
                let payload = [0xd5].repeat(n);
                let test =
                    |format| accepts(&[&[0xa1, format, opcode][..], &payload, b"X"].concat());
                assert_eq!(test(field), test(field | 0x20), "{field:x} {opcode:x} {n}");
            }
        }
    }
    assert!(accepts(b"\x0e!\x60*AB\x0fX"));
    assert!(!accepts(b"\x0e!\x60*A\x0fX"));
}

#[test]
fn supplementary_mark_checks_the_invoked_base_in_every_slot() {
    // G0 directly or by SI, G1–G3 by designation, left/right lock
    // or a single shift where assigned. In every case the byte means
    // a primary letter in the selected slot, not just the same number.
    for prefix in [
        &b"\x19H"[..],
        b"\x1bnH\x0f",
        b"\x19H\x1b)B",
        b"\x19H\x1b)B\x0e",
        b"\x19H\x1b*B\x19",
        b"\x19H\x1b*B\x1bn",
        b"\x19H\x1b*B\x1b}",
        b"\x19H\x1b+B\x1d",
        b"\x19H\x1b+B\x1bo",
        b"\x19H\x1b+B\x1b|",
    ] {
        let high = matches!(prefix.last(), Some(b'B' | b'}' | b'|'));
        for letter in b'A'..=b'Z' {
            let code = if high { letter | 0x80 } else { letter };
            let wire = [prefix, &[code, 0x87]].concat();
            assert_eq!(accepts(&wire), b"AEIOUY".contains(&letter), "{wire:x?}");
        }
    }
    for bad in [
        &b"\x19H\x1b*B\x1dE"[..],
        b"\x19H\x1b*B\x19\x89",
        b"\x19H\x1b)W\xc5",
        b"\x19H\x1b+B\x1b|E",
    ] {
        assert!(!accepts(bad));
    }
}

#[test]
fn presentation_invocations_and_table_27_overlays_are_opt_in() {
    let profile = Profile::new(1024).with_presentation_sequences();
    for (items, valid) in [
        (&b"\x1b*BX\x19Y"[..], true),
        (b"\x1b(BX\x0fY", true),
        (b"\x19\x08X\x87", true),
        (b"\x1d\x1c@@X", true),
        (b"\x1bo\x08!\x0f", true),
        (b"\x1f@@\x0fX", true),
        (b"\x19LX", true),
        (b"\x19@\x19!", true),
        (b"\x19I\x19He\x87", true),
        (b"\x19I\x19H\x1b+B\x1b|\xe5", true),
        (b"\x19I\x19H\x1b+B\x1b|\xf0", false),
        (b"\x19H\x19IX", false),
        (b"\x19I\x08X", false),
        (b"\x19L\x1d!", false), // mosaic not a repertoire letter
        (b"\x19L\xa0", false),
        (b"\x19L\x1b*B", false),
        (b"\x1b*B\x19", false),
        (b"\x1bo@", false),
        (b"\x19\x1c@", false),
        (b"\x1d\x9a", false),
        (b"\x1b(B\x1b.z\x19!", false),
    ] {
        let wire = [&b"\x1b%A"[..], items, b"\x1b%@"].concat();
        assert_eq!(
            profile.from_contents(&wire, wire.len()).is_ok(),
            valid,
            "{items:x?}"
        );
        assert!(!accepts(items), "compact: {items:x?}");
    }
    let body = [&b"\x1b%A"[..], &b"\x19I".repeat(4096), b"\x19He\x1b%@"].concat();
    assert!(profile.from_contents(&body, body.len()).is_ok());
    let dictionary = profile.with_definitions(b"\x80!X\x0fY\x85");
    let invocation = b"\x1b%A\x1b.z\x19!\x1b%@";
    assert!(
        dictionary
            .from_contents(invocation, invocation.len())
            .is_ok()
    );
}
