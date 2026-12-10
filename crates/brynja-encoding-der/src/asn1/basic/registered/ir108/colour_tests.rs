use crate::BasicType::VideotexString;

fn admits(items: &[u8]) -> bool {
    let wire = [&b"\x1b%A"[..], items, b"\x1b%@"].concat();
    VideotexString.from_contents(&wire, wire.len()).is_ok()
}

#[test]
fn palette_controls_follow_address_width_not_coordinate_width() {
    // Independent length oracle: list the valid endings of the first four
    // blink processes, with and without the final start delay.
    for (format, address) in (0xc0..=0xdf).zip((1usize..=4).cycle()) {
        let mut endings = [[0; 2]; 4];
        let mut next = 0;
        for [without_delay, with_delay] in &mut endings {
            next += address + 2;
            *without_delay = next;
            next += 1;
            *with_delay = next;
        }
        for n in 0..=next {
            let data = [0xff].repeat(n);
            for (opcode, ok) in [
                (0xbc, true),
                (0xbe, n <= 2 * address),
                (
                    0xbf,
                    n == 0 || endings.iter().flatten().any(|&end| end == n),
                ),
            ] {
                let items = [&[0xa1, format, opcode][..], &data, b"A\x87"].concat();
                assert_eq!(admits(&items), ok, "{format:x} {opcode:x} {n}");
            }
        }
    }
    // Zero intervals can cancel; all six bits of each timing and colour
    // field are data. Numeric payloads are not themselves repeatable text.
    for data in 0xc0..=u8::MAX {
        assert!(admits(&[
            0xbe, data, data, 0xbc, data, 0xbf, data, data, data, data
        ]));
    }
    assert!(!admits(b"\xbf\xc0\xc0\x07\xc0"));
    assert!(!admits(b"\xbc\xff\x87"));
    assert!(admits(b"\xbc\xbe\xbf"));
}

#[test]
fn palette_width_obeys_selective_and_nonselective_resets() {
    // With four-byte addresses this is a short second SELECT address;
    // with the initial one-byte address the same bytes are reserved.
    for (reset, valid) in [
        (&b"\xa0\xc0"[..], true),
        (b"\xa0\xc1", false),
        (b"\x1f@@", false),
        (b"\xbc\xbe\xbf", true),
    ] {
        let items = [&b"\xa1\xc3"[..], reset, b"\xbe\xc0\xc0\xc0\xc0\xc0"].concat();
        assert_eq!(admits(&items), valid);
    }
}

#[test]
fn right_pdi_lock_requires_use_and_preserves_left_chart_and_domain() {
    for &lock in b"}|" {
        let prefix = [0xa1, 0xc3, 0x1b, b'o', b'!', 0x1b, lock, 0xa1, 0x1b, b'~'];
        for (next, valid) in [
            (&b"\xbe\xff\xff\xff\x7f"[..], true), // wide addresses; GL still mosaic
            (b"\xbf\xff\xff\xff", false),         // incomplete at this DOMAIN width
            (b"\xbc\x87", false),                 // first PDI isn't a repeatable graphic
            (b"\xff", false),
            (b"A", false),
            (b"", false),
        ] {
            assert_eq!(admits(&[&prefix[..], next].concat()), valid);
        }
    }
    assert!(!admits(b"\x1b~\xbc")); // G1 already in GR
    assert!(admits(b"\x1b|\xff\x1b~\xbc\x1b%@A\x1b%A\xbe")); // default restored on re-entry
}
