use crate::BasicType::{
    GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString,
};

fn admits(items: &[u8]) -> bool {
    let wire = [&b"\x1b%A"[..], items, b"\x1b%@"].concat();
    VideotexString.from_contents(&wire, wire.len()).is_ok()
}

#[test]
fn domain_header_controls_its_own_pel_width() {
    for format in 0xc0..=u8::MAX {
        let width = usize::from((format - 0xc0) / 4 % 8) + 1;
        for n in 0..=9 {
            let pel = [0xff].repeat(n);
            assert_eq!(
                admits(&[&[0xa1, format][..], &pel].concat()),
                format < 0xe0 && n <= width
            );
        }
    }
    assert!(!admits(b"\xa1"));
    // Narrow the width after initially using eight; do not use the old width.
    assert!(!admits(b"\xa1\xdc\xa1\xc0\xc0\xc0"));
    assert!(admits(b"\xa1\xc0\xa1\xdc\xc1\xc2\xc3\xc4\xc5\xc6\xc7\xc8"));
}

#[test]
fn geometry_operands_at_all_widths_and_instruction_boundaries() {
    for (field, width) in (0u8..8).zip(1usize..=8) {
        for opcode in (0xa4..=0xab).chain(0xb0..=0xb3).chain([0xb8]) {
            for n in 0..=4 * width + 1 {
                let numeric = [0xdf].repeat(n);
                // In the first two pairs, only prefixes that reach the
                // second or fourth coordinate supply an endpoint.
                let ok = match opcode {
                    0xb8 => n <= 2 * width,
                    0xaa | 0xab | 0xb2 | 0xb3 => {
                        (n > width && n <= 2 * width) || (n > 3 * width && n <= 4 * width)
                    }
                    _ => n != 0,
                };
                let items = [&[0xa1, 0xc0 + 4 * field, opcode][..], &numeric, b"A\x87"].concat();
                assert_eq!(admits(&items), ok, "{opcode:x} width={width} n={n}");
            }
        }
    }
    // An instruction cannot consume a control or another opcode to finish
    // a coordinate. A numeric byte is never itself a repeatable graphic.
    for items in [
        &b"\xaa\xc0\x07\xc0\xc0\xc0"[..],
        b"\xb2\xff\xff\xff\xb8",
        b"\xa4\xff\x87",
        b"\xb8\x87",
        b"\xa1\xc8\x87",
    ] {
        assert!(!admits(items));
    }
    for items in [
        &b"\xaa\xc0\xc0\xc0\xff\xb8"[..],
        b"\xb8\x07A\x87",
        b"\x1b|\xff\xa4\x87", // a mosaic, not a POINT needing coordinates
    ] {
        assert!(admits(items));
    }
}

#[test]
fn coordinate_width_resets_only_at_the_defined_boundaries() {
    // At width one, two bytes form a complete SET and LINE. At the
    // default width three, both bytes still belong to the start coordinate.
    for (between, default) in [
        (&b"\xa0"[..], false),
        (b"\xa0\xc0\xff", false),
        (b"\xa0\xc1", true),
        (b"\xa0\xff\xff", true),
        (b"\x1f@@", true),
        (b"\xbd\xdc\xc0", false),
        (b"\xa1\xc8", true),
    ] {
        let items = [&b"\xa1\xc0"[..], between, b"\xaa\xc0\xc1"].concat();
        assert_eq!(admits(&items), !default);
    }
    for (first, next, ok) in [
        (&b"\xa1\xc0"[..], &b"\xaa\xc0\xc0"[..], false),
        (b"\xa1\xc0", b"\x1f@@\xaa\xc0\xc0\xc0\xc0", true),
        (b"\xa1\xc0", b"\x1f@@\xaa\xc0\xc0", false),
        (b"\xa1\xc0\xa0\xc1", b"\xaa\xc0\xc0\xc0\xc0", true),
        (b"\xa1\xc0\xa0\xc0", b"A", false),
    ] {
        let wire = [&b"\x1b%A"[..], first, b"\x1b%@X\x1b%A", next, b"\x1b%@"].concat();
        for kind in [
            VideotexString,
            GeneralString,
            TeletexString,
            GraphicString,
            ObjectDescriptor,
        ] {
            assert_eq!(
                kind.from_contents(&wire, wire.len()).is_ok(),
                ok && kind == VideotexString
            );
        }
    }
}
