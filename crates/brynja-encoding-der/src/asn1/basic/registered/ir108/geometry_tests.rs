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

#[test]
fn curved_and_closed_shapes_keep_their_own_operand_boundaries() {
    for (field, width) in (0u8..8).zip(1usize..=8) {
        for opcode in (0xac..=0xaf).chain(0xb4..=0xb7) {
            // Minimum complete prefix before the last (possibly short)
            // coordinate. A circle omits the endpoint; a polygon closes
            // back to its start without consuming another coordinate.
            let prefix = match opcode {
                0xac | 0xad => 0,
                0xb6 | 0xb7 => 2 * width,
                _ => width,
            };
            for n in 0..=5 * width {
                let coords = [0xc9].repeat(n);
                let items = [&[0xa1, 0xc0 + 4 * field, opcode][..], &coords, b"A\x87"].concat();
                assert_eq!(
                    admits(&items),
                    n > prefix,
                    "opcode={opcode:x} width={width} n={n}"
                );
            }
        }
    }
}

#[test]
fn packed_points_use_six_payload_bits_and_only_assigned_counts() {
    for count in 0u8..64 {
        for n in 0..=9usize {
            let pixels = [0xe3].repeat(n);
            let items = [&[0xb9, 0xc0 | count][..], &pixels, b"A\x87"].concat();
            assert_eq!(
                admits(&items),
                (1..=48).contains(&count) && 6 * n >= usize::from(count)
            );
        }
    }
    assert!(!admits(b"\xb9\xc7\xc1\x07\xc2"));
    assert!(!admits(b"\xb9\xc6\xff\x87"));
    assert!(admits(b"\xb9\xc1\xffA\x87"));
}

#[test]
fn text_and_texture_check_fixed_fields_before_optional_dimensions() {
    for a in 0xc0..=u8::MAX {
        assert!(admits(&[0xa2, a]));
        assert!(admits(&[0xa3, a]));
        for b in 0xc0..=u8::MAX {
            assert!(admits(&[0xa2, a, b]));
        }
    }
    for (field, width) in (0u8..8).zip(1usize..=8) {
        for (opcode, header) in [(0xa2, 2), (0xa3, 1)] {
            for n in 0..=width + 3 {
                let data = [0xff].repeat(n);
                let items = [&[0xa1, 0xc0 + 4 * field, opcode][..], &data, b"A\x87"].concat();
                assert_eq!(admits(&items), n != 0 && n <= width + header);
            }
        }
    }
    assert!(!admits(b"\xa2\x07\xc0"));
    assert!(!admits(b"\xa3\xc0\x87"));
    assert!(admits(b"\xa2\xc0\xa3\xffA\x87"));
}

// Read the packed pairs as a token stream: a move consumes one pair; a
// change consumes its suffix too. In polygon mode a null toggle is skipped
// while looking for that suffix (X3.110 §5.3.3.6.5).
fn moves_complete(bytes: &[u8], polygon: bool) -> bool {
    let mut pairs = bytes
        .iter()
        .flat_map(|b| [(b >> 4) & 3, (b >> 2) & 3, b & 3]);
    while let Some(step) = pairs.next() {
        if step == 0 && !pairs.any(|change| !polygon || change != 0) {
            return false;
        }
    }
    !bytes.is_empty()
}

#[test]
fn incremental_moves_consume_modifiers_across_bytes_but_not_across_opcodes() {
    for (opcode, polygon) in [(0xba, false), (0xbb, true)] {
        for a in 0xc0..=u8::MAX {
            for b in 0xc0..=u8::MAX {
                assert_eq!(
                    admits(&[opcode, 0xc0, 0xc0, 0xc0, a, b]),
                    moves_complete(&[a, b], polygon),
                    "opcode={opcode:x} data={a:x},{b:x}"
                );
            }
        }
        for field in 0u8..8 {
            let width = usize::from(field) + 1;
            let step = [0xc0].repeat(width);
            let prefix = [&[0xa1, 0xc0 + 4 * field, opcode][..], &step].concat();
            assert!(!admits(&prefix));
            assert!(admits(&[&prefix[..], b"\xd5"].concat()));
            assert!(!admits(&[&prefix[..], b"\xd4\xb8"].concat()));
        }
    }
    assert!(admits(b"\xba\xc0\xc0\xc0\xd0")); // 01 00 00: toggle completes
    assert!(!admits(b"\xbb\xc0\xc0\xc0\xd0")); // polygon still awaits modifier
    assert!(admits(b"\xbb\xc0\xc0\xc0\xd0\xd5"));
    assert!(!admits(b"\xbb\xc0\xc0\xc0\xd5\x87")); // move data isn't text
    assert!(admits(b"\x1b|\xff\xbb\x87")); // same byte is a mosaic after LS3R
}
