use super::GeneralString;

fn admits(suffix: &[u8]) -> bool {
    let body = [b"\x1b!K\x1f@@".as_slice(), suffix].concat();
    GeneralString.from_contents(&body, body.len()).is_ok()
}

#[test]
fn all_post_reset_picture_opcodes_have_a_bounded_operand_witness() {
    // T.101 Table D.3, §§D.5.3.2–3. With one-byte coordinates these
    // are the shortest operands in the implemented two-dimensional profile.
    let lengths = [
        0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 1, 1, 2, 2, 1, 1, 2, 2, 2, 2, 3, 3, 0, 2, 2, 2, 0, 2,
        0, 0,
    ];
    for (opcode, width) in (0xa0..=0xbf).zip(lengths) {
        let first = match opcode {
            0xb9 => 0xc1, // one bit per colour
            0xbd => 0xdc, // fixed WAIT introducer
            _ => 0xd5,
        };
        for n in 0..=width {
            let mut high = [0xd5].repeat(n);
            if let Some(byte) = high.first_mut() {
                *byte = first;
            }
            let mut low = high.clone();
            for byte in &mut low {
                *byte &= 0x7f;
            }
            let mut mixed = high.clone();
            for byte in mixed.iter_mut().skip(1).step_by(2) {
                *byte &= 0x7f;
            }
            for parts in [
                // Only GR, only GL (GR is mosaic), then G1 in both areas.
                [b"\xa1\xc0".as_slice(), &[opcode], &high, b"A\x87"],
                [
                    b"\xa1\xc0\x1b|\xff\x0e",
                    &[opcode & 0x7f],
                    &low,
                    b"\x0fA\x87",
                ],
                [b"\xa1\xc0\x0e", &[opcode & 0x7f], &mixed, b"\x0fA\x87"],
            ] {
                assert_eq!(admits(&parts.concat()), n == width, "{opcode:x}/{n}");
            }
        }
    }
}

#[test]
fn post_reset_attributes_and_incremental_data_end_at_the_right_byte() {
    for (format, address) in (0xc0..=0xdf).zip((1usize..=4).cycle()) {
        let coord = 1 + usize::from((format - 0xc0) / 4);
        for n in 0..=20 {
            let group = address + 3;
            for (opcode, valid) in [
                (0xa0, n <= 2),
                (0xa2, n > 0 && n <= 2 + coord),
                (0xa3, n > 0 && n <= 1 + coord),
                (0xbc, true),
                (0xbe, n <= 2 * address),
                (0xbf, n % group == 0 || n % group == group - 1),
            ] {
                let body = [&[0xa1, format, opcode][..], &[0xc0].repeat(n), b"A"].concat();
                assert_eq!(admits(&body), valid, "{opcode:x}/{format:x}/{n}");
            }
        }
    }
    for first in 0xc0..=0xff {
        assert_eq!(admits(&[0xbd, first, 0xc0]), first == 0xdc);
        for n in 0..=8 {
            let body = [&[0xb9, first][..], &[0xff].repeat(n)].concat();
            let bits = usize::from(first - 0xc0);
            assert_eq!(admits(&body), (1..=48).contains(&bits) && n * 6 >= bits);
        }
    }
    for (suffix, ok) in [
        (&b"\xa1\xc0\xba\xc0\xc4"[..], false), // 00,01,00: last move needs a modifier
        (b"\xa1\xc0\xba\xc0\xd0", true),       // 01,00,00: toggle and finish
        (b"\xa1\xc0\xbb\xc0\xd0", false),      // polygon toggle needs a further modifier
        (b"\xa1\xc0\xbb\xc0\xd0\xd5", true),
        (b"\xa1\xc3\xa0\xc0\xbe\xc1\xc2\xc3", true),
        (b"\xa1\xc3\xa0\xc1\xbe\xc1\xc2\xc3", false),
        (b"\xbd\xdc", false),
        (b"\xbc\xff\x87", false),
    ] {
        assert_eq!(admits(suffix), ok, "{suffix:?}");
    }
}

#[test]
fn post_reset_locks_change_only_one_area_until_the_next_reset() {
    for (suffix, ok) in [
        (&b"\x1bn!\x7f\x87"[..], false), // supplementary GL: DELETE cannot repeat
        (b"\x1bnH\x0fe\x87", true),      // SI restores the primary accent base
        (b"\x1bo\x7f\x87", true),        // mosaic GL: 7F is a repeatable graphic
        (b"\x0e\x3f\x87", false),        // pictorial GL: 3F is BLINK
        (b"\x0e\x7f", false),            // 7F is now numeric data without an opcode
        (b"\x1b}\xc8e\x1bo\x7f\xa1\x87", true), // both locks persist independently
        (b"\x1b|\xff\x0e=\\A\xff\x87", true), // WAIT takes GL data; GR is mosaic
        (b"\x1b|\xff\x0e=\\\xff", false), // mosaic cannot finish WAIT
        (b"\x1b|\xff\x1b~\xbd\xdc\xc1", true),
        (b"\x1b|\xff\x1b~=", false), // LS1R must immediately use GR
        (b"\x1b|\xff\x1b|\xff", false),
        (b"\x1b~\xbc", false),
        (b"\x1bo!\x1b|\xff\x1f@\x90A\xbd\xdc\xc0", true),
        (b"\x1bo!\x1b|\xff\x1f@@\xff", false), // NSR restored pictorial GR
        (b"\x1b.%A", false),
        (b"\x1b(I!", false),
        (b"\x1b%@", false),
        (b"\x1bm\xff", false),
        (b"\x1bH", false),
    ] {
        assert_eq!(admits(suffix), ok, "{suffix:?}");
    }
}
