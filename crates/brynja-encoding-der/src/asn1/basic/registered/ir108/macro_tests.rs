use crate::BasicType::VideotexString;

fn admits(items: &[&[u8]]) -> bool {
    let wire = [b"\x1b%A".as_slice(), &items.concat(), b"\x1b%@"].concat();
    VideotexString.from_contents(&wire, wire.len()).is_ok()
}

#[test]
fn all_names_and_slots_resolve_direct_and_escaped_definitions() {
    for (call, high) in [
        (b"\x1b)z\x0e".as_slice(), false),
        (b"\x1b-z", true),
        (b"\x1b*z\x19", false),
        (b"\x1b.z\x1b}", true),
        (b"\x1b+z\x1bo", false),
        (b"\x1b/z\x1d", true),
    ] {
        for name in 0x20..=0x7f {
            let cell = if high { name | 0x80 } else { name };
            for intro in [
                b"\x80".as_slice(),
                b"\x1b@",
                b"\x81",
                b"\x1bA",
                b"\x82",
                b"\x1bB",
            ] {
                for end in [b"\x85".as_slice(), b"\x1bE"] {
                    let prefix = [intro, &[cell ^ 0x80, 7], end, call].concat();
                    assert!(admits(&[&prefix, &[cell]]));
                    assert!(!admits(&[&prefix, &[cell ^ 1]]));
                }
            }
        }
    }
    let mut segment = b"\x1b|".to_vec();
    segment.push(0xff); // GR mosaic
    for name in 0x20..=0x7f {
        segment.extend([0x80, name, 7]); // chain all 96 before a single END
    }
    segment.extend_from_slice(b"\x85\x1b-z\x1b~");
    segment.extend((0xa0..=0xff).rev());
    assert!(admits(&[&segment]));
}

#[test]
fn reference_uses_callers_locks_slots_and_picture_widths() {
    let call = b"\x1b.z\x19!";
    // At definition time GL is mosaic: @ is a hole. SI later restores
    // primary text before the reference. The inverse must fail at the call.
    assert!(admits(&[b"\x1bo!\x80!@\x85\x0fA", call]));
    assert!(!admits(&[b"\x1bo!\x80!@\x85", call]));
    assert!(!admits(&[b"\x80!@\x85\x1bo!", call]));
    assert!(!admits(&[b"\x80!\x1d@\x85\x1b+BA", call]));
    assert!(admits(&[b"\x80!\x1d@\x85\x1b+B\x1dA", call]));
    for width in 1..=8 {
        for n in 0..=17 {
            let data = [0xc1].repeat(n);
            let definition = [b"\x80!\xaa".as_slice(), &data, b"\x85"].concat();
            let domain = [0xa1, 0xc0 + (width - 1) * 4];
            // SET and LINE needs pairs; a short final endpoint counts.
            let accepted = n != 0 && n.div_ceil(usize::from(width)).is_multiple_of(2);
            assert_eq!(
                admits(&[&definition, &domain, call]),
                accepted,
                "{width}/{n}"
            );
        }
    }
    // The live body sets width one. DEFT is a reference only.
    for (intro, active) in [(0x80, true), (0x81, true), (0x82, false)] {
        let body = [intro, b'!', 0xa1, 0xc0, 0x85, 0xa1, 0xc8];
        assert_eq!(admits(&[&body, call, b"\x07\xaa\xc0\xc1"]), active);
    }
    assert!(admits(&[b"\x80!\x1bo!\x85", call, b"\x7f"]));
    assert!(!admits(&[b"\x80!\x1bo!\x85", call, b"@"]));
}

#[test]
fn definitions_cannot_hide_unchecked_bytes_or_outlive_deletion() {
    let def = b"\x80!A\x85";
    let call = b"\x1b.z\x19!";
    for transition in [
        b"\x80\xa1\x85".as_slice(),
        b"\x81!\x85",
        b"\x82!\x85",
        b"\xa0\xc0\xd0",
        b"\x1b%@A\x1b%A",
    ] {
        assert!(!admits(&[def, transition, call]));
    }
    for transition in [
        b"\xa0\xc0\xcf".as_slice(),
        b"\xa0\xd0",
        b"\x1f@@",
        b"\x80?X\x85",
    ] {
        assert!(admits(&[def, transition, call]));
    }
    // RESET under a stored definition is private, but not when called.
    let clear = b"\x80?\xa0\xc0\xd0\x85";
    assert!(admits(&[def, clear, call]));
    assert!(!admits(&[def, clear, b"\x1b.z\x19?\x19!"]));
    for suffix in [
        b"".as_slice(),
        def,
        b"\xa0\xc0\xd0",
        b"\x80?A\x85\x1b.z\x19?",
    ] {
        assert!(!admits(&[b"\x80!\xaa\xc0\xc0\x85", suffix]));
    }
    // A name can be replaced without inheriting the last call result.
    assert!(admits(&[def, call, b"\x80!\x1bo!\x85\x19!\x7f"]));
    assert!(!admits(&[def, call, b"\x80!\x85\x19!"]));
}

#[test]
fn calls_are_local_bounded_and_do_not_splice_operands() {
    let call = b"\x1b.z\x19!";
    for body in [
        b"\x19!".as_slice(),
        b"\x19#",    // no definition
        b"\x18\xa4", // CAN is not permission to hide an incomplete item
        b"\x1f@",
        b"\x1b%@",
        b"\x87",
        b"\x1c@",
        b"\x1b",
        b"\x1d",
        b"\xa4",
    ] {
        assert!(!admits(&[b"\x80?A\x80!", body, b"\x85", call]));
    }
    assert!(!admits(&[b"\x80!\xa4\xc0\x85", call, b"\xc1"]));
    assert!(!admits(&[b"\x80!A\x85", call, b"\x87"]));
    for opener in [b"\x83A".as_slice(), b"\x84B", b"\x1bC!", b"\x1bDD"] {
        assert!(admits(&[b"\x80!\x1bo!", opener, call, b"\x85\x7f"]));
        assert!(!admits(&[b"\x80!\x1bo!", opener, call, b"\x85@"]));
        assert!(!admits(&[b"\x80!\x1bo!", opener, call])); // missing glyph/texture END
    }
    let payload = b"A".repeat(4096);
    let calls = b"\x19!".repeat(4096);
    assert!(admits(&[b"\x80!", &payload, b"\x85", call, &calls]));
    // A changed DOMAIN uses another scan; another name retains the
    // earlier result only when no definition or state has changed.
    assert!(admits(&[b"\x80!A\x85", call, b"\xa1\xc0\x19!"]));
    assert!(admits(&[b"\x80?X\x80!A\x85", call, b"\x19?\x19!"]));
    assert!(admits(&[b"\x80?A\x80!\x19?\x85", call]));
    assert!(admits(&[b"\x80!\x18\x85", call]));
    // A cached result cannot relax the boundary after a picture opcode.
    assert!(!admits(&[b"\x80!\xb8\x85", call, b"\x19!\xc0"]));
}

#[test]
fn macro_clear_uses_only_the_second_consumed_reset_operand() {
    for first in 0xc0..=0xff {
        for second in 0xc0..=0xff {
            for (shift, reset) in [
                (b"".as_slice(), [0xa0, first, second]),
                (b"\x0e<", [0x20, first & 0x7f, second & 0x7f]),
                (b"\x0e<", [0xa0, first, second & 0x7f]),
            ] {
                assert_eq!(
                    admits(&[b"\x80!\x07\x85", shift, &reset, b"\x1b.z\x19!"]),
                    second & 0x10 == 0
                );
            }
        }
    }
    // A single-shifted RESET has no operands. The next two bytes are
    // primary text even when the second byte has b5 set.
    assert!(admits(&[b"\x80!X\x85\x1b.W\x19\x20AP\x1b/z\x1d!"]));
}
