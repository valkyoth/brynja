use super::{GeneralString, VideotexString};

fn reset(items: &[u8]) -> bool {
    let wire = [b"\x1b!K\x1f@@".as_slice(), items].concat();
    GeneralString.from_contents(&wire, wire.len()).is_ok()
}

fn alternate(items: &[u8]) -> bool {
    let wire = [b"\x1b%A".as_slice(), items, b"\x1b%@"].concat();
    VideotexString.from_contents(&wire, wire.len()).is_ok()
}

#[test]
fn registered_names_and_counts_are_octets_not_seven_bit_fields() {
    for operand in 0..=u8::MAX {
        for code in 0x80..=0x84 {
            let valid = |b| match code {
                0x84 => (b'A'..=b'D').contains(&b),
                _ => (0x20..=0x7f).contains(&b),
            };
            let wire = [code, operand, 0x85];
            assert_eq!(reset(&wire), valid(operand));
            assert_eq!(alternate(&wire), valid(operand & 0x7f));
        }
        let repeat = [b'X', 0x86, operand];
        assert_eq!(reset(&repeat), (0x40..=0x7f).contains(&operand));
        assert_eq!(alternate(&repeat), operand & 0x40 != 0);
    }
}

#[test]
fn stored_bodies_restore_state_before_end_or_next_definition() {
    for (intro, live) in [
        (b"\x80A", false),
        (b"\x81A", true),
        (b"\x82A", false),
        (b"\x83A", true),
        (b"\x84A", true),
    ] {
        for end in [&b"\x85"[..], b"\x80Zx\x85", b"\x81Zx\x85", b"\x84Dx\x85"] {
            // Width one permits SET and LINE with just two data bytes.
            let width = [intro.as_slice(), b"\xa1\xc0", end, b"\xaa\xc0\xc1"].concat();
            assert_eq!(reset(&width), live);
            // NSR in the body makes '@' primary rather than a reserved
            // mosaic cell. DEF/DEFT must restore the *pre-body* lock.
            let lock = [b"\x1bo!".as_slice(), intro, b"\x1f@@A", end, b"@"].concat();
            // The follow-up's 'x', when present, is valid in both charts.
            assert_eq!(reset(&lock), live);
        }
        for bad in [&b"\x19H"[..], b"\xbd\xdc", b"\x1b%@", b"\x1bH", b"\x87"] {
            assert!(!reset(&[intro.as_slice(), bad, b"\x85"].concat()));
        }
        assert!(!reset(&[intro.as_slice(), b"X"].concat())); // missing final END
    }
    // Chaining two stored bodies must restore the first snapshot before
    // taking the next one; a live definition retains its changes.
    assert!(reset(
        b"\x80A\x1bo!\x82B@\x81C\x1bo!\x80D\x1f@@A\x85\x7f\x87"
    ));
    assert!(!reset(b"\x80A\x1bo!\x82B@\x81C\x1bo!\x80D\x1f@@A\x85@"));
}

#[test]
fn definition_delimiters_do_not_nest_or_supply_graphic_operands() {
    let defs = [b"\x80A", b"\x81A", b"\x82A", b"\x83A", b"\x84A"];
    for first in defs {
        for next in defs {
            assert!(reset(&[first.as_slice(), next, b"\x85"].concat()));
            assert!(!reset(&[first.as_slice(), next].concat()));
        }
    }
    // Only consecutive DEFD omits the second name. Its body can start
    // with an instruction that is not even in the glyph-name range.
    assert!(reset(b"\x83A\x83\xa4\xc0\x85"));
    assert!(!reset(b"\x80A\x83\xa4\xc0\x85"));
    assert!(!reset(b"\x84A\x83\x85"));
    assert!(!reset(b"\x85"));
    assert!(!reset(b"\x80A\x1bE")); // ESC END is not direct END
    assert!(!reset(b"\x83AX\x85\x87")); // END is not repeatable
    assert!(reset(b"\x80A\x1f@\x85")); // END interrupts the reset address
    let chain = b"\x80A\x81B\x82C\x83D\x83\x84A".repeat(1024);
    assert!(reset(&[chain.as_slice(), b"\x85"].concat()));
    assert!(!reset(&chain));
}
