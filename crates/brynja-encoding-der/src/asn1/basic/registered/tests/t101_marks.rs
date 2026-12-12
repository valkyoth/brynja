use super::GeneralString;

const RESET: &[u8] = b"\x1b!K\x1f@@";

fn admits(parts: &[&[u8]]) -> bool {
    let b = parts.concat();
    GeneralString.from_contents(&b, b.len()).is_ok()
}

#[test]
fn accent_and_underline_follow_the_live_registers_and_edition() {
    // Same previously reviewed repertoire, but NSR has already invoked G1 in GR.
    for selector in *b"JR" {
        let change = [27, b'-', selector];
        for mark in 0xc0..=0xcf {
            for base in b' '..=b'~' {
                let pair = [mark, base];
                let ordinary = admits(&[&change, b"\x1b~", &pair]);
                assert_eq!(
                    admits(&[RESET, &change, &pair]),
                    ordinary,
                    "{selector}/{pair:?}"
                );
                // Force the mark into GL and use SI for its base. Only use
                // actual marks here: a spacing first cell has no pending base.
                if matches!(mark, 0xc1..=0xc8 | 0xca | 0xcb | 0xcd..=0xcf)
                    || (selector == b'J' && mark == 0xcc)
                {
                    assert_eq!(
                        admits(&[RESET, &change, &[0x0e, mark & 0x7f, 0x0f, base]]),
                        ordinary
                    );
                }
            }
        }
    }
    for (bytes, valid) in [
        (b"\x1b-J\xcc\xc2e".as_slice(), true),
        (b"\x1b-J\xcc\xcc", false),
        (b"\x1b-J\xcc\xe1", true),
        (b"\x1b-J\xcc\xa6", false),
        (b"\x1b-J\xc2\x1b(@g", true),
        (b"\x1b-R\xc2\x1b(@g", false),
        (b"\x1b-J\xc2\x1b(Be", false), // redundant G0
        (b"\x1b-J\xc2\x1b(@ ", false), // SPACE does not justify a G0 change
        (b"\x1b-J\xc2e\x87", false),   // the base is not an independent IR 136 repeat operand
        (b"\x1b-J\xc2eA\x87", true),
        (b"\x1b-J\xc2\x19!", false),
        (b"\x1b-J\xc2\x1f@@e", false),
        (b"\x1b-J\xc2\x0fe", false),       // G0 already active
        (b"\x1b-J\x0eB\x1b(@\x0fg", true), // designate then invoke companion
        (b"\x1b-J\x0eB\x1b(@g", false),
        (b"\x1b-J\x0e#\x1b!A\x07B\x0fe", false), // IR 7 has no SI
        (b"\x1b-J\xcc", false),
        (b"\x1b-R\xc2", false),
    ] {
        assert_eq!(admits(&[RESET, bytes]), valid, "{bytes:?}");
    }
}

#[test]
fn companion_designations_and_spanning_marks_survive_the_reset() {
    for (wire, valid) in [
        (&b"\x1b(OB\x1b(Ke"[..], true),
        (b"\x1b(OH\x1b(KA", true),
        (b"\x1b(OB\x1b(PB\x1b(Ke", false),
        (b"\x1b(OB\x08\x1b(Ke", false),
        (b"\x1b(PHE\x1b(Bu", true),
        (b"\x1b(PHE\x1b(Bq", true),
        (b"\x1b(PVH\x1b(Bq", false),
        (b"\x1b(OH\x1b(K@", false),
        (b"\x1b(!Ek%\x1b(!E l<", false),
        (b"\x1b(!Ek%l<", true),
        (b"\x1b(!Ek\x1b(Bi\x1b(!El\x1b(Ba", true),
        (b"\x1b(!Ek\x1b(Bi\x1b(!E{\x1b(Ba", false),
        (b"\x1b(!Eb\x1b$B!!", false),
        (b"\x1b(lH ", true),
        (b"\x1b(lA ", false),
        (b"\x1b(lL\x1b(Be", true),
        (b"\x1b(lL\x1b(I!", false),
    ] {
        assert_eq!(admits(&[wire]), valid, "ordinary {wire:?}");
        assert_eq!(admits(&[RESET, wire]), valid, "reset {wire:?}");
    }
    // Do not swallow END into a pending character. A completed designation
    // must also persist or roll back according to the definition kind.
    for (intro, stored) in [
        (0x80, true),
        (0x81, false),
        (0x82, true),
        (0x83, false),
        (0x84, false),
    ] {
        assert_eq!(
            admits(&[RESET, &[intro, b'A'], b"\x1b(OB\x1b(Ke\x85\x1b(Ke"]),
            stored
        );
        assert!(!admits(&[RESET, &[intro, b'A'], b"\x1b(OB\x85"]));
    }
}

#[test]
fn directly_invoked_text_and_single_repeat_operands_have_distinct_grammars() {
    for (setup, cell, text, repeat) in [
        (&b"\x1b-J"[..], &b"\xc2e"[..], true, true),
        (b"\x1b-J", b"\xcc\xc2e", true, false),
        (b"\x1b-J", b"\xcc\xe1", true, true),
        (b"\x1b-J", b"\xcc\xcc", false, false),
        (b"\x1b-J", b"\xc2", false, false),
        (b"\x1b-J", b"\xc2\x1b(@g", false, false),
        (b"\x1b(!E", b"k%l<", true, false),
        (b"\x1b(!E", b"k%{<", false, false),
        (b"\x1b(!E", b"bp%", true, false),
        (b"\x1b(!E", b"b%", true, true),
    ] {
        for reset in [false, true] {
            let prefix = if reset { RESET } else { b"" };
            let first: &[u8] = if setup.ends_with(b"J") {
                if reset { b"\xa0" } else { b"\x1b~\xa0" }
            } else {
                b"!"
            };
            for (control, end, ok) in [
                (b"\x95@A".as_slice(), b"\x95O".as_slice(), text),
                (b"\x98@", b"".as_slice(), repeat),
            ] {
                assert_eq!(
                    admits(&[prefix, setup, first, b"\x1b\"D", control, cell, end]),
                    ok,
                    "{reset}/{control:?}/{cell:?}"
                );
            }
        }
    }
}
