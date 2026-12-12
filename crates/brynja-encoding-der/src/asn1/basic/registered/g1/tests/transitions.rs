//! Independent column masks, not a readback through the production maps.
use super::{
    BasicType, CHARTS, GeneralString, GraphicString, ObjectDescriptor, TeletexString,
    VideotexString, admits, seed,
};

const TYPES: [BasicType; 5] = [
    GeneralString,
    GraphicString,
    ObjectDescriptor,
    TeletexString,
    VideotexString,
];

fn check(kind: BasicType, bytes: &[u8], valid: bool) {
    let value = kind.from_contents(bytes, bytes.len());
    assert_eq!(value.is_ok(), valid, "{kind:?} {bytes:x?}");
    if let Ok(value) = value {
        assert_eq!(value.contents(), bytes);
    }
}

fn dual(kind: BasicType, selector: u8) -> bool {
    !matches!(kind, GraphicString | ObjectDescriptor) && admits(kind, selector)
}

#[test]
fn simultaneous_locks_preserve_the_same_chart_in_both_areas() {
    // All 96 cells, including the two edge cells and incomplete prefixes.
    for (selector, masks) in CHARTS {
        let start = seed(selector);
        for (column, mask) in (0x20u8..=0x70).step_by(16).zip(masks) {
            for row in 0..16 {
                let low = column + row;
                let high = low | 0x80;
                for kind in TYPES {
                    let allowed = dual(kind, selector) && (mask & (1 << row) != 0);
                    check(kind, &[27, 45, selector, 27, 126, start, 14, low], allowed);
                    check(
                        kind,
                        &[27, 45, selector, 14, start & 0x7f, 27, 126, high],
                        allowed,
                    );
                }
            }
        }
    }
}

#[test]
fn replacing_a_shared_chart_updates_both_halves_and_keeps_g0() {
    // All old/new combinations; no second designation of the active chart.
    // After LS0 the new right half survives; LS1 restores the new left half.
    for (old, _) in CHARTS {
        let start = seed(old);
        for (next, _) in CHARTS {
            let hi = seed(next);
            let lo = hi & 0x7f;
            for kind in TYPES {
                let allowed = old != next && dual(kind, old) && dual(kind, next);
                for (first, second) in [(hi, lo), (lo, hi)] {
                    check(
                        kind,
                        &[
                            27,
                            45,
                            old,
                            27,
                            126,
                            start,
                            14,
                            start & 0x7f,
                            27,
                            45,
                            next,
                            first,
                            second,
                            15,
                            b'!',
                            hi,
                            14,
                            lo,
                        ],
                        allowed,
                    );
                }
            }
        }
    }
    // A replacement may acquire the other lock on its first use.
    check(GeneralString, b"\x1b-L\x0e0\x1b-S\x1b~\xe0\x60", true);
    check(GeneralString, b"\x1b-L\x1b~\xb0\x1b-S\x0e\x60\xe0", true);
    check(GeneralString, b"\x1b-L\x0e0\x1b-S\x1b~\xe0\x20", false);
    check(GeneralString, b"\x1b-L\x1b~\xb0\x1b-S\x0e\x60\xa0", false);
}

#[test]
fn only_a_real_shift_with_a_matching_operand_is_accepted() {
    for bad in [
        &b"\x1b~\xb0"[..], // no designation
        b"\x1b-L\x0e0\x1b~",
        b"\x1b-L\x0e0\x1b~0",
        b"\x1b-L\x1b~\xb0\x0e\xb0",
        b"\x1b-L\x1b~\xb0\x1b~\xb0",
        b"\x1b-L\x0e0\x1b~\xb0\x0e0",
        b"\x1b-L\x0e0\x1b~\xb0\x0fA\x1b~\xb0",
        b"\x1b-L\x0e0\x0fA\x1b~\xb0\x0fA",
        b"\x1b-L\x0e0\x1b~\xb0\x1b-L1",
    ] {
        check(GeneralString, bad, false);
    }
    check(GeneralString, b"\x1b-L\x0e0\x0fA\x1b~\xb0\x0e0\xb0", true);
    // New G0 after both locks. Neither the G0 designation nor LS0
    // releases G1 from GR. Katakana stops at 5F; IR 144 continues.
    check(GeneralString, b"\x1b-L\x0e0\x1b~\xb0\x1b(I\x0f_\xff", true);
    check(
        GeneralString,
        b"\x1b-L\x0e0\x1b~\xb0\x1b(I\x0f\x60\xff",
        false,
    );
}

#[test]
fn prefixes_do_not_disappear_when_the_invocation_area_changes() {
    // ISO 6937/2 underline may precede an accent but cannot itself
    // be underlined. Neither area change supplies the missing letter.
    for prefix in [
        &b"\x1b-J\x1b~\xcc\x0eB"[..],
        b"\x1b-J\x0eL\x1b~\xc2",
        b"\x1b-J\x0e!\x1b~\xccB",
        b"\x1b-J\x1b~\xa1\x0eL\xc2",
    ] {
        check(GeneralString, prefix, false);
        for (tail, valid) in [
            (&b"\x0fe"[..], true),
            (b"\x0f!", false),
            (b"\x0f", false),
            (b"\x0f\x7f", false),
            (b"\x1b(B\x0fe", false),
            (b"\x1b!A\x08\x0fe", false),
            (b"\x1b-L0", false),
            (b"\xa1", false),
        ] {
            check(GeneralString, &[prefix, tail].concat(), valid);
        }
    }
    check(GeneralString, b"\x1b-J\x0eL\x1b~\xcc\x0fe", false);
    check(GeneralString, b"\x1b-R\x0eB\x1b~\xe0", false);
    check(GeneralString, b"\x1b-R\x1b~\xc2\x0e\x60", false);
    // IR 180: tone *after* a vowel when the second half becomes active.
    check(GeneralString, b"\x1b-Z\x0e%\x1b~\xb0", true);
    check(GeneralString, b"\x1b-Z\x1b~\xa5\x0e0", true);
    check(GeneralString, b"\x1b-Z\x0e%\x1b~\xb0\x30", false);
}

#[test]
fn stored_definitions_and_coding_systems_restore_invocations_not_just_designations() {
    // When both halves show IR 164, 20 is an unassigned cell, not SPACE.
    // In a stored body LS0 is local, but DEFP keeps it. Neither affects GR.
    for (open, end, live) in [
        (&b"\x1b\"D\x95@!"[..], &b"\x95O"[..], false),
        (b"\x1b\"D\x95A!", b"\x95O", true),
        (b"\x1b\"D\x95B!", b"\x95O", false),
        (b"\x1b\"F\x80!", b"\x85", false),
        (b"\x1b\"F\x81!", b"\x85", true),
        (b"\x1b\"F\x82!", b"\x85", false),
    ] {
        let start = b"\x1b-S\x0e\x60\x1b~\xe0";
        let prefix = [start.as_slice(), open, b"\x0fA\xe1", end].concat();
        for (next, good) in [
            (&b" \xe2"[..], live),
            (b"\x0fA\xe2", !live),
            (b"\xa0", false),
        ] {
            check(GeneralString, &[&prefix[..], next].concat(), good);
        }
    }
    for (tail, ok) in [
        (&b"\x60\xe0"[..], true),
        (b" ", false),
        (b"\xa0", false),
        (b"\x0f \xe0", true),
    ] {
        check(
            VideotexString,
            &[&b"\x1b-S\x0e\x60\x1b~\xe0\x1b%A!\x1b%@"[..], tail].concat(),
            ok,
        );
    }
    // RPC must look through the same low and high charts as the live reader.
    for byte in 0x20..=0xff {
        if matches!(byte, 0x80..=0x9f) {
            continue;
        }
        let bytes = [&b"\x1b-S\x0e\x60\x1b~\xe0\x1b\"D\x98@"[..], &[byte]].concat();
        check(
            GeneralString,
            &bytes,
            (0x60..=0x7a).contains(&(byte & 0x7f)),
        );
    }
}

#[test]
fn post_reset_underline_needs_the_same_live_chart_for_its_operand() {
    for (parts, ok) in [
        (&b"\x1b-J\xcc\x0eB\x0fe"[..], true),
        (b"\x1b-J\xcc\x0eB\x0f!", false),
        (b"\x1b-J\xcc\x0eL", false),
        (b"\x1b-J\xcc\x0e!", true),
        (b"\x1b-J\xcc\x0e\x21\x0fA", true),
        (b"\x1b-J\xcc\x0e\x21\x0f", false),
        (b"\x1b-J\xcc\x0e\xa1", false),
        (b"\x1b-J\xcc\x0e", false),
        (b"\x1b-J\xa1\x1b|\xff\x0eL\x1b~\xc2\x0fe", true),
        (b"\x1b-J\xa1\x1b|\xff\x0eL\x1b~\xc2\x0f!", false),
        (b"\x1b-J\xa1\x1b|\xff\x0eL\x1bk\xc2\x0fe", false),
        (b"\x1b-J\xa1\x1b|\xff\x0eL\x1b~B\x0fe", false),
    ] {
        check(GeneralString, &[&b"\x1b!K\x1f@@"[..], parts].concat(), ok);
    }
}
