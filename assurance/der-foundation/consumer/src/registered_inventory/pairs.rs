//! Combine the independent register inventory under every public tag.
use super::{
    BasicType, DerLimits, GeneralString, GraphicString, ObjectDescriptor, TELETEX, TeletexString,
    VIDEOTEX, Vec, VideotexString, check_wire,
};

pub(super) fn check(g0: &[(&str, Vec<u8>)], g1: &[(&str, Vec<u8>)], limits: DerLimits) {
    assert_eq!((g0.len(), g1.len()), (89, 43));
    let mut cases = 0;
    for (kind, tag, allowed) in [
        (GraphicString, 25, None),
        (ObjectDescriptor, 7, None),
        (GeneralString, 27, None),
        (TeletexString, 20, Some(TELETEX.as_slice())),
        (VideotexString, 21, Some(VIDEOTEX.as_slice())),
    ] {
        for &(id, ref example) in g0 {
            let left: &[u8] = match (allowed, id) {
                (Some(_), "6") => b"\x1b(BA",
                (Some(_), "102") => b"A",
                _ => example,
            };
            // A registered two-byte cell must be restored in full, even
            // when its designation is prefixed by the revision selector.
            let cell = match left {
                [27, b'$' | b'&', ..] => &left[left.len() - 2..],
                _ => &left[left.len() - 1..],
            };
            for &(id1, ref right) in g1 {
                let valid = allowed.is_none_or(|list| list.contains(&id) && list.contains(&id1));
                let &[27, b'-', _, 27, b'~', hi] = right.as_slice() else {
                    panic!("unexpected G1 example {id1}");
                };
                for parts in [[left, right.as_slice()], [right.as_slice(), left]] {
                    let body = [parts[0], parts[1], cell, &[hi]].concat();
                    check_wire(kind, tag, &body, limits, "G0/G1 pair", valid);
                }
                check_two_areas(kind, tag, limits, left, cell, right, valid);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 89 * 43 * 5);
}

fn check_two_areas(
    kind: BasicType,
    tag: u8,
    limits: DerLimits,
    left: &[u8],
    cell: &[u8],
    right: &[u8],
    valid: bool,
) {
    let high = *right.last().unwrap();
    // LS1, high cell with GL still selected, LS0, restored G0 cell, GR
    // still active. The graphic-only types have no C0 locking shifts.
    let locks = [14, high & 0x7f, high, 15];
    let body = [left, right, &locks, cell, &[high]].concat();
    check_wire(
        kind,
        tag,
        &body,
        limits,
        "dual then restore",
        valid && !matches!(kind, GraphicString | ObjectDescriptor),
    );
}

// The eight-bit columns on the registration sheets are distinct from
// ESC Fe in their seven-bit columns. Keep the same operands for both.
pub(super) fn control_columns(id: &str, body: &[u8], limits: DerLimits) {
    let mut alias = Vec::new();
    for &byte in body {
        if (0x80..=0x9f).contains(&byte) {
            alias.extend([0x1b, byte - 0x40]);
        } else {
            alias.push(byte);
        }
    }
    assert_ne!(body, alias);
    let controls = &alias[if id == "124" { 6 } else { 3 }..];
    check_wire(GeneralString, 27, &alias, limits, id, false);
    check_wire(
        GeneralString,
        27,
        &[body, controls].concat(),
        limits,
        id,
        false,
    );
    for (kind, tag) in [(TeletexString, 20), (VideotexString, 21)] {
        check_wire(kind, tag, controls, limits, id, false);
    }
}
