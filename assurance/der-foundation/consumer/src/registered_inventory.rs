//! Package-external witnesses for ISO-IR registrations, not an independent decoder.

extern crate std;

mod pairs;

use super::{DerLimits, decode_basic};
use brynja_encoding_der::BasicType::{
    self, GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString,
};
use std::{collections::BTreeSet, vec::Vec};

// Check the lower-register premise of the IR 105 disposition against every
// positive graphic fixture, not merely the number of entries in each row.
fn check_lower_slot(section: &str, id: &str, contents: &[u8]) {
    let matches = match (section, id) {
        ("2.1", "6") => contents == b"A", // already invoked as G0
        ("2.1", _) => matches!(contents, [0x1b, b'(', _, _]),
        ("2.2", _) => matches!(contents, [0x1b, b'(', b'!', _, _]),
        ("2.3", _) => matches!(contents, [0x1b, b'-', _, 0x1b, b'~', 0xa0..=0xff]),
        ("2.4", "42" | "58" | "87") => matches!(contents, [0x1b, b'$', b'@'..=b'B', _, _]),
        ("2.4", "168") => matches!(contents, [0x1b, b'&', b'@', 0x1b, b'$', b'B', _, _]),
        ("2.4", _) => matches!(contents, [0x1b, b'$', b'(', _, _, _]),
        _ => false,
    };
    assert!(matches, "review the lowest graphic register for IR {id}");
}

// Compose each explicit graphic/C1 inventory witness with each C0 change.
// The IR 1 restoration needs a non-default C0 first. IR 6, initially G0,
// has no explicit designation and cannot provide this ESC-first witness.
fn check_escape_first(contents: &[u8], limits: DerLimits) {
    for selector in b'@'..=b'L' {
        let setup: &[u8] = if selector == b'@' { b"\x1b!E\x1a" } else { b"" };
        let body = [setup, &[27, b'!', selector], contents].concat();
        roundtrip(&body, limits, "C0 change");
    }
}

fn reject(body: &[u8], limits: DerLimits, label: &str) {
    check_wire(GeneralString, 27, body, limits, label, false);
}

fn roundtrip(body: &[u8], limits: DerLimits, label: &str) {
    check_wire(GeneralString, 27, body, limits, label, true);
}

pub(super) fn check_wire(
    kind: BasicType,
    tag: u8,
    body: &[u8],
    limits: DerLimits,
    label: &str,
    ok: bool,
) {
    assert!(body.len() < 128);
    let mut wire = std::vec![tag, u8::try_from(body.len()).unwrap()];
    wire.extend_from_slice(body);
    for value in [
        decode_basic(kind, &wire, limits),
        kind.from_contents(body, body.len()),
    ] {
        if !ok {
            assert!(
                value.is_err(),
                "{label}: {kind:?} unexpectedly accepted {body:02x?}"
            );
            continue;
        }
        let value = value.unwrap_or_else(|e| panic!("{label}: {kind:?}: {e:?} {body:02x?}"));
        assert_eq!(value.contents(), body);
        let mut out = std::vec![0x55; wire.len()];
        value
            .plan::<4>(limits)
            .unwrap()
            .write_exact(&mut out)
            .unwrap();
        assert_eq!(out, wire, "{label}");
    }
}

// X.680 Table 8 gives finite service lists, not subsets inferred from
// successful broad-tag examples. Count by registration, not by ESC final.
const TELETEX: [&str; 14] = [
    "6", "87", "102", "103", "106", "107", "126", "144", "150", "153", "156", "164", "165", "168",
];
const VIDEOTEX: [&str; 17] = [
    "1", "13", "72", "73", "87", "89", "102", "108", "126", "128", "129", "144", "150", "153",
    "164", "165", "168",
];

fn service_case(id: &str, contents: &[u8], limits: DerLimits) {
    for (kind, tag, allowed) in [
        (TeletexString, 20, TELETEX.contains(&id)),
        (VideotexString, 21, VIDEOTEX.contains(&id)),
    ] {
        // Adapt only the designation, never the character being tested.
        // IR 6 and IR 1 examples rely on GeneralString's initial registers.
        // An initial service register must not be explicitly selected again.
        let wire: &[u8] = match (kind, id) {
            (_, "6") => b"\x1b(BA",
            (_, "102") => b"A",
            (TeletexString, "106" | "107") | (VideotexString, "73") => &contents[3..],
            (TeletexString, "1") => b"\x1b!@\x07",
            _ => contents,
        };
        check_wire(kind, tag, wire, limits, id, allowed);
        if id == "102"
            || (kind == TeletexString && matches!(id, "106" | "107"))
            || (kind == VideotexString && id == "73")
        {
            check_wire(kind, tag, contents, limits, "redundant default", false);
        }
    }
}

fn check_after_reset(section: &str, id: &str, contents: &[u8], limits: DerLimits) {
    let mut body = b"\x1b!K\x1f@@".to_vec();
    match (section, id, contents) {
        // NSR designates these charts in G2/G3: invoke, don't redesignate.
        ("2.1", "128", [27, b'(', b'|', cell]) => body.extend([0x19, *cell]),
        ("2.3", "129", [27, b'-', b'}', 27, b'~', cell]) => body.extend([0x1d, cell & 0x7f]),
        // G1 already supplies GR; the original witness's lock is unnecessary.
        ("2.3", _, [27, b'-', set, 27, b'~', cell]) => body.extend([27, b'-', *set, *cell]),
        _ => body.extend_from_slice(contents),
    }
    roundtrip(&body, limits, id);
    super::registered_controls::inside_definitions(id, contents, &body, limits);
    // The following operand must be directly invoked, not inherited from a
    // single shift that expired at the end of the inventory witness.
    let mut locked = body.clone();
    match id {
        "128" => locked.extend_from_slice(b"\x1bn!"),
        "129" => locked.extend_from_slice(b"\x1b|\xff"),
        _ => {}
    }
    let cell = &contents[contents.len() - if section == "2.4" { 2 } else { 1 }..];
    for (setup, c1) in [
        (contents, b"\x1b\"F".as_slice()),
        (locked.as_slice(), b"".as_slice()),
    ] {
        roundtrip(&[setup, b"\x1b\"D\x98@", cell].concat(), limits, id);
        let incomplete = &cell[..cell.len() - 1];
        reject(&[setup, b"\x1b\"D\x98@", incomplete].concat(), limits, id);
        for cmd in 0x40..=0x42 {
            roundtrip(
                &[setup, b"\x1b\"D\x95", &[cmd, b'A'], cell, b"\x95O"].concat(),
                limits,
                id,
            );
            if !incomplete.is_empty() {
                reject(
                    &[setup, b"\x1b\"D\x95", &[cmd, b'A'], incomplete, b"\x95O"].concat(),
                    limits,
                    id,
                );
            }
        }
        for cmd in 0x80..=0x84 {
            roundtrip(
                &[setup, c1, &[cmd, b'A'], cell, b"\x85"].concat(),
                limits,
                id,
            );
            if !incomplete.is_empty() {
                reject(
                    &[setup, c1, &[cmd, b'A'], incomplete, b"\x85"].concat(),
                    limits,
                    id,
                );
            }
        }
    }

    // Cross-check every single-cell position of explicitly redesignated
    // single-byte charts against the ordinary GeneralString path. This tests
    // invocation after reset, not the correctness of the shared chart tables.
    let admits = |s: &[u8]| GeneralString.from_contents(s, s.len()).is_ok();
    if matches!(section, "2.1" | "2.2" | "2.3") && !matches!(id, "6" | "128" | "129") {
        let mut ordinary = contents.to_vec();
        let right = section == "2.3";
        for cell in if right { 0xa0..=0xff } else { 0x21..=0x7e } {
            *ordinary.last_mut().unwrap() = cell;
            *body.last_mut().unwrap() = cell;
            let expected = admits(&ordinary);
            assert_eq!(admits(&body), expected, "IR {id}, {cell:02x}");
            if right {
                let mut left = body[..body.len() - 1].to_vec();
                left.extend([0x0e, cell & 0x7f]); // invoke the same G1 cell in GL
                assert_eq!(admits(&left), expected, "IR {id} in GL, {cell:02x}");
            }
        }
    }
}

pub(super) fn check(limits: DerLimits) {
    let mut ids = BTreeSet::new();
    let mut g0_cases = Vec::new();
    let mut g1_cases = Vec::new();
    let mut c0_cases = Vec::new();
    let mut c1_cases = Vec::new();
    let mut rows = include_str!("registered-sets.md")
        .lines()
        .filter(|line| line.starts_with("| 2."));
    for (section, total, witnesses, graphic) in [
        ("2.1", 63, 63, true),
        ("2.2", 7, 7, true),
        ("2.3", 43, 43, true),
        ("2.4", 19, 19, true),
        ("2.5", 13, 13, false),
        ("2.6", 10, 9, false),
    ] {
        let line = rows.next().expect("missing ISO-IR section");
        let mut cells = line.trim_matches('|').split('|').map(str::trim);
        assert_eq!(cells.next(), Some(section));
        let before = ids.len();
        for witness in cells.next().unwrap().split_ascii_whitespace() {
            let (id, hex) = witness.split_once(':').unwrap();
            assert!(ids.insert(id), "duplicate IR {id}");
            let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
            assert!(rest.is_empty() && !pairs.is_empty());
            let contents: Vec<u8> = pairs
                .iter()
                .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect();
            if graphic {
                check_lower_slot(section, id, &contents);
                if section == "2.3" {
                    g1_cases.push((id, contents.clone()));
                } else {
                    g0_cases.push((id, contents.clone()));
                }
                check_after_reset(section, id, &contents, limits);
                // A successfully used lower register cannot supply an IR 105
                // operand. Check both public entry points on those same bytes.
                for shift in [0x8e, 0x8f] {
                    let mut probe = contents.clone();
                    probe.extend_from_slice(&[0x1b, b'"', b'G', shift, b'A']);
                    let mut wire = std::vec![27, u8::try_from(probe.len()).unwrap()];
                    wire.extend_from_slice(&probe);
                    assert!(
                        decode_basic(GeneralString, &wire, limits).is_err(),
                        "IR {id}"
                    );
                    assert!(
                        GeneralString.from_contents(&probe, probe.len()).is_err(),
                        "IR {id}"
                    );
                }
            }
            if (graphic && id != "6") || section == "2.6" {
                check_escape_first(&contents, limits);
            }
            if section == "2.5" {
                let mut explicit = Vec::new();
                if id == "1" {
                    explicit.extend_from_slice(b"\x1b!@"); // default only before reset
                }
                explicit.extend_from_slice(&contents);
                c0_cases.push((id, explicit));
            } else if section == "2.6" {
                pairs::control_columns(id, &contents, limits);
                c1_cases.push((id, contents.clone()));
            }
            service_case(id, &contents, limits);
            for (kind, tag) in [
                (GeneralString, 27),
                (GraphicString, 25),
                (ObjectDescriptor, 7),
            ] {
                check_wire(
                    kind,
                    tag,
                    &contents,
                    limits,
                    id,
                    graphic || kind == GeneralString,
                );
            }
        }
        assert_eq!(
            ids.len() - before,
            witnesses,
            "positive witnesses in {section}"
        );
        let not_applicable = cells.next().unwrap().trim();
        if section == "2.6" {
            assert_eq!(not_applicable, "105");
            assert!(
                ids.insert(not_applicable),
                "IR 105 is not a positive witness"
            );
        } else {
            assert!(
                not_applicable.is_empty(),
                "unexpected exclusion in {section}"
            );
        }
        assert!(cells.next().is_none());
        assert_eq!(ids.len() - before, total, "incomplete section {section}");
    }
    assert!(rows.next().is_none());
    // IR 108 is a coding system, not a row in the G/C inventory. IR 105 has
    // no admitted canonical shift operand; neither is an invented graphic.
    for (kind, tag) in [
        (GeneralString, 27),
        (GraphicString, 25),
        (ObjectDescriptor, 7),
        (TeletexString, 20),
        (VideotexString, 21),
    ] {
        check_wire(
            kind,
            tag,
            b"\x1b%AA\x1b%@",
            limits,
            "108",
            kind == VideotexString,
        );
        for shift in [0x8e, 0x8f] {
            check_wire(
                kind,
                tag,
                &[27, b'"', b'G', shift, b'A'],
                limits,
                "105",
                false,
            );
        }
    }
    assert!(
        TELETEX
            .iter()
            .chain(&VIDEOTEX)
            .all(|id| *id == "108" || ids.contains(id))
    );
    assert_eq!(c0_cases.len(), 13);
    assert_eq!(c1_cases.len(), 9);
    transitions(&c0_cases, "135", b"\x1b!@\x07", limits);
    transitions(&c1_cases, "136", b"\x1b\"A\x81", limits);
    definition_controls(&c0_cases, &c1_cases, limits);
    pairs::check(&g0_cases, &g1_cases, limits);
    check_marked_graphics(limits);
}

// The ordinary (no-reset) route provides a cross-check on invocation, not
// an independent oracle for the shared letter tables. Check both public
// entry points, and the precise bytes on the write path, for each outcome.
fn check_marked_graphics(limits: DerLimits) {
    let reset = b"\x1b!K\x1f@@";
    for chart in *b"JR" {
        let change = [27, b'-', chart];
        for mark in [
            0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xca, 0xcb, 0xcd, 0xce, 0xcf,
        ] {
            for base in (b'A'..=b'Z').chain(b'a'..=b'z').chain([b' ']) {
                let pair = [mark, base];
                let reference = [change.as_slice(), b"\x1b~", &pair].concat();
                let valid = GeneralString
                    .from_contents(&reference, reference.len())
                    .is_ok();
                for body in [
                    [reset.as_slice(), &change, &pair].concat(),
                    [reset.as_slice(), &change, &[0x0e, mark & 0x7f, 0x0f, base]].concat(),
                    [reset.as_slice(), &change, b"\xa0\x1b\"D\x98@", &pair].concat(),
                    [
                        reset.as_slice(),
                        &change,
                        b"\xa0\x1b\"D\x95@A",
                        &pair,
                        b"\x95O",
                    ]
                    .concat(),
                ] {
                    if valid {
                        roundtrip(&body, limits, "registered mark");
                    } else {
                        reject(&body, limits, "unassigned mark/base");
                    }
                }
            }
        }
    }
    for (wire, ok) in [
        (b"\x1b-J\xcc\xc2e".as_slice(), true),
        (b"\x1b-J\xcc\x0eB\x0fe", true),
        (b"\x1b-J\xcc\x0eB\x0f!", false),
        (b"\x1b-J\xcc\x0eB", false),
        (b"\x1b-J\xcc\x0e\xa1", false),
        (b"\x1b-J\xcc\xcc", false),
        (b"\x1b(OB\x1b(Ke", true),
        (b"\x1b(OH\x1b(KA", true),
        (b"\x1b(OH\x1b(K@", false),
        (b"\x1b(PHE\x1b(Bu", true),
        (b"\x1b(PHE\x1b(Bq", true),
        (b"\x1b(PVH\x1b(Bq", false),
        (b"\x1b(!Eabk!ilzy<", false),
        (b"\x1b(!Eabk!ily<", true),
        (b"\x1b(!Ek\x1b(Bi\x1b(!El\x1b(Ba", true),
        (b"\x1b(!Ek\x1b(Bi\x1b(!E{\x1b(Ba", false),
        (b"\x83A\x1b(OB\x1b(Ke\x85", true),
        (b"\x83A\x1b(OB\x85", false),
        (b"\x1b-J\xa0\x1b\"D\x95@X\xcc\xc2e\x95O", true),
        (b"\x1b-J\xa0\x1b\"D\x98@\xcc\xc2e", false),
    ] {
        let b = [reset.as_slice(), wire].concat();
        if ok {
            roundtrip(&b, limits, "complete cluster");
        } else {
            reject(&b, limits, "cluster boundary");
        }
    }
}

fn definition_controls(
    primary: &[(&str, Vec<u8>)],
    supplementary: &[(&str, Vec<u8>)],
    limits: DerLimits,
) {
    for (id, c0) in primary {
        for (next, c1) in supplementary {
            // Use an assigned cell on every selected G0 chart. Avoid raw
            // stored-macro delimiters in foreign C1s; those are negative tests.
            let change: &[u8] = match *next {
                "67" => b"\x1b\"B\x88!\x89",
                "73" => b"\x1b\"A\x88",
                "77" => b"\x1b\"C\x88",
                "133" => b"\x1b\"D\x88",
                _ => c1,
            };
            for cmd in 0x80..=0x84 {
                let mut prefix = b"\x1b!K\x1f@@".to_vec();
                if *id == "135" {
                    prefix.extend_from_slice(b"\x1b!@\x07");
                }
                prefix.extend([cmd, b'A']);
                prefix.extend_from_slice(c0);
                if *next == "136" {
                    prefix.extend_from_slice(b"\x1b\"A\x88");
                }
                prefix.extend_from_slice(change);
                if *next != "136" {
                    prefix.extend_from_slice(b"\x1b\"F");
                }
                for end in [b"\x85".as_slice(), b"\x80B\x85"] {
                    let mut body = [prefix.as_slice(), end].concat();
                    roundtrip(&body, limits, next);
                    // A stored definition restored the original C0. In a
                    // presented definition the very same change is redundant.
                    body.extend_from_slice(&c0[..3]);
                    body.extend_from_slice(b"\x1b\"H\x8b");
                    if matches!(cmd, 0x80 | 0x82) {
                        roundtrip(&body, limits, id);
                    } else {
                        reject(&body, limits, id);
                    }
                }
            }
        }
    }
}

fn transitions(cases: &[(&str, Vec<u8>)], default: &str, away: &[u8], limits: DerLimits) {
    for (first, a) in cases {
        let mut prefix = b"\x1b!K\x1f@@".to_vec();
        if *first == default {
            prefix.extend_from_slice(away); // make the first explicit change necessary
        }
        prefix.extend_from_slice(a);
        for (next, b) in cases {
            if first != next {
                let body = [prefix.as_slice(), b].concat();
                roundtrip(&body, limits, next);
            } else {
                let body = if let [27, b'!', selector, ..] = b.as_slice() {
                    // Repeating the IR 104 witness verbatim would *also*
                    // redundantly select its Katakana graphic set. Use a
                    // known-good fresh C1 designation as the ESC operand
                    // so only the duplicated C0 change explains rejection.
                    let operand = b"\x1b\"H\x8b";
                    roundtrip(&[prefix.as_slice(), operand].concat(), limits, next);
                    [prefix.as_slice(), &[27, b'!', *selector], operand].concat()
                } else {
                    [prefix.as_slice(), b].concat()
                };
                reject(&body, limits, next);
            }
        }
    }
}
