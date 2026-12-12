//! Package-external witnesses for ISO-IR registrations, not an independent decoder.

extern crate std;

use super::{DerLimits, decode_basic};
use brynja_encoding_der::BasicType::{GeneralString, GraphicString, ObjectDescriptor};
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
    assert!(body.len() < 128);
    let mut wire = std::vec![27, u8::try_from(body.len()).unwrap()];
    wire.extend_from_slice(body);
    assert!(
        decode_basic(GeneralString, &wire, limits).is_err(),
        "{label}"
    );
    assert!(
        GeneralString.from_contents(body, body.len()).is_err(),
        "{label}"
    );
}

fn roundtrip(body: &[u8], limits: DerLimits, label: &str) {
    assert!(body.len() < 128);
    let mut wire = std::vec![27, u8::try_from(body.len()).unwrap()];
    wire.extend_from_slice(body);
    for value in [
        decode_basic(GeneralString, &wire, limits),
        GeneralString.from_contents(body, body.len()),
    ] {
        let value = value.unwrap_or_else(|e| panic!("{label}: {e:?}"));
        let mut out = std::vec![0x55; wire.len()];
        value
            .plan::<4>(limits)
            .unwrap()
            .write_exact(&mut out)
            .unwrap();
        assert_eq!(out, wire, "{label}");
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
                c1_cases.push((id, contents.clone()));
            }
            let len = u8::try_from(contents.len()).unwrap();
            assert!(len < 128, "fixture expects short-form length");
            for (kind, tag) in [
                (GeneralString, 27),
                (GraphicString, 25),
                (ObjectDescriptor, 7),
            ] {
                let mut wire = std::vec![tag, len];
                wire.extend_from_slice(&contents);
                let read = decode_basic(kind, &wire, limits);
                let built = kind.from_contents(&contents, contents.len());
                if !graphic && kind != GeneralString {
                    assert!(read.is_err() && built.is_err(), "IR {id}: {kind:?}");
                    continue;
                }
                for value in [read, built] {
                    let value = value.unwrap_or_else(|e| panic!("IR {id}: {kind:?}: {e:?}"));
                    assert_eq!(value.contents(), contents);
                    let mut out = std::vec![0x55; wire.len()];
                    value
                        .plan::<4>(limits)
                        .unwrap()
                        .write_exact(&mut out)
                        .unwrap();
                    assert_eq!(out, wire, "IR {id}: {kind:?}");
                }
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
    assert_eq!(c0_cases.len(), 13);
    assert_eq!(c1_cases.len(), 9);
    transitions(&c0_cases, "135", b"\x1b!@\x07", limits);
    transitions(&c1_cases, "136", b"\x1b\"A\x81", limits);
    definition_controls(&c0_cases, &c1_cases, limits);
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
