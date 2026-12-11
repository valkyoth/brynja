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
        let mut wire = std::vec![27, u8::try_from(body.len()).unwrap()];
        wire.extend_from_slice(&body);
        for value in [
            decode_basic(GeneralString, &wire, limits).unwrap(),
            GeneralString.from_contents(&body, body.len()).unwrap(),
        ] {
            let mut out = std::vec![0x55; wire.len()];
            value
                .plan::<4>(limits)
                .unwrap()
                .write_exact(&mut out)
                .unwrap();
            assert_eq!(out, wire);
        }
    }
}

pub(super) fn check(limits: DerLimits) {
    let mut ids = BTreeSet::new();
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
}
