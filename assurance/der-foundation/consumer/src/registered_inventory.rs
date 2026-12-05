//! Package-external witnesses for ISO-IR registrations, not an independent decoder.

extern crate std;

use super::{DerLimits, decode_basic};
use brynja_encoding_der::BasicType::{GeneralString, GraphicString, ObjectDescriptor};
use std::{collections::BTreeSet, vec::Vec};

pub(super) fn check(limits: DerLimits) {
    let mut ids = BTreeSet::new();
    let mut rows = include_str!("registered-sets.md")
        .lines()
        .filter(|line| line.starts_with("| 2."));
    for (section, total, minimum_witnesses, graphic) in [
        ("2.1", 63, 12, true),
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
        assert!(
            ids.len() - before >= minimum_witnesses,
            "lost witnesses in {section}"
        );
        for id in cells.next().unwrap().split_ascii_whitespace() {
            assert!(ids.insert(id), "duplicate IR {id}");
        }
        assert!(cells.next().is_none());
        assert_eq!(ids.len() - before, total, "incomplete section {section}");
    }
    assert!(rows.next().is_none());
}
