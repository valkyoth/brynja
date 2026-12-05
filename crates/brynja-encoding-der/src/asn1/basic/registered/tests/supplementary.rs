use super::{GeneralString, KINDS};

const REVISED: &[u8] = b"\x1b&@\x1b\"B";

#[test]
fn c1_charts_are_scoped_at_first_and_subsequent_use() {
    let rows: &[(&[u8], &[u8], &[u8])] = &[
        (b"\x1b\"E", &[0x8a], &[0x8a]),
        (
            b"\x1b\"@",
            &[
                0x88, 0x89, 0x8c, 0x8d, 0x8e, 0x8f, 0x98, 0x99, 0x9a, 0x9c, 0x9d,
            ],
            &[0x89],
        ),
        (b"\x1b\"B", &[], b"\x88a\x89"),
        (
            b"\x1b\"C",
            &[0x84, 0x85, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d],
            &[0x85],
        ),
        (REVISED, &[0x8b, 0x8c], &[0x8b]),
        (
            b"\x1b\"D",
            &[
                0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8e, 0x8f, 0x99,
                0x9a, 0x9e, 0x9f,
            ],
            &[0x81],
        ),
        (
            b"\x1b\"F",
            &[
                0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a,
                0x9b, 0x9c, 0x9d, 0x9e,
            ],
            &[0x88],
        ),
    ];
    for &(prefix, assigned, first_use) in rows {
        for kind in KINDS {
            for byte in 0..=u8::MAX {
                let wire = [prefix, &[byte]].concat();
                assert_eq!(
                    kind.from_contents(&wire, wire.len()).is_ok(),
                    kind == GeneralString && assigned.contains(&byte),
                    "{kind:?} {wire:?}"
                );
                if (0x80..=0x9f).contains(&byte) {
                    let later = [prefix, first_use, &[byte]].concat();
                    assert_eq!(
                        kind.from_contents(&later, later.len()).is_ok(),
                        kind == GeneralString && assigned.contains(&byte),
                        "{kind:?} {later:?}"
                    );
                }
            }
        }
        let repeated = [prefix, first_use, prefix, first_use].concat();
        assert!(
            GeneralString
                .from_contents(&repeated, repeated.len())
                .is_err()
        );
    }
}

#[test]
fn bibliographic_spans_and_revisions_do_not_bypass_graphic_validation() {
    for (prefix, starts) in [
        (&b"\x1b\"E"[..], &[0x88, 0x91, 0x93, 0x9c][..]),
        (b"\x1b\"B", &[0x88, 0x91, 0x95, 0x97, 0x9c]),
        (REVISED, &[0x88, 0x91, 0x95, 0x97, 0x9c]),
    ] {
        for &open in starts {
            let end = open + 1;
            for b in 0..=u8::MAX {
                let wire = [prefix, &[open, b, end]].concat();
                assert_eq!(
                    GeneralString.from_contents(&wire, wire.len()).is_ok(),
                    (0x20..=0x7e).contains(&b)
                );
                let wire = [prefix, &[open, b'X', b]].concat();
                assert_eq!(
                    GeneralString.from_contents(&wire, wire.len()).is_ok(),
                    b == end
                );
            }
            let span = [prefix, &[open], b"A z", &[end]].concat();
            for (setup, ok) in [
                (&b""[..], true),
                (b"\x1b-A\x1b~\xa1", true),
                (b"\x1b-A\x0e!\x0fA", true),
                (b"\x1b-A\x0e!", false),
                (b"\x1b(I!", false),
                (b"\x1b$B$\x22", false),
            ] {
                let wire = [setup, &span].concat();
                assert_eq!(GeneralString.from_contents(&wire, wire.len()).is_ok(), ok);
            }
            for kind in KINDS {
                assert_eq!(
                    kind.from_contents(&span, span.len()).is_ok(),
                    kind == GeneralString
                );
            }
            let empty = [prefix, &[open, end]].concat();
            assert!(GeneralString.from_contents(&empty, empty.len()).is_err());
        }
    }
    for (wire, ok) in [
        (
            &b"\x1b\"B\x88x\x89\x1b&@\x1b\"B\x8b\x1b\"B\x88y\x89"[..],
            true,
        ),
        (b"\x1b&@\x1b\"B\x8b\x1b\"B\x8b", false),
        (b"\x1b\"@B\x8b", false),
        (b"\x1b&@\x1b\"A\x81", false),
        (b"\x1b&@\x1b\"B", false),
        (b"\x1b\"G\x8eA", false),
        (b"\x1b\"G\x8fA", false),
        (b"\x1b\"D\x8bA", false),
        (b"\x1b\"F\x86A", false),
        (b"\x1b\"B\x88A\x1b(I!\x89", false),
        (b"\x1b\"D\x81\x1b(vB\x8f\x1b(ue", false),
    ] {
        assert_eq!(
            GeneralString.from_contents(wire, wire.len()).is_ok(),
            ok,
            "{wire:?}"
        );
    }
}
