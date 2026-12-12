use super::{BasicError, GeneralString};

fn accepted(bytes: &[u8]) -> bool {
    GeneralString.from_contents(bytes, bytes.len()).is_ok()
}

#[test]
fn span_graphics_obey_the_designated_chart_in_both_invocation_areas() {
    for cell in 0..=u8::MAX {
        // All three candidates are inside an explicitly delimited IR 40
        // permutation. IR 13 is a 94-cell set; IR 109 has seven holes.
        let body = &[0x9e, cell, 0x9f];
        let katakana = [&b"\x1b(I!\x1b\"E"[..], body].concat();
        let left = [&b"\x1b-C\x0e!\x1b\"E"[..], body].concat();
        let right = [&b"\x1b-C\x1b~\xa1\x1b\"E"[..], body].concat();
        let assigned = !matches!(cell | 0x80, 0xa5 | 0xae | 0xbe | 0xc3 | 0xd0 | 0xe3 | 0xf0);
        assert_eq!(accepted(&katakana), (0x20..=0x5f).contains(&cell));
        assert_eq!(accepted(&left), (0x20..=0x7f).contains(&cell) && assigned);
        assert_eq!(
            accepted(&right),
            (0x20..=0x7e).contains(&cell) || cell >= 0xa0 && assigned
        );
    }
}

#[test]
fn span_switches_consume_graphics_and_preserve_the_outer_state() {
    for (wire, ok) in [
        (&b"\x1b\"C\x86\x1b(I!\x87_"[..], true),
        (b"\x1b\"C\x86\x1b(I!\x87\x60", false), // no implicit IR 6 restore
        (b"\x1b\"C\x86\x1b(I\x87", false),
        (b"\x1b\"C\x86\x1b$B$\x22\x87$\x22", true),
        (b"\x1b\"C\x86\x1b$B$\x87", false),
        (b"\x1b\"C\x86\x1b&@\x1b$Bt%\x87", true),
        (b"\x1b\"C\x86\x1b-A\x0e\x7f\x0fA\x87\x0e ", true),
        (b"\x1b-A\x0e!\x1b\"C\x86\x0f\x7f\x87", false), // LS0 to DELETE
        (b"\x1b\"C\x86\x1b-J\x1b~\xc2e\x87", true),
        (b"\x1b\"C\x86\x1b-J\x1b~\xc2\x87e", false),
        (b"\x1b\"C\x85\x1b-J\x1b~\xc2\x86e\x87", false),
        (b"\x1b\"C\x86X\x87\x94", false), // CCH sees the delimiter, not X
        (b"\x1b\"C\x86X\x87\x9b2b", false), // likewise REP
        (b"\x1b\"C\x86X\x96Y\x97\x87", true), // selected and protected
        (b"\x1b\"B\x88X\x1b&@\x1b\"B\x8bY\x89", false), // C1 switch
        (b"\x1b\"B\x9eX\x9eY\x9f", false), // no implicit filing boundary
    ] {
        assert_eq!(accepted(wire), ok, "{wire:?}");
    }
}

#[test]
fn long_span_requires_its_last_delimiter_and_the_full_contents_budget() {
    let text = [b'X'; 4096];
    let mut wire = [&b"\x1b&@\x1b\"B\x9e"[..], &text].concat();
    assert!(!accepted(&wire));
    let short = wire.len();
    wire.push(0x9f);
    assert!(accepted(&wire));
    assert_eq!(
        GeneralString.from_contents(&wire, short).err(),
        Some(BasicError::ContentsLimit)
    );
}

#[test]
fn filing_join_and_cyclic_permutation_require_two_complete_sides() {
    for select in [&b"\x1b\"B"[..], b"\x1b&@\x1b\"B"] {
        for marker in [0x87, 0x9e] {
            let check =
                |left: &[u8], right: &[u8]| accepted(&[left, select, &[marker], right].concat());
            for byte in 0..=u8::MAX {
                // X and the single-byte operand are in primary IR 6.
                assert_eq!(check(b"X", &[byte]), (0x20..=0x7e).contains(&byte));
            }
            assert!(check(b"\x1b(I!", b"_"));
            assert!(!check(b"\x1b(I!", b"~"));
            assert!(check(b"A", b"\x1b$B$\x22"));
            assert!(!check(b"A", b"\x1b$B$"));
            assert!(check(b"\x1b-J\x1b~\xc2e", b"\xc2e"));
            assert!(!check(b"\x1b-J\x1b~\xc2", b"e"));
            assert!(!check(b"\x1b-J\x1b~\xc2e", b"\xc2"));
            for left in [&b""[..], b"A\x07", b"A\x7f"] {
                assert!(!check(left, b"B"));
            }
            for right in [&b""[..], b"\x07", b"\x7f", b"\x1b\"C\x93"] {
                assert!(!check(b"A", right));
            }
            let wire = [&b"A"[..], select, &[marker], b"B"].concat();
            for kind in super::KINDS {
                assert_eq!(
                    kind.from_contents(&wire, wire.len()).is_ok(),
                    kind == GeneralString
                );
            }
            assert!(GeneralString.from_contents(&wire, wire.len() - 1).is_err());
        }
        let body = |tail: &[u8]| accepted(&[select, tail].concat());
        assert!(body(b"\x88X\x89a\x87b\x87c\x9ed"));
        assert!(!body(b"\x88X\x89a\x87\x87b"));
        assert!(body(b"\x9eX\x9f")); // explicit PSE still needs no earlier text
        assert!(!body(b"\x88X\x89a\x9eb\x07")); // no guessed inner boundary
        assert!(body(b"\x88X\x89a\x9eb\x9f\x07"));
    }
    assert!(!accepted(b"A\x1b\"E\x9eB")); // IR 40 requires PSE
}

#[test]
fn newspaper_instructions_bind_delimiters_to_the_active_primary_set() {
    for selector in *b"AC" {
        let open = [27, b'!', selector, 12];
        for cell in 0..=u8::MAX {
            let body = [cell, 11];
            // IR 13 Katakana ends at 5F. Adjacent command bytes are not text.
            let wire = [&b"\x1b(I!"[..], &open, &body].concat();
            assert_eq!(accepted(&wire), (0x20..=0x5f).contains(&cell));
        }
        for (contents, ok) in [
            (&b"\x1b(D[\x0bA"[..], true),
            (b"\x1b(D[\x0b0", false), // sparse NATS G0 persists after ECD
            (b"\x1b$B$\x22\x0b", true),
            (b"\x1b$B$\x0b", false),
            (b"\x1b-J\x1b~\xc2\x0be", false), // ECD cannot finish an accent
            (b"\x0b", false),
            (b"text", false),
            (b"A\x0cB\x0b\x0b", false),
            (b"A\x1b!@\x07B\x0b", false),
            (b"A\x0b\x0b", false),
            (b"A\x0b\x0cB\x0b", true),
        ] {
            assert_eq!(accepted(&[&open[..], contents].concat()), ok);
        }
        let bytes = [&open[..], b"text\x0b"].concat();
        for kind in super::KINDS {
            assert_eq!(
                kind.from_contents(&bytes, bytes.len()).is_ok(),
                kind == GeneralString
            );
        }
        assert!(
            GeneralString
                .from_contents(&bytes, bytes.len() - 1)
                .is_err()
        );
        // IR 26 invokes G1 with SO; in IR 7 the same byte changes typeface.
        let wire = [&b"\x1b-A\x0e!\x0fA"[..], &open, b"\x0e\x7f\x0fA\x0b"].concat();
        assert_eq!(accepted(&wire), selector == b'C');
        let unfinished = [&b"\x1b\"C\x86A"[..], &open, b"B\x0b\x87"].concat();
        assert!(!accepted(&unfinished));
    }
    // In default IR 1 these bytes are form feed and vertical tab, not SCD/ECD.
    assert!(accepted(b"\x0c\x0b"));
}

#[test]
fn filing_attributes_keep_separate_nonempty_ranges_and_real_separator_cells() {
    for prefix in [&b"\x1b\"E"[..], b"\x1b\"B", b"\x1b&@\x1b\"B"] {
        let din = prefix.ends_with(b"E");
        let starts = if din {
            &b"\x88\x91\x93\x9c\x9e"[..]
        } else {
            b"\x88\x91\x95\x97\x9c\x9e"
        };
        let check = |body: &[u8]| accepted(&[prefix, body].concat());
        for &a in starts {
            for &b in starts {
                let allowed =
                    a != b && !matches!((a, b), (0x93, 0x9c | 0x9e) | (0x9c | 0x9e, 0x93));
                for body in [[a, b, b'A', b + 1, a + 1], [a, b, b'A', a + 1, b + 1]] {
                    assert_eq!(check(&body), allowed, "{body:?}");
                }
                assert!(!check(&[a, b'A', b, b + 1, a + 1]));
                assert!(!check(&[a, b, b'A', a + 1, a + 1]));
            }
        }
        // Keep the comma / SPACE: do not concatenate, refile or pad.
        assert_eq!(check(b"\x9c1\x87,000\x87,000\x9d"), !din);
        assert!(check(b"\x9cNew\x87 York\x9d"));
        assert!(!check(b"\x9cNew\x87\x9d"));
        assert!(!check(b"\x9cNew\x87\x1b$B$\x9d"));
        // TCI/ICI in IR 40, PLD/PLU in IR 124; unassigned in IR 67.
        assert_eq!(check(b"\x9cH\x8b2\x8cO\x9d"), din || prefix.len() == 6);
        assert!(!check(b"\x9c\x8b\x8c\x9d"));
        assert_eq!(check(b"\x9cA\x9dB\x9e\x91x\x92"), !din);
    }
    for setup in [&b""[..], b"\x1b!K\x1f@@"] {
        for (text, ok) in [
            (&b"A\x1b\"E\x87 B"[..], true),
            (b"A\x1b\"E\x87 ", false),
            (b"A\x1b\"E\x87X", false),
            (b"A\x1b\"E\x87\x1b-A\x0e B", false), // 96-set cell, not SPACE
            (b"A\x1b\"E\x87 \x1b(I!", true),
            (b"A\x1b\"E\x87 \x1b(I~", false),
            (b"com\x1b\"E\x8dpose", true),
            (b"\x1b\"E\x8dpose", false),
            (b"com\x1b\"E\x8d", false),
            (b"\x1b\"E\x99\x1b$B$\x22", true),
            (b"\x1b\"E\x99\x1b$B$", false),
            (b"\x1b\"E\x99\x07", false),
            (b"\x1b\"E\x9c\x8a\x9d", false),
            (b"\x1b\"E\x91B\x8b012\x8cinfo\x92", true),
        ] {
            assert_eq!(accepted(&[setup, text].concat()), ok, "{setup:?} {text:?}");
        }
    }
}

#[test]
fn ir40_shifts_and_uk_attributes_do_not_borrow_undesignated_graphics() {
    let nsr = b"\x1b!K\x1f@@";
    for code in [0x8e, 0x8f] {
        for cell in 0..=u8::MAX {
            let tail = [code, cell];
            let assigned = match code {
                0x8e => matches!(cell, 0x21..=0x3f|0x50..=0x7e),
                _ => matches!(cell, 0x21..=0x3f|0x5f..=0x7e),
            };
            assert!(!accepted(&[&b"\x1b\"E"[..], &tail].concat()));
            assert_eq!(accepted(&[&nsr[..], b"\x1b\"E", &tail].concat()), assigned);
            assert_eq!(
                accepted(&[&nsr[..], b"\x1b\"E\x9c", &tail, b"\x9d"].concat()),
                assigned
            );
        }
    }
    assert!(accepted(b"\x1b!K\x1f@@\x1b\"E\x8eBeA"));
    assert!(!accepted(b"\x1b!K\x1f@@\x1b\"E\x8eB\x8a"));
    for b in 0x80..=0x9f {
        let body = [0x1b, b'(', b'I', b'!', 0x1b, b'"', b'@', b];
        for (tail, ok) in [(b"_", true), (b"~", false)] {
            if b != 0x9b {
                assert_eq!(accepted(&[&body[..], tail].concat()), ok);
            }
        }
    }
    assert!(accepted(b"\x1b\"@\x8b\x92X\x9e\x99\x9f\x8a\x9b2;3H"));
    assert!(!accepted(b"\x1b\"@\x8b\x92\x9b2;3"));
}
