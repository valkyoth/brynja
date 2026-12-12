use super::GeneralString;

const RESET: &[u8] = b"\x1b!K\x1f@@";

fn ok(parts: &[&[u8]]) -> bool {
    let b = parts.concat();
    GeneralString.from_contents(&b, b.len()).is_ok()
}

#[test]
fn photo_collection_and_presentation_must_agree_on_the_delimiter() {
    for setup in [b"".as_slice(), RESET] {
        for kind in 0x40..=0x42 {
            let header = [setup, b"\x1b\"D\x95", &[kind, b'A']].concat();
            for byte in 0x20..=0x7e {
                // In IR 73, 95 is a display attribute and this byte is text.
                // Only four second bytes delimit in the collection grammar.
                assert_eq!(
                    ok(&[&header, b"\x1b\"A\x95", &[byte], b"\x1b\"D\x95O"]),
                    kind == 0x41 || !matches!(byte, 0x40..=0x42 | 0x4f)
                );
            }
            // Check across consumption of an entire command, not just between
            // items: a foreign area opener uses 95 followed by its first letter.
            assert_eq!(
                ok(&[&header, b"\x1b\"B\x95A\x96\x1b\"D\x95O"]),
                kind == 0x41
            );
            assert!(!ok(&[&header, b"\x1b\"B\x88A\x1b\"D\x95O"]));
            assert!(!ok(&[&header, b"\x1b\"A\x88\x95O"])); // wrong active C1 at EOF
            assert!(ok(&[&header, b"\x1b\"F\x80B\x85\x1b\"D\x95O"])); // balanced foreign nesting
        }
    }
}

#[test]
fn nested_definitions_restore_only_their_own_stored_context() {
    for setup in [b"".as_slice(), RESET] {
        for photo in 0x40..=0x42 {
            for other in 0x80..=0x84 {
                let p = [0x95, photo, b'A'];
                let d = [other, b'B'];
                for outer_photo in [true, false] {
                    let p_live = photo == 0x41;
                    let d_live = !matches!(other, 0x80 | 0x82);
                    let (outer, inner, first_end, last_end, inner_live) = if outer_photo {
                        (
                            p.as_slice(),
                            d.as_slice(),
                            b"\x85".as_slice(),
                            b"\x95O".as_slice(),
                            d_live,
                        )
                    } else {
                        (
                            d.as_slice(),
                            p.as_slice(),
                            b"\x95O".as_slice(),
                            b"\x85".as_slice(),
                            p_live,
                        )
                    };
                    let dp = b"\x1b\"D";
                    let dd = b"\x1b\"F";
                    let (start, switch, resume) = if outer_photo {
                        (dp.as_slice(), dd, dp)
                    } else {
                        (if setup == RESET { b"".as_slice() } else { dd }, dp, dd)
                    };
                    let header = [setup, start, outer, switch, inner].concat();
                    let suffix = [first_end, resume, last_end].concat();
                    for change in [b"\x1b(I!".as_slice(), b"\x1b$B$\""] {
                        let after_child = [&header[..], change, first_end].concat();
                        assert!(ok(&[&header, change, &suffix]));
                        assert_eq!(ok(&[&after_child, b"x", resume, last_end]), !inner_live);
                        assert_eq!(ok(&[&header, change, &suffix, b"x"]), !(p_live && d_live));
                    }
                    // IR 106 permits SUB but not BEL. One live frame cannot
                    // let its local C0 escape a stored enclosing definition.
                    let changed = [&header[..], b"\x1b!E\x1a", first_end].concat();
                    assert_eq!(ok(&[&changed, b"\x07", resume, last_end]), !inner_live);
                    assert_eq!(
                        ok(&[&changed, resume, last_end, b"\x07"]),
                        !(p_live && d_live)
                    );
                    assert!(!ok(&[&header, first_end]));
                    assert!(!ok(&[&header, resume, last_end, switch, first_end]));
                    assert!(!ok(&[
                        &header, resume, outer, last_end, switch, first_end, resume, last_end
                    ]));
                    // A chain in the child consumes a fresh name, except DEFD.
                    let chained = if inner == [0x83, b'B'] {
                        b"\x83".as_slice()
                    } else {
                        inner
                    };
                    assert!(ok(&[&header, chained, &suffix]));
                }
            }
        }
    }
}

#[test]
fn nested_reset_obeys_picture_scope_and_both_delimiter_scans() {
    let photo = b"\x1b\"D\x95AA";
    let child = b"\x1b\"F\x81B";
    let resume = b"\x1b\"D\x95O";
    assert!(ok(&[photo, child, RESET, b"\xb8\x85", resume, b"\xb8"]));
    assert!(!ok(&[photo, child, RESET, b"\xb8\x85\xb8", resume]));
    // Foreign controls can look like raw delimiters even inside a child.
    for p in 0x40..=0x42 {
        for d in 0x80..=0x84 {
            let outer = [
                b"\x1b\"D\x95".as_slice(),
                &[p, b'A'],
                b"\x1b\"F",
                &[d, b'B'],
            ]
            .concat();
            assert_eq!(ok(&[&outer, b"\x95O\x85", resume]), p == 0x41);
            let opposite = [
                b"\x1b\"F".as_slice(),
                &[d, b'B'],
                b"\x1b\"D\x95",
                &[p, b'A'],
            ]
            .concat();
            assert_eq!(
                ok(&[&opposite, b"\x81\x95O\x1b\"F\x85"]),
                !matches!(d, 0x80 | 0x82)
            );
        }
    }
    let chain = b"\x1b\"F\x81A\x85\x1b\"D\x95AB".repeat(4096);
    assert!(ok(&[photo, &chain, b"\x95O"]));
    assert!(!ok(&[photo, &chain]));
}

#[test]
fn primary_switches_bind_operands_and_preserve_macro_scope() {
    for intro in [0x40, 0x41, 0x42, 0x80, 0x81, 0x82, 0x83, 0x84] {
        let photo = intro < 0x80;
        let start = [
            if photo {
                b"\x1b\"D\x95".as_slice()
            } else {
                b"\x1b\"F"
            },
            &[intro, b'A'],
        ]
        .concat();
        let end: &[u8] = if photo { b"\x95O" } else { b"\x85" };
        let stored = matches!(intro, 0x40 | 0x42 | 0x80 | 0x82);
        for (middle, valid) in [
            (b"A\x1b!J\x12\x7f".as_slice(), true), // C0 designation does not break adjacency
            (b"\x1b!J\x12\x7f", false),            // name isn't a graphic
            (b"\x1b!C\x0cTEXT\x0b", true),
            (b"\x1b!C\x0c\x0b", false),
            (b"\x1b!C\x0cTEXT", false),
            (b"\x1b!K\x1c\xa0\xff", true), // actual two-octet APS
            (b"\x1b!K\x1c\xa0", false),
            (b"\x1b!K\x1f@@", !photo), // syntax III keeps its definition across an NSR
            (b"\x1b!E\x1b!I\x07", false), // unused C0
            (b"\x1b!G\x1b(I!", true),  // ESC is IR 104's only control
            (b"\x1b!G\x07", false),
            (b"\x1b!G\x1b(I!\x0e!", false),
            (b"\x1b!J\x00\x1b!@\x07", true),
        ] {
            assert_eq!(ok(&[&start, middle, end]), valid, "{intro:x}/{middle:?}");
        }
        assert_eq!(ok(&[&start, b"\x1b!E\x1a", end, b"\x07"]), stored);
        // SUB belongs to both IR 1 and IR 106, unlike BEL.
        assert!(ok(&[&start, b"\x1b!E\x1a", end, b"\x1a"]));
        assert!(ok(&[&start, b"\x1b(@'\x08e", end]));
        assert!(ok(&[&start, b"\x1b(@'\x08q", end]));
        assert!(!ok(&[&start, b"\x1b(R'\x08e", end]));
    }
}

#[test]
fn syntax_three_stored_definitions_reject_each_foreign_raw_boundary() {
    for kind in 0x80..=0x84 {
        for byte in 0x80..=0x85 {
            for setup in [b"\x1b\"F".as_slice(), RESET] {
                assert_eq!(
                    ok(&[
                        setup,
                        &[kind, b'A'],
                        b"\x1b\"A\x88",
                        &[byte],
                        b"\x1b\"F\x85"
                    ]),
                    !matches!(kind, 0x80 | 0x82)
                );
            }
        }
    }
    let body = b"\x95@A\x1b!E\x1a\x1b\"H\x8b\x1b\"D\x88".repeat(4096);
    assert!(ok(&[b"\x1b\"D", &body, b"\x95O"]));
    assert!(!ok(&[b"\x1b\"D", &body]));
}

#[test]
fn text_definition_reset_uses_the_picture_domain_until_its_own_boundary() {
    for kind in 0x80..=0x84 {
        let head = [b"\x1b(I!\x1b\"F".as_slice(), &[kind, b'A']].concat();
        let stored = matches!(kind, 0x80 | 0x82);
        for close in [b"\x85".as_slice(), b"\x80B\x85"] {
            // x is absent from the outer IR 13 chart. NSR restores IR 6
            // inside. The new DOMAIN also survives only in a live body.
            let prefix = [&head[..], RESET, b"x\xa1\xc0\xaa\xc0\xc0", close].concat();
            assert!(ok(&[&prefix]));
            assert_eq!(ok(&[&prefix, b"x"]), !stored);
            assert_eq!(ok(&[&prefix, b"\xaa\xc0\xc0"]), !stored);
            assert_eq!(ok(&[&prefix, b"\x1b(BA"]), stored);
            assert_eq!(ok(&[&prefix, b"\x1f"]), stored); // IR 1 separator vs incomplete NSR
        }
        for (middle, valid) in [
            (b"\x1b!K\x1f".as_slice(), true), // END interrupts either address slot
            (b"\x1b!K\x1f@", true),
            (b"\x1b!K\x1f\x87", false), // stale previous graphic cannot be repeated
            (b"\x1b\"H\x8b\x1b!K\x1f@@", true), // restores IR 136
            (b"\x1b!K\x1f@@\x1b\"A\x85\x1b\"F\x88", !stored),
            (b"\x1b!K\x1f@@\x1b\"B\x88X", false), // open span at END
            (b"\x1b!K\x1f@@\x1b\"D\x95AA!\x95O\x1b\"F\x88", true),
            (b"\x1b!K\x1f@@\x1b\"D\x95AA", false),
            (b"\x1b!K\x1f@@\x83\x87", false), // slot transition resets adjacency
            (b"\x1b!K\x1f@@\x83\xb8", kind == 0x83), // implicit next glyph needs no name
        ] {
            assert_eq!(ok(&[&head, middle, b"\x85"]), valid, "{kind:x}/{middle:?}");
        }
        assert!(!ok(&[&head, RESET]));
    }
    // Chaining a stored reset must return to the outer loop, not recurse.
    let bodies = b"\x80A\x1b!K\x1f@@\xb8".repeat(4096);
    assert!(ok(&[b"\x1b\"F", &bodies, b"\x85"]));
    assert!(!ok(&[b"\x1b\"F", &bodies, b"\x81"]));
}

#[test]
fn definition_reset_and_top_level_reset_agree_on_complete_picture_items() {
    for kind in 0x80..=0x84 {
        for opcode in 0xa0..=0xbf {
            for width in 0..8 {
                for n in [0, 1, 2, 3, 5, 8, 9] {
                    let operands = [0xc1].repeat(n);
                    let fields = [0xa1, 0xc0 + 4 * width, opcode];
                    let item = [&fields[..], &operands].concat();
                    assert_eq!(
                        ok(&[b"\x1b\"F", &[kind, b'A'], RESET, &item, b"\x85"]),
                        ok(&[RESET, &item]),
                        "{kind:x}/{opcode:x}/{width}/{n}"
                    );
                }
            }
        }
    }
}

#[test]
fn photo_reset_changes_charts_not_the_definition_grammar() {
    for kind in 0x40..=0x42 {
        let live = kind == 0x41;
        let prefix = [b"\x1b(I!\x1b\"D\x95".as_slice(), &[kind, b'A'], RESET].concat();
        for close in [b"\x95O".as_slice(), b"\x95@B\x95O"] {
            let wire = [&prefix[..], b"x\x19He\x1b\"D", close].concat();
            assert!(ok(&[&wire]));
            assert_eq!(ok(&[&wire, b"x"]), live); // IR 6, or restored IR 13
            assert_eq!(ok(&[&wire, b"\xb8"]), live); // picture only outside the photo body
            assert_eq!(ok(&[&wire, b"\x1f"]), !live);
            assert!(ok(&[&wire, b"\x90H"])); // outer C1 is IR 133, not IR 136
        }
        for (middle, valid) in [
            (b"\x95OX\x1b\"D\x95O".as_slice(), live), // first raw END under IR 136
            (b"\x95O", false),                        // no IR 133 END
            (b"\x85\x1b\"D\x95O", false),
            (b"\xb8\x1b\"D\x95O", false),
            (b"\x0e8\x1b\"D\x95O", false), // low-half picture, not text
            (b"\x1b\"B\x88X\x1f@@\x1b\"D\x95O", false),
            (b"\x1f@\x1b\"D\x95O", true), // another reset, interrupted by ESC
        ] {
            assert_eq!(ok(&[&prefix, middle]), valid, "{kind:x}/{middle:?}");
        }
        // A stored photo reset doesn't reset its enclosing picture DOMAIN.
        // A presented one does, including when nested in a stored IR 136 body.
        for outer in [b"".as_slice(), b"\x80B", b"\x81B"] {
            let end = if outer.is_empty() {
                b"".as_slice()
            } else {
                b"\x85"
            };
            let wire = [
                RESET,
                b"\xa1\xc0",
                outer,
                b"\x1b\"D\x95",
                &[kind, b'A'],
                b"\x1f@@\x1b\"D\x95O\x1b\"F\x88",
            ]
            .concat();
            assert_eq!(ok(&[&wire, b"\xaa\xc0\xc0", end]), !live);
            assert_eq!(
                ok(&[&wire, end, b"\xaa\xc0\xc0"]),
                !live || outer == b"\x80B"
            );
        }
    }
}
