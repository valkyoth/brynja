//! External command fixtures; expected assignments come from the registrations.
extern crate std;

use super::{DerLimits, registered_inventory::check_wire};
use brynja_encoding_der::BasicType::*;

const RESET: &[u8] = b"\x1b!K\x1f@@";

pub(super) fn check(limits: DerLimits) {
    ir134_addresses(limits);
    cataloguing_and_display(limits);
    registered_sequences(limits);
    local_videotex_calls(limits);
    definition_switches(limits);
    definition_resets(limits);
    for setup in [b"".as_slice(), RESET] {
        for first in [true, false] {
            for byte in 0..=0x1f {
                let mut wire = setup.to_vec();
                if matches!(byte, 0x0e | 0x0f) {
                    // Set up a real change of locking shift in either direction.
                    wire.extend_from_slice(b"\x1b-A\x0e!");
                    if byte == 0x0e {
                        wire.extend_from_slice(b"\x0fA");
                    }
                }
                wire.extend_from_slice(b"\x1b!I");
                if !first {
                    wire.push(7); // first use already consumed
                }
                wire.push(byte);
                wire.extend_from_slice(match byte {
                    0x0e | 0x0f | 0x19 | 0x1d => b"!".as_slice(),
                    0x1b => b"(I!",
                    0x1c | 0x1f => b"@@",
                    _ => b"",
                });
                // IR 132 sheets 4.85–88, not the later T.101 table.
                let assigned = matches!(byte, 0x07..=0x0f | 0x18 | 0x1b | 0x1c | 0x1e | 0x1f)
                    || (setup == RESET && matches!(byte, 0x19 | 0x1d));
                check_wire(GeneralString, 27, &wire, limits, "IR 132", assigned);
            }
        }
        for intro in 0x40..=0x42 {
            let prefix = [setup, b"\x1b\"D\x95", &[intro, 0x7f]].concat();
            for (suffix, ok) in [
                (
                    b"\x81\x8bA\x90_\x91G\x92@\x98\x7fX\x9a\x95O".as_slice(),
                    true,
                ),
                (b"\x90G\x95O", false), // invalid colour selector
                (b"\x98@\x95O", false), // END isn't a repeat operand
                (b"\x90_", false),      // complete command, missing END
                (b"\x1b(I!\x95Ox", intro != 0x41),
                (b"\x1b(I!\x95@Ax\x95O", intro != 0x41),
                (b"\x1b(I!\x95O\x1b(BA", intro == 0x41),
                (b"\x1b(I!\x98@x\x95O", false),
                // IR 1 EM takes no operand. IR 135 SS2 requires one.
                (b"\x19!\x95O", true),
                (b"\x19\x95O", setup != RESET),
                (b"\x1b!L\x19!\x95O", setup == RESET),
                (b"\x0e$\xc0\x95O", false),
                // DI(T)/DI(T-CNT) in a T.101 envelope, ordinary ASCII in a string.
                (b"0!?\x95O", true),
                // IR 1 assigns ETX/NUL/SOH. No opaque-data escape:
                // each octet, including the last, is still checked.
                (b"0\x03\x00\x01X\x95O", setup != RESET),
                (b"0\x03\x00\x01\x1b\x95O", false),
                (b"\x1b!E\x1a\x1b\"A\x95A\x1b\"D\x95O", intro == 0x41),
                (b"\x1b!E\x1a\x1b\"A\x95X\x1b\"D\x95O", true),
                (b"\x1b\"B\x88text\x1b\"D\x95O", false),
                (b"\x1b!K\x1f@@\x95O", false),
            ] {
                macro_case(&[prefix.as_slice(), suffix].concat(), limits, ok);
            }
        }
        for intro in 0x80..=0x84 {
            let c1: &[u8] = if setup == RESET { b"" } else { b"\x1b\"F" };
            let prefix = [setup, c1, &[intro, b'A']].concat();
            for (suffix, ok) in [
                (b"\x88A\x86\x7f \x87\x85".as_slice(), true),
                (b"\x87\x85", false),      // name is not graphic text
                (b"A\x88\x87\x85", false), // control broke adjacency
                (b"A\x86\x3f\x85", false),
                (b"\x1b(I!\x85x", matches!(intro, 0x80 | 0x82)),
                (b"\x1b(I!\x80Ax\x85", matches!(intro, 0x80 | 0x82)),
                (b"\x1b(I!\x1b(BA\x87\x85", true),
                (b"\x1b(I!\x87\x85", false),
                (b"\x1b$B$\"\x87\x85", false),
                (b"\x1b\"A\x85\x1b\"F\x85", !matches!(intro, 0x80 | 0x82)),
                (b"\x1b!E\x1a\x1b\"H\x8b\x85", false), // END under the wrong set
            ] {
                macro_case(&[prefix.as_slice(), suffix].concat(), limits, ok);
            }
        }
    }
}

// X3.110 §§5.5 and 6.2.2. The call octet and definition name can use
// opposite halves. Each positive must preserve the original spelling.
fn local_videotex_calls(limits: DerLimits) {
    for (selector, high) in [
        (b"\x1b)z\x0e".as_slice(), false),
        (b"\x1b-z", true),
        (b"\x1b*z\x19", false),
        (b"\x1b.z\x1bl", true),
        (b"\x1b+z\x1d", true),
        (b"\x1b/z\x1bo", false),
    ] {
        for name in 0x20..=0x7f {
            let cell = if high { name | 0x80 } else { name };
            for (op, end) in [
                (b"\x80".as_slice(), b"\x1bE".as_slice()),
                (b"\x1bA", b"\x85"),
                (b"\x82", b"\x85"),
            ] {
                let start = [b"\x1b%A".as_slice(), op, &[cell ^ 0x80, 7], end, selector].concat();
                for (operand, ok) in [(cell, true), (cell ^ 1, false)] {
                    let wire = [&start[..], &[operand], b"\x1b%@"].concat();
                    check_wire(VideotexString, 21, &wire, limits, "local macro", ok);
                }
            }
        }
    }

    for (items, valid) in [
        // The same name, stored and called with different active charts.
        (b"\x1bo!\x80!@\x85\x0fA\x1b.z\x19!".as_slice(), true),
        (b"\x80!@\x85\x1bo!\x1b.z\x19!", false),
        (b"\x1bo!\x80!@\x85", false), // no valid invocation to resolve it
        (b"\x80!\xaa\xc0\xc0\x85\xa1\xc0\x1b.z\x19!", true),
        (b"\x80!\xaa\xc0\xc0\x85\xa1\xc8\x1b.z\x19!", false),
        (b"\x80!\x1bo!\x85\x1b.z\x19!\x7f", true),
        (b"\x80!\x1bo!\x85\x1b.z\x19!@", false),
        (b"\x82!\x1bo!\x85\x1b.z\x19!@", true), // DEFT leaves primary active
        (b"\x80!\x1bo!\x83A\x1b.z\x19!\x85\x7f", true),
        (b"\x80!\x1bo!\x84B\x1b.z\x19!\x85@", false),
        (b"\x80!X\x85\x1b.z\x19!\x19!", true),
        (b"\x80!X\x85\x1b.z\x19!\x80\xa1\x85\x19!", false), // deleted
        (b"\x80!X\x85\xa0\xc0\xd0\x1b.z\x19!", false),      // cleared
        (b"\x80!X\x85\xa0\xd0\xc0\x1b.z\x19!", true),
        (b"\x80!\x19!\x85\x1b.z\x19!", false),    // recursive
        (b"\x80!\x1c@\x85\x1b.z\x19!A", false),   // missing column
        (b"\x80!\xb8\x85\x1b.z\x19!\xc0", false), // ambiguous picture boundary
    ] {
        let body = [b"\x1b%A".as_slice(), items, b"\x1b%@"].concat();
        for (kind, tag) in [
            (VideotexString, 21),
            (GeneralString, 27),
            (TeletexString, 20),
            (GraphicString, 25),
            (ObjectDescriptor, 7),
        ] {
            check_wire(
                kind,
                tag,
                &body,
                limits,
                "macro context",
                valid && kind == VideotexString,
            );
        }
    }
}

fn definition_resets(limits: DerLimits) {
    for kind in [0x40, 0x41, 0x42, 0x80, 0x81, 0x82, 0x83, 0x84] {
        let photo = kind < 0x80;
        let stored = matches!(kind, 0x40 | 0x42 | 0x80 | 0x82);
        let intro = if photo {
            b"\x1b\"D\x95".as_slice()
        } else {
            b"\x1b\"F"
        };
        let head = [b"\x1b(I!".as_slice(), intro, &[kind, b'A'], b"\x1b!K\x1f"].concat();
        let closes = if photo {
            [b"\x1b\"D\x95O".as_slice(), b"\x1b\"D\x95@B\x95O"]
        } else {
            [b"\x85".as_slice(), b"\x80B\x85"]
        };
        for close in closes {
            for address in [b"".as_slice(), b"@", b"@@", b"\xa0\xff"] {
                // A control may interrupt either address slot. SS3 then
                // takes its graphic from the reset mosaic chart.
                let wire = [&head[..], address, b"\x1d!x", close].concat();
                macro_case(&wire, limits, true);
                for (probe, valid) in [
                    (b"x".as_slice(), !stored),
                    (b"\x1f", stored),
                    (b"\xa4\xc0", !stored),
                ] {
                    macro_case(&[wire.as_slice(), probe].concat(), limits, valid);
                }
            }
            for (middle, valid) in [
                (b"@@\xb8".as_slice(), !photo),
                (b"@@\xa4", false),
                (b"@@\x87", false),
                (b"@@\x19H", false),
            ] {
                macro_case(&[&head[..], middle, close].concat(), limits, valid);
            }
        }
        macro_case(&[&head[..], b"@@A"].concat(), limits, false);
    }
}

// Use distinct first-use witnesses, not just 13/9 different final bytes.
// The IR 135 witness uses APS (not a switch to post-NSR picture mode).
fn definition_switches(limits: DerLimits) {
    for (selector, first) in [
        (b'@', b"\x07".as_slice()),
        (b'A', b"\x0e"),
        (b'B', b"\x1e"),
        (b'C', b"\x0c!\x0b"),
        (b'D', b"\x1d"),
        (b'E', b"\x1a"),
        (b'F', b"\x1e"),
        (b'G', b"\x1b(I!"),
        (b'H', b"\x1c"),
        (b'I', b"\x1c@@"),
        (b'J', b"\x00"),
        (b'K', b"\x1c\xa0\xff"),
        (b'L', b"\x1f"),
    ] {
        for (next, change) in [
            (b'E', b"\x1b\"E\x8a".as_slice()),
            (b'@', b"\x1b\"@\x88"),
            (b'B', b"\x1b\"B\x88!\x89"),
            (b'A', b"\x1b\"A\x88"),
            (b'C', b"\x1b\"C\x9b2C"),
            (b'R', b"\x1b&@\x1b\"B\x8b"),
            (b'D', b"\x1b\"D\x90H"),
            (b'F', b"\x1b\"F\x88"),
            (b'H', b"\x1b\"H\x8b"),
        ] {
            for reset in [false, true] {
                for intro in [0x40, 0x41, 0x42, 0x80, 0x81, 0x82, 0x83, 0x84] {
                    let photo = intro < 0x80;
                    let owner = if photo { b'D' } else { b'F' };
                    let mut body = std::vec::Vec::new();
                    if reset {
                        body.extend_from_slice(RESET);
                    }
                    if selector == if reset { b'K' } else { b'@' } {
                        body.extend_from_slice(b"\x1b!E\x1a");
                    }
                    if photo || !reset {
                        body.extend([27, b'"', owner]);
                    }
                    if photo {
                        body.push(0x95);
                    }
                    body.extend([intro, b'A', 27, b'!', selector]);
                    body.extend_from_slice(first);
                    if next == owner {
                        body.extend_from_slice(b"\x1b\"H\x8b");
                    }
                    body.extend_from_slice(change);
                    if next != owner {
                        body.extend([27, b'"', owner]);
                    }
                    for close in if photo {
                        [b"\x95O".as_slice(), b"\x95@A\x95O"]
                    } else {
                        [b"\x85".as_slice(), b"\x80A\x85"]
                    } {
                        let mut wire = [body.as_slice(), close].concat();
                        check_wire(
                            GeneralString,
                            27,
                            &wire,
                            limits,
                            "definition switches",
                            true,
                        );
                        // Same selector is necessary again only for stored/transmit bodies.
                        wire.extend([27, b'!', selector]);
                        wire.extend_from_slice(b"\x1b\"H\x8b");
                        check_wire(
                            GeneralString,
                            27,
                            &wire,
                            limits,
                            "C0 after close",
                            matches!(intro, 0x40 | 0x42 | 0x80 | 0x82),
                        );
                    }
                }
            }
        }
    }
}

pub(super) fn inside_definitions(id: &str, contents: &[u8], body: &[u8], limits: DerLimits) {
    // Put the designation/invocation *inside* the definition rather than
    // only supplying a character from a chart selected before the name.
    for (setup, operand, syntax_iii) in [
        (b"".as_slice(), contents, b"\x1b\"F".as_slice()),
        (RESET, body.strip_prefix(RESET).unwrap(), b"".as_slice()),
    ] {
        let away = if id == "6" {
            b"\x1b(I!".as_slice()
        } else {
            b""
        };
        let change = if id == "6" {
            b"\x1b(BA".as_slice()
        } else {
            operand
        };
        for intro in 0x40..=0x42 {
            let start = [setup, away, b"\x1b\"D\x95", &[intro, b'A']].concat();
            inside(&start, change, b"\x95O", limits, id);
        }
        for intro in 0x80..=0x84 {
            let start = [setup, away, syntax_iii, &[intro, b'A']].concat();
            inside(&start, change, b"\x85", limits, id);
        }
    }
}

fn inside(start: &[u8], change: &[u8], end: &[u8], limits: DerLimits, id: &str) {
    check_wire(
        GeneralString,
        27,
        &[start, change, end].concat(),
        limits,
        id,
        true,
    );
    check_wire(
        GeneralString,
        27,
        &[start, &change[..change.len() - 1], end].concat(),
        limits,
        id,
        false,
    );
}

fn macro_case(body: &[u8], limits: DerLimits, ok: bool) {
    general_only(body, limits, "T.101 definition", ok);
}

fn general_only(body: &[u8], limits: DerLimits, label: &str, ok: bool) {
    for (kind, tag) in [
        (GeneralString, 27),
        (GraphicString, 25),
        (ObjectDescriptor, 7),
        (TeletexString, 20),
        (VideotexString, 21),
    ] {
        check_wire(kind, tag, body, limits, label, ok && kind == GeneralString);
    }
}

fn ir134_addresses(limits: DerLimits) {
    use brynja_encoding_der::{BasicError, GeneralStringProfile};
    let small = GeneralStringProfile::for_ir134(24, 40).unwrap();
    let large = GeneralStringProfile::for_ir134(65, 65).unwrap();
    for (wire, short, long) in [
        (b"\x1b\x06\x1b!J\x1fAA".as_slice(), true, false),
        (b"\x1b\x08\x1b!J\x1f@A@A", false, true),
        (b"\x1b\x08\x1b!J\x1fAAAA", true, true),
        (b"\x1b\x08\x1b!J\x1fAAAB", true, false),
        (b"\x1b\x08\x1b!J\x1f@A@?", false, false),
        (b"\x1b\x0c\x1b!K\x1f@@\x1b!J\x1fAA", true, false),
    ] {
        assert!(GeneralString.decode_exact::<4>(wire, limits).is_err());
        let contents = &wire[2..];
        for (profile, valid) in [(small, short), (large, long)] {
            let read = profile.decode_exact::<4>(wire, limits);
            let built = profile.from_contents(contents, contents.len());
            assert_eq!(read.is_ok(), valid);
            assert_eq!(built.is_ok(), valid);
            if valid {
                for value in [read.unwrap(), built.unwrap()] {
                    assert_eq!(value.kind(), GeneralString);
                    assert_eq!(value.contents(), contents);
                    let plan = value.plan::<4>(limits).unwrap();
                    let mut short = std::vec![0x5a; wire.len() - 1];
                    assert!(plan.write_exact(&mut short).is_err());
                    assert!(short.iter().all(|b| *b == 0x5a));
                    let mut out = std::vec![0; wire.len()];
                    plan.write_exact(&mut out).unwrap();
                    assert_eq!(out, wire);
                }
            }
        }
    }
    for bad in [
        b"\x19\x06\x1b!J\x1fAA".as_slice(), // wrong type
        b"\x3b\x06\x1b!J\x1fAA",            // constructed
        b"\x1b\x81\x06\x1b!J\x1fAA",        // nonminimal length
        b"\x1b\x07\x1b!J\x1fAA",            // truncated
    ] {
        assert!(small.decode_exact::<4>(bad, limits).is_err());
    }
    let extra = b"\x1b\x06\x1b!J\x1fAA!";
    assert_eq!(
        small.decode_exact::<4>(extra, limits).err(),
        Some(BasicError::TrailingData)
    );
}

fn cataloguing_and_display(limits: DerLimits) {
    general_only(b"\x1b\"E\x8e!", limits, "IR 40 before reset", false);
    for (body, valid) in [
        (b"\x1b\"E\x8a\x8b012\x8cabc".as_slice(), true),
        (b"A\x1b\"E\x87 B\x8dC\x99D", true),
        (b"A\x1b\"E\x87B", false),
        (b"A\x1b\"E\x87 ", false),
        (b"A\x1b\"E\x8d", false),
        (b"\x1b\"E\x93\x9cX\x9d\x94", false),
        (b"\x1b\"B\x9c\x88The \x89union\x9d", true),
        (b"\x1b\"B\x9c1\x87,000\x87,000\x9d", true),
        (b"\x1b\"B\x9c1\x87\x9d", false),
        (b"A\x1b\"B\x9e\x91x\x92", true),
        (b"A\x1b\"B\x9e\x91x", false),
        (b"\x1b&@\x1b\"B\x9cH\x8b2\x8cO\x9d", true),
        (b"\x1b&@\x1b\"B\x9c\x8b\x8c\x9d", false),
        (b"\x1b\"B\x9cH\x8b2\x8cO\x9d", false),
        (b"\x1b\"@\x8b\x92X\x9e\x99\x9f\x8a\x9b2;3H", true),
        (b"\x1b\"@\x81\x9b2;3", false),
    ] {
        for setup in [b"".as_slice(), RESET] {
            general_only(
                &[setup, body].concat(),
                limits,
                "bibliographic / UK attribute",
                valid,
            );
        }
    }
    for (tail, ok) in [
        (b"\x8eBe\x8f!".as_slice(), true),
        (b"\x8eB", false),
        (b"\x8f ", false),
        (b"\x8f\x7f", false),
        (b"\x8f\x21", true),
    ] {
        general_only(&[RESET, b"\x1b\"E", tail].concat(), limits, "IR 40 SS", ok);
    }
}

fn registered_sequences(limits: DerLimits) {
    use brynja_encoding_der::GeneralStringProfile as Profile;
    for (tail, ok) in [
        (b"\x9b2j\x9b2k\x9b1;00f\x9b000H".as_slice(), true),
        (b"\x9b1;003 N\x9b2 O\x9b P\x9b1 Q\x9b2 R", true),
        (b"\x9b1;0 N", false),
        (b"\x9b0 O", false),
        (b"\x9b2;42 D\x9b99c\x9b100 B", true),
        (b"\x9b5 I", false),
        (b"\x9b4;24;49m", true),
        (b"\x9b1j\x9b2b", false),
    ] {
        for chart in [b"\x1b\"C", b"\x1b\"@"] {
            general_only(&[chart.as_slice(), tail].concat(), limits, "ISO 6429", ok);
        }
    }
    let private = Profile::STANDARD.with_private_iso6429();
    for (wire, ok) in [
        (b"\x1b\x05\x1b\"C\x91\x92".as_slice(), true),
        (b"\x1b\x07\x1b\"C\x9b?1h", true),
        (b"\x1b\x07\x1b\"@\x9b?1h", true),
        (b"\x1b\x07\x1b\"A\x9b?1h", false),
        (b"\x1b\x07\x1b\"H\x9b?1h", false),
        (b"\x1b\x07\x1b\"C\x9b?1/", false),
        (b"\x1b\x07\x1b\"C\x9b?1[", false),
    ] {
        assert!(GeneralString.decode_exact::<4>(wire, limits).is_err());
        let value = private.decode_exact::<4>(wire, limits);
        assert_eq!(value.is_ok(), ok);
        if let Ok(value) = value {
            let mut out = std::vec![0;wire.len()];
            value
                .plan::<4>(limits)
                .unwrap()
                .write_exact(&mut out)
                .unwrap();
            assert_eq!(out, wire);
        }
    }
}
