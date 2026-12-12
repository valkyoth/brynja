//! External command fixtures; expected assignments come from the registrations.
extern crate std;

use super::{DerLimits, registered_inventory::check_wire};
use brynja_encoding_der::BasicType::*;

const RESET: &[u8] = b"\x1b!K\x1f@@";

pub(super) fn check(limits: DerLimits) {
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
            ] {
                macro_case(&[prefix.as_slice(), suffix].concat(), limits, ok);
            }
        }
    }
}

fn macro_case(body: &[u8], limits: DerLimits, ok: bool) {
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
            body,
            limits,
            "T.101 definition",
            ok && kind == GeneralString,
        );
    }
}
