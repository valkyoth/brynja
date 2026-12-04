//! Reviewed ISO 2022 graphics and initial controls, X.680 Table 8 / §48 and X.690 Table 3 / §11.4.

use super::{Asn1Error, BasicError, BasicType};

#[cfg(test)]
mod tests;

const INVALID: BasicError = BasicError::Value(Asn1Error::InvalidCharacterString);

#[derive(Clone, Copy, Eq, PartialEq)]
enum G0 {
    Ir6,
    Ir102,
    Ir103,
}

fn graphic(set: G0, octet: u8) -> Result<(), BasicError> {
    match (set, octet) {
        // T.61 Fig. 2 note 4 gives receive aliases; this symmetric profile
        // accepts the supplementary sending forms, not the primary aliases.
        (G0::Ir102, 0x23 | 0x24) => Err(BasicError::UnsupportedRepertoire),
        (G0::Ir102, 0x5c | 0x5e | 0x60 | 0x7b | 0x7d | 0x7e) => Err(INVALID),
        // IR 103 sheets 3.342–345. Nonspacing marks need a following
        // character under their own rules; do not admit them as singletons.
        (G0::Ir103, 0x21..=0x28 | 0x2b | 0x30..=0x38 | 0x3b..=0x3f | 0x60..=0x64 | 0x66..=0x7e) => {
            Ok(())
        }
        (G0::Ir103, 0x41..=0x48 | 0x4a..=0x4f) => Err(BasicError::UnsupportedRepertoire),
        (G0::Ir103, _) => Err(INVALID),
        (_, 0x21..=0x7e) => Ok(()),
        _ => Err(INVALID),
    }
}

pub(super) fn validate(kind: BasicType, mut bytes: &[u8]) -> Result<(), BasicError> {
    use BasicType::{
        GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString,
    };
    let (mut current, has_delete, admits_ir6) = match kind {
        GraphicString | ObjectDescriptor => (G0::Ir6, false, true),
        GeneralString => (G0::Ir6, true, true),
        TeletexString => (G0::Ir102, true, true),
        VideotexString => (G0::Ir102, true, false),
        _ => return Err(INVALID),
    };
    while let Some((&octet, rest)) = bytes.split_first() {
        bytes = rest;
        match octet {
            0x20 => (),
            // These controls do not change ISO 2022 designation or invocation.
            0x08..=0x0d if matches!(kind, GeneralString | VideotexString) => (),
            0x08 | 0x0a | 0x0c | 0x0d | 0x1a | 0x8b | 0x8c if kind == TeletexString => (),
            0x7f if has_delete => (),
            0x1b => {
                let (&intermediate, rest) = rest.split_first().ok_or(INVALID)?;
                if intermediate != b'(' {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                let (&final_byte, rest) = rest.split_first().ok_or(INVALID)?;
                let next = match final_byte {
                    b'B' if admits_ir6 => G0::Ir6,
                    b'B' => return Err(INVALID),
                    b'u' => G0::Ir102,
                    b'v' if kind != VideotexString => G0::Ir103,
                    b'v' => return Err(INVALID),
                    _ => return Err(BasicError::UnsupportedRepertoire),
                };
                // G0 is already invoked in GL. Designate only for an actual
                // graphic in the new set. SPACE and DELETE need no designation.
                if current == next {
                    return Err(INVALID);
                }
                let (&first, remaining) = rest.split_first().ok_or(INVALID)?;
                graphic(next, first)?;
                current = next;
                bytes = remaining;
            }
            0x21..=0x7e => graphic(current, octet)?,
            0x7f => return Err(INVALID),
            // Unreviewed controls, invocation mechanisms and high-half graphics.
            _ => return Err(BasicError::UnsupportedRepertoire),
        }
    }
    Ok(())
}
