//! Reviewed ISO 2022 G0 subset, X.680 Table 8 / §48 and X.690 Table 3 / §11.4.

use super::{Asn1Error, BasicError, BasicType};

#[cfg(test)]
mod tests;

const INVALID: BasicError = BasicError::Value(Asn1Error::InvalidCharacterString);

#[derive(Clone, Copy, Eq, PartialEq)]
enum G0 {
    Ir6,
    Ir102,
}

fn graphic(set: G0, octet: u8) -> Result<(), BasicError> {
    match (set, octet) {
        // ISO-IR 102 sheet 3.339 refers these two positions to T.61.
        // Do not infer the conditions for their use from an ASCII mapping.
        (G0::Ir102, 0x23 | 0x24) => Err(BasicError::UnsupportedRepertoire),
        (G0::Ir102, 0x5c | 0x5e | 0x60 | 0x7b | 0x7d | 0x7e) => Err(INVALID),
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
