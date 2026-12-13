//! DER designation, immediate-use and invocation policy (X.690 §11.4).
//! The foundation knows the charts and operand syntax, not the DER rules.

use super::{Asn1Error, BasicError, BasicType, VideotexReentry, VideotexStringProfile};
use brynja_encoding_asn1::__codec::{
    Adjacent, G0, GeneralStringProfile, Pending, RegisteredError, RegisteredKind,
    controls::{self, GraphicItem, Graphics},
    g0_designation,
};
mod c0 {
    pub(super) use super::controls::Primary as Set;
}
mod g1;
mod invocation;
#[cfg(test)]
mod ir108;

const MALFORMED: RegisteredError = RegisteredError::InvalidCharacterString;

pub(super) fn error(error: RegisteredError) -> BasicError {
    match error {
        RegisteredError::InvalidCharacterString => {
            BasicError::Value(Asn1Error::InvalidCharacterString)
        }
        RegisteredError::MacroWorkLimit => BasicError::MacroWorkLimit,
        _ => BasicError::UnsupportedRepertoire,
    }
}

pub(super) fn ordinary(kind: BasicType, bytes: &[u8]) -> Result<(), BasicError> {
    let kind = match kind {
        BasicType::GeneralString => RegisteredKind::GeneralString,
        BasicType::GraphicString => RegisteredKind::GraphicString,
        BasicType::ObjectDescriptor => RegisteredKind::ObjectDescriptor,
        BasicType::TeletexString => RegisteredKind::TeletexString,
        BasicType::VideotexString => RegisteredKind::VideotexString,
        _ => return Err(error(MALFORMED)),
    };
    validate(kind, bytes, None).map_err(error)
}

pub(super) fn validate(
    kind: RegisteredKind,
    bytes: &[u8],
    profile: Option<GeneralStringProfile>,
) -> Result<(), RegisteredError> {
    if kind == RegisteredKind::VideotexString {
        // No tighter caller limit; videotex applies the same ceiling to both APIs.
        return videotex(bytes, VideotexStringProfile::new(usize::MAX));
    }
    controls::validate::<Registers>(kind, bytes, profile, None, Registers::initial)
}

pub(super) fn videotex(
    bytes: &[u8],
    profile: VideotexStringProfile<'_>,
) -> Result<(), RegisteredError> {
    let reentry = match profile.reentry {
        VideotexReentry::RequireReset => controls::VideotexReentry::RequireReset,
        VideotexReentry::Retain => controls::VideotexReentry::Retain,
        VideotexReentry::Fresh => controls::VideotexReentry::Fresh,
    };
    let options = controls::VideotexStringProfile {
        definitions: profile.definitions,
        budget: profile.budget,
        reentry,
        presentation: profile.presentation,
    };
    controls::validate::<Registers>(
        RegisteredKind::VideotexString,
        bytes,
        None,
        Some(options),
        Registers::initial,
    )
}

#[derive(Clone, Copy)]
struct Registers(G0, g1::State);

impl Registers {
    fn initial(chart: G0) -> Self {
        Self(chart, g1::State::Empty)
    }
}
impl Graphics for Registers {
    const IMMEDIATE: bool = true;

    fn active(self, chart: G0) -> bool {
        self.1.left().is_none() && self.0 == chart
    }
    fn delete_is_graphic(self) -> bool {
        self.1.left().is_some()
    }
    fn rpc(self, bytes: &[u8]) -> Option<&[u8]> {
        controls::direct_character(bytes, |prefix, input| {
            direct_unit((self.0, self.1), prefix, input)
        })
    }

    fn step<'a>(
        &mut self,
        item: GraphicItem,
        bytes: &'a [u8],
    ) -> Result<(Pending, Adjacent, &'a [u8]), RegisteredError> {
        let GraphicItem {
            kind,
            primary,
            pending,
            previous,
            ..
        } = item;
        let (&first, tail) = bytes.split_first().ok_or(MALFORMED)?;
        if self.1.at(first).is_some() {
            return self.1.read(pending, previous, bytes);
        }
        match first {
            b' ' => Ok((pending.space()?, Adjacent::space(pending), tail)),
            0x21..=0x7e => {
                let (next, rest) = pending.consume(self.0, first, tail)?;
                Ok((next, previous.graphic(self.0, first, pending)?, rest))
            }
            0xa0..=0xff => Err(RegisteredError::UnsupportedRepertoire),
            _ => invocation::change(
                kind,
                primary,
                (&mut self.0, &mut self.1),
                pending,
                previous,
                bytes,
            ),
        }
    }
}

fn direct_unit(
    (g0, g1): (G0, g1::State),
    prefix: Pending,
    bytes: &[u8],
) -> Option<(Pending, &[u8])> {
    let (&byte, rest) = bytes.split_first()?;
    let next = match (g1.at(byte), byte) {
        (Some(set), _) if set.accepts_prefix(prefix, byte | 0x80) => {
            set.graphic(byte | 0x80).ok()?
        }
        (Some(_), _) => return None,
        (_, 0x20) if prefix != Pending::NONE => prefix.space().ok()?,
        (_, 0x21..=0x7e) => {
            let (next, tail) = prefix.consume(g0, byte, rest).ok()?;
            // A multibyte cell is one character. Do not treat multi-mark
            // clusters consumed in a single parser step as one operand.
            if g0.is_multibyte() || tail.len() == rest.len() {
                return Some((next, tail));
            }
            return None;
        }
        _ => return None,
    };
    Some((next, rest))
}

#[cfg(test)]
const INVALID: BasicError = BasicError::Value(Asn1Error::InvalidCharacterString);

// Keep all of the historical tests on the public DER entry points.
#[cfg(test)]
mod marks_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod videotex_tests;
