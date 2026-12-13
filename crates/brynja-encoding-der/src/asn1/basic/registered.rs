//! DER designation, immediate-use and invocation policy (X.690 §11.4).
//! The foundation knows the charts and operand syntax, not the DER rules.

use super::{Asn1Error, BasicError, BasicType, VideotexReentry, VideotexStringProfile};
use brynja_encoding_asn1::__codec::{
    Adjacent, G0, GeneralStringProfile, Pending, RegisteredError, RegisteredKind, accented,
    g0_designation, ir73, ir77, ir107,
};
mod c0;
mod c1;
mod definition;
mod g1;
mod invocation;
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
    walk(kind, bytes, profile, None)
}

pub(super) fn videotex(
    bytes: &[u8],
    mut profile: VideotexStringProfile<'_>,
) -> Result<(), RegisteredError> {
    if let Some(allowance) = profile.replay_allowance(bytes) {
        profile.budget = allowance;
        return with_session(bytes, profile);
    }
    walk(RegisteredKind::VideotexString, bytes, None, None)
}

// Reserve the fixed-size IR 108 dictionary only for strings that can use it.
#[inline(never)]
fn with_session<'a>(
    bytes: &'a [u8],
    profile: VideotexStringProfile<'a>,
) -> Result<(), RegisteredError> {
    let mut session = ir108::Session::new(profile);
    walk(
        RegisteredKind::VideotexString,
        bytes,
        None,
        Some(&mut session),
    )?;
    session.finish()
}

fn walk<'a>(
    kind: RegisteredKind,
    mut bytes: &'a [u8],
    profile: Option<GeneralStringProfile>,
    mut session: Option<&mut ir108::Session<'a>>,
) -> Result<(), RegisteredError> {
    use RegisteredKind::{
        GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString,
    };
    let (mut current, has_delete) = match kind {
        GraphicString | ObjectDescriptor => (G0::IR_6, false),
        GeneralString => (G0::IR_6, true),
        TeletexString | VideotexString => (G0::IR_102, true),
        _ => return Err(RegisteredError::UnsupportedRepertoire),
    };
    let mut pending = Pending::NONE;
    let mut primary = c0::Set::initial(kind, profile);
    use g1::State;
    let mut g1 = State::Empty;
    let mut supplementary = c1::Set::initial(kind);
    let mut area = c1::Area::OUTSIDE;
    let mut adjacent = Adjacent::OTHER;
    while let Some((&octet, rest)) = bytes.split_first() {
        let item = bytes;
        bytes = rest;
        let previous = adjacent;
        let plain = pending == Pending::NONE;
        adjacent = Adjacent::OTHER;
        let graphics = c1::GraphicContext::Ordinary(current, g1);
        if area.delimiter(
            (supplementary, primary),
            octet,
            rest,
            pending,
            graphics,
            previous,
        )? {
            continue;
        }
        if g1.at(octet).is_some() {
            (pending, adjacent, bytes) = g1.read(pending, previous, item)?;
            continue;
        }
        match octet {
            // SPACE is independent of G0: it can be underlined or turn a
            // pending diacritic into its separate graphic (T.61 §4.1.3.1).
            0x20 => {
                adjacent = Adjacent::space(pending);
                pending = pending.space()?;
            }
            b if primary.super_shift(b)
                || (matches!(b, 0x0e | 0x0f) && primary.locking_shifts()) =>
            {
                (pending, adjacent, bytes) = invocation::change(
                    kind,
                    primary,
                    (&mut current, &mut g1),
                    pending,
                    previous,
                    item,
                )?;
            }
            // ESC has its own parser below, even when no C0 set is designated.
            0x1f if primary.is_ir135() && plain => {
                let mut local = graphics;
                bytes = definition::read(item, supplementary, &mut local, &mut primary)?;
            }
            0x00..=0x1a | 0x1c..=0x1f => {
                bytes = primary.consume(octet, rest, pending, previous, graphics)?;
                if primary.is_backspace(octet) {
                    adjacent = c0::backspace(previous, primary, bytes)?;
                }
            }
            0x80..=0x9f if supplementary.definition_start(octet) && plain => {
                let mut local = graphics;
                bytes = definition::read(item, supplementary, &mut local, &mut primary)?;
                if let c1::GraphicContext::Ordinary(next, state) = local {
                    (current, g1) = (next, state);
                }
            }
            0x80..=0x9f => {
                bytes = supplementary.consume(octet, rest, pending, graphics, previous, primary)?
            }
            0x7f if has_delete && pending == Pending::NONE => (),
            0x1b => {
                let (&intermediate, rest) = rest.split_first().ok_or(MALFORMED)?;
                if intermediate == b'!' {
                    if kind != GeneralString || pending != Pending::NONE {
                        return Err(RegisteredError::UnsupportedRepertoire);
                    }
                    (primary, bytes) = primary.replace(rest, previous, graphics)?;
                    adjacent = previous;
                    continue;
                }
                if intermediate == b'%' {
                    if kind != VideotexString || pending != Pending::NONE {
                        return Err(RegisteredError::UnsupportedRepertoire);
                    }
                    // This is a whole coding system, not a G0 replacement.
                    // On standard return the outer G0, G1 and C1 stay intact.
                    bytes = session
                        .as_deref_mut()
                        .ok_or(RegisteredError::UnsupportedRepertoire)?
                        .segment(rest)?;
                    continue;
                }
                if let Some((next, tail)) = c1::Set::designation(intermediate, rest)? {
                    (supplementary, bytes) = supplementary.replace(next, tail, kind, pending)?;
                    // This designation selects the filing marker, not a new text operand.
                    if bytes.first().is_some_and(|&b| next.filing_operand(b)) {
                        adjacent = previous;
                    }
                    continue;
                }
                (pending, adjacent, bytes) = invocation::change(
                    kind,
                    primary,
                    (&mut current, &mut g1),
                    pending,
                    previous,
                    item,
                )?;
            }
            0x21..=0x7e => {
                let prefix = pending;
                (pending, bytes) = pending.consume(current, octet, rest)?;
                adjacent = previous.graphic(current, octet, prefix)?;
            }
            0x7f => return Err(MALFORMED),
            0xa0..=0xff => return Err(RegisteredError::UnsupportedRepertoire),
        }
    }
    if pending == Pending::NONE && area.may_finish(adjacent) {
        Ok(())
    } else {
        Err(MALFORMED)
    }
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
