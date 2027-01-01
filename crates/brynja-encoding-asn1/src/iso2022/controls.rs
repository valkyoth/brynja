//! ISO 2022 control syntax. Only the calling codec chooses graphic
//! designation, shifts and whether a designation requires immediate use.
use super::{
    Adjacent, G0, GeneralStringProfile, Pending, RegisteredError, RegisteredKind, accented,
    g0_designation, ir73, ir77, ir107,
};

mod c0;
mod c1;
mod definition;
mod ir108;
mod jis;
mod g1 {
    pub(super) use super::super::{G1, g1_chart as chart};
}
pub use c0::{Set as Primary, SingleShift};
pub use c1::direct_character;
const MALFORMED: RegisteredError = RegisteredError::InvalidCharacterString;

/// Context for a graphic, designation or shift step.
#[derive(Clone, Copy)]
pub struct GraphicItem {
    /// Caller-selected repertoire.
    pub kind: RegisteredKind,
    /// Currently active primary control set.
    pub primary: Primary,
    /// The current C1 set designates this octet as a shift.
    pub c1_shift: bool,
    /// Unfinished mark sequence.
    pub pending: Pending,
    /// Adjacency of the previous graphic.
    pub previous: Adjacent,
}

/// Codec-specific graphic state. This is an implementation bridge, not
/// an extensible validator for application inputs.
pub trait Graphics: Copy {
    /// Require immediate use of a fresh control set.
    const IMMEDIATE: bool;
    /// Resolve a standalone C1 representation at an item boundary.
    /// A codec with only CR controls needs no mapping.
    fn control<'a>(
        &mut self,
        _kind: RegisteredKind,
        octet: u8,
        rest: &'a [u8],
    ) -> Result<(u8, &'a [u8]), RegisteredError> {
        Ok((octet, rest))
    }
    /// Currently invoked 94-position set in GL.
    fn active(self, chart: G0) -> bool;
    /// Whether GL currently covers position 7/15.
    fn delete_is_graphic(self) -> bool;
    /// Validate one directly invoked IR 133 repeat operand.
    fn rpc(self, bytes: &[u8]) -> Option<&[u8]>;
    /// Consume at least one byte, preserving partial graphic state.
    fn step<'a>(
        &mut self,
        item: GraphicItem,
        bytes: &'a [u8],
    ) -> Result<(Pending, Adjacent, &'a [u8]), RegisteredError>;
}

/// IR 108 state on a new entry into the coding system.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VideotexReentry {
    /// Require reset for a changed state.
    RequireReset,
    /// Always begin fresh.
    Fresh,
    /// Retain the session within this value.
    Retain,
}

/// IR 108 agreement supplied by the codec. The driver caps replay independently.
#[derive(Clone, Copy)]
pub struct VideotexStringProfile<'a> {
    /// Initial dictionary.
    pub definitions: &'a [u8],
    /// Maximum extra octets.
    pub budget: usize,
    /// Session re-entry policy.
    pub reentry: VideotexReentry,
    /// Enable X3.110 presentation syntax.
    pub presentation: bool,
}

/// Validate a complete logical string. No wire boundary or state carries over
/// between calls. A dictionary cannot select the character-string type.
pub fn validate<G: Graphics>(
    kind: RegisteredKind,
    bytes: &[u8],
    profile: Option<GeneralStringProfile>,
    videotex: Option<VideotexStringProfile<'_>>,
    initial: impl FnOnce(G0) -> G,
) -> Result<(), RegisteredError> {
    let state = initial(match kind {
        RegisteredKind::TeletexString | RegisteredKind::VideotexString => G0::IR_102,
        _ => G0::IR_6,
    });
    if kind == RegisteredKind::VideotexString {
        let mut options = videotex.ok_or(RegisteredError::UnsupportedRepertoire)?;
        if let Some(allowance) = super::replay_allowance(bytes, options.definitions, options.budget)
        {
            options.budget = allowance;
            return with_session(bytes, options, state);
        }
    }
    walk(kind, bytes, profile, None, state)
}

// Reserve the fixed-size IR 108 dictionary only for strings that can use it.
#[inline(never)]
fn with_session<'a, G: Graphics>(
    bytes: &'a [u8],
    profile: VideotexStringProfile<'a>,
    state: G,
) -> Result<(), RegisteredError> {
    let mut session = ir108::Session::new(profile);
    walk::<G>(
        RegisteredKind::VideotexString,
        bytes,
        None,
        Some(&mut session),
        state,
    )?;
    session.finish()
}

fn walk<'a, G: Graphics>(
    kind: RegisteredKind,
    mut bytes: &'a [u8],
    profile: Option<GeneralStringProfile>,
    mut session: Option<&mut ir108::Session<'a>>,
    mut state: G,
) -> Result<(), RegisteredError> {
    use RegisteredKind::{GeneralString, GraphicString, ObjectDescriptor, VideotexString};
    let has_delete = !matches!(kind, GraphicString | ObjectDescriptor);
    let mut pending = Pending::NONE;
    let mut primary = c0::Set::initial(kind, profile);
    let mut japanese = jis::State::BASIC;
    let mut supplementary = c1::Set::initial(kind);
    let mut area = c1::Area::OUTSIDE;
    let mut adjacent = Adjacent::OTHER;
    while let Some((&octet, rest)) = bytes.split_first() {
        let item = bytes;
        let (octet, rest) = state.control(kind, octet, rest)?;
        if rest.len() >= item.len() {
            return Err(MALFORMED);
        }
        bytes = rest;
        let previous = adjacent;
        let plain = pending == Pending::NONE;
        adjacent = Adjacent::OTHER;
        let graphics = c1::GraphicContext::Ordinary(state);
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
        let c1_shift = supplementary.c1_shift(octet);
        let shift = primary.super_shift(octet)
            || (matches!(octet, 0x0e | 0x0f) && primary.locking_shifts())
            || (!G::IMMEDIATE && (primary.single_shift(octet).is_some() || c1_shift));
        match octet {
            0x1f if primary.is_ir135() && plain => {
                let mut local = graphics;
                bytes =
                    definition::read(item, supplementary, &mut local, &mut primary, &mut japanese)?;
                continue;
            }
            0x00..=0x1a | 0x1c..=0x1f if !shift => {
                bytes = primary.consume(octet, rest, pending, previous, graphics, &mut japanese)?;
                if primary.is_backspace(octet) {
                    adjacent = c0::backspace(previous, primary, bytes)?;
                }
                continue;
            }
            0x80..=0x9f if supplementary.definition_start(octet) && plain => {
                let mut local = graphics;
                bytes =
                    definition::read(item, supplementary, &mut local, &mut primary, &mut japanese)?;
                if let c1::GraphicContext::Ordinary(next) = local {
                    state = next;
                }
                continue;
            }
            0x80..=0x9f if !shift => {
                bytes = supplementary.consume(octet, rest, pending, graphics, previous, primary)?;
                continue;
            }
            0x7f if !state.delete_is_graphic() => {
                if !has_delete || !plain {
                    return Err(MALFORMED);
                }
                continue;
            }
            0x1b => {
                let (&intermediate, rest) = rest.split_first().ok_or(MALFORMED)?;
                if intermediate == b'!' {
                    if !plain || (G::IMMEDIATE && kind != GeneralString) {
                        return Err(RegisteredError::UnsupportedRepertoire);
                    }
                    (primary, bytes) = if G::IMMEDIATE {
                        primary.replace(rest, previous)?
                    } else {
                        primary.select(rest, kind)?
                    };
                    adjacent = previous;
                    continue;
                }
                if intermediate == b'%' {
                    if kind != VideotexString || !plain {
                        return Err(RegisteredError::UnsupportedRepertoire);
                    }
                    bytes = session
                        .as_deref_mut()
                        .ok_or(RegisteredError::UnsupportedRepertoire)?
                        .segment(rest)?;
                    continue;
                }
                if let Some((next, tail)) = c1::Set::designation(intermediate, rest)? {
                    (supplementary, bytes) = if G::IMMEDIATE {
                        supplementary.replace(next, tail, kind, pending)?
                    } else {
                        (next.select(kind, pending)?, tail)
                    };
                    if !G::IMMEDIATE || bytes.first().is_some_and(|&b| next.filing_operand(b)) {
                        adjacent = previous;
                    }
                    continue;
                }
            }
            _ => {}
        }
        let context = GraphicItem {
            kind,
            primary,
            c1_shift,
            previous,
            pending,
        };
        (pending, adjacent, bytes) = state.step(context, item)?;
        if bytes.len() >= item.len() {
            return Err(MALFORMED);
        }
    }
    if pending == Pending::NONE && area.may_finish(adjacent) {
        Ok(())
    } else {
        Err(MALFORMED)
    }
}
