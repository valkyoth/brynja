//! Supplementary controls: the same octet can mean different things in each set.

use super::{
    Adjacent, G0, MALFORMED as INVALID, Pending, RegisteredError, RegisteredKind, g1, ir73, ir77,
    ir107,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Set {
    Absent,
    Ir40,
    Ir56,
    Ir67,
    Ir73,
    Ir77,
    Ir107,
    Ir124,
    Ir133,
    Ir136,
}

mod areas;
pub(super) use areas::Area;

#[derive(Clone, Copy)]
pub(super) enum GraphicContext {
    Ordinary(G0, g1::State),
    AfterReset(super::ir108::Registers),
}

impl GraphicContext {
    // Look up the active chart, not a designation shadowed by a lock.
    pub(super) fn invokes_registered_g0(self, chart: G0) -> bool {
        match self {
            Self::Ordinary(g0, g1) => g1.left().is_none() && g0 == chart,
            Self::AfterReset(registers) => registers.invokes_registered_g0(chart),
        }
    }

    fn rpc_operand(self, bytes: &[u8]) -> Option<&[u8]> {
        match self {
            Self::Ordinary(g0, g1) => {
                direct_character(bytes, |prefix, input| direct_unit((g0, g1), prefix, input))
            }
            Self::AfterReset(registers) => registers.rpc_operand(bytes),
        }
    }

    fn starts(self, primary: super::c0::Set, octet: u8, rest: &[u8]) -> bool {
        let reset = matches!(self, Self::AfterReset(_));
        match octet {
            0x20..=0x7e | 0xa0..=0xff => true,
            0x7f => match self {
                Self::Ordinary(_, g1) => g1.left().is_some(),
                Self::AfterReset(registers) => registers.graphic_at_delete(),
            },
            0x1b => {
                matches!(rest, [b'(' | b'-' | b'$' | b'~', ..])
                    || rest.starts_with(b"&@\x1b$B")
                    || (reset && matches!(rest, [b'n' | b'o' | b'|' | b'}', ..]))
            }
            byte if reset && primary.single_shift(byte).is_some() => true,
            byte if !reset && primary.super_shift(byte) => true,
            0x0e => primary.locking_shifts(),
            0x0f => primary.locking_shifts() && matches!(rest, [0x20..=0x7e, ..]),
            _ => false,
        }
    }
}

// The same non-definition C1 grammar applies at top level and in a macro.
// RPC validates the following graphic but leaves it to the caller's text
// decoder. A selector/count is never interpreted as an independent graphic.
fn ir133_item(code: u8, rest: &[u8], graphics: GraphicContext) -> Result<&[u8], RegisteredError> {
    match (code, rest) {
        (0x80..=0x8a | 0x8e..=0x8f | 0x99..=0x9a | 0x9e..=0x9f, _) => Ok(rest),
        (0x8b, [0x41 | 0x44 | 0x45, tail @ ..])
        | (0x90, [0x48..=0x5f, tail @ ..])
        | (0x91, [0x40..=0x47 | 0x4f, tail @ ..])
        | (0x92, [0x40 | 0x4f, tail @ ..]) => Ok(tail),
        (0x98, [0x40..=0x7f, tail @ ..]) if graphics.rpc_operand(tail).is_some() => Ok(tail),
        _ => Err(RegisteredError::UnsupportedRepertoire),
    }
}

// IR 133 sheet 4.92: one transmitted G-set character, or a non-spacing
// character and its following base. No scan across controls/designations.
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

// In text, a complete reviewed cluster may require several steps. A repeat
// has exactly one graphic operand, optionally introduced by a single mark.
// Both callers consume at least one byte per successful step and never shift.
pub(super) fn direct_character<'a>(
    bytes: &'a [u8],
    mut step: impl FnMut(Pending, &'a [u8]) -> Option<(Pending, &'a [u8])>,
) -> Option<&'a [u8]> {
    let (mut pending, mut tail) = step(Pending::NONE, bytes)?;
    while pending != Pending::NONE {
        (pending, tail) = step(pending, tail)?;
        if pending != Pending::NONE {
            return None;
        }
    }
    Some(tail)
}

impl Set {
    pub(super) fn definition_start(self, byte: u8) -> bool {
        matches!(
            (self, byte),
            (Self::Ir133, 0x95) | (Self::Ir136, 0x80..=0x84)
        )
    }

    pub(super) fn c1_shift(self, byte: u8) -> bool {
        matches!(self, Self::Ir40 | Self::Ir77) && matches!(byte, 0x8e | 0x8f)
    }

    pub(super) fn filing_operand(self, byte: u8) -> bool {
        matches!(
            (self, byte),
            (Self::Ir67 | Self::Ir124, 0x87 | 0x9e) | (Self::Ir40, 0x87 | 0x8d)
        )
    }

    pub(super) fn initial(kind: RegisteredKind) -> Self {
        match kind {
            RegisteredKind::VideotexString => Self::Ir73,
            RegisteredKind::TeletexString => Self::Ir107,
            _ => Self::Absent,
        }
    }

    pub(super) fn consume(
        self,
        first: u8,
        rest: &[u8],
        pending: Pending,
        graphics: GraphicContext,
        previous: Adjacent,
        primary: super::c0::Set,
    ) -> Result<&[u8], RegisteredError> {
        match (self, first) {
            (Self::Ir73, _) if pending == Pending::NONE => ir73::consume(first, rest),
            (Self::Ir107, 0x8b | 0x8c) => {
                pending.control()?;
                Ok(rest)
            }
            (Self::Ir107, 0x9b) if pending == Pending::NONE => ir107::sequence(rest),
            (Self::Ir56 | Self::Ir77, 0x9b) if pending == Pending::NONE => {
                ir77::sequence(rest, previous, primary.private_iso6429())
            }
            (Self::Ir77, 0x91 | 0x92) if pending == Pending::NONE && primary.private_iso6429() => {
                Ok(rest)
            }
            (Self::Ir77, 0x90 | 0x9d..=0x9f) if pending == Pending::NONE => {
                ir77::command_string(rest)
            }
            // CCH has a defined graphic operand, including SPACE. Validate
            // the predecessor but preserve both it and CCH in the DER value.
            (Self::Ir77, 0x94) if pending == Pending::NONE && previous.is_graphic() => Ok(rest),
            (Self::Ir133, _) if pending == Pending::NONE => ir133_item(first, rest, graphics),
            (Self::Ir136, _) if pending == Pending::NONE => {
                super::ir108::registered_control(first, rest, previous)
            }
            // Standalone presentation controls. Do not consume a parameter,
            // execute a display command or reinterpret a shifted graphic set.
            (Self::Ir40, 0x8a..=0x8c)
            | (Self::Ir56, 0x80..=0x9a | 0x9c..=0x9f)
            | (Self::Ir77, 0x84..=0x85 | 0x88..=0x8d | 0x93 | 0x95)
            | (Self::Ir124, 0x8b..=0x8c)
                if pending == Pending::NONE =>
            {
                Ok(rest)
            }
            _ => Err(RegisteredError::UnsupportedRepertoire),
        }
    }

    pub(super) fn designation(
        intermediate: u8,
        bytes: &[u8],
    ) -> Result<Option<(Self, &[u8])>, RegisteredError> {
        if intermediate == b'&' {
            // Revision identifier shared with graphic revisions. Consume only
            // the complete ISO-IR 124 prefix; leave other escapes to G0.
            return Ok(bytes
                .strip_prefix(b"@\x1b\"B")
                .map(|tail| (Self::Ir124, tail)));
        }
        if intermediate != b'"' {
            return Ok(None);
        }
        let (&selector, rest) = bytes.split_first().ok_or(INVALID)?;
        let next = match selector {
            b'@' => Self::Ir56,
            b'A' => Self::Ir73,
            b'B' => Self::Ir67,
            b'C' => Self::Ir77,
            b'D' => Self::Ir133,
            b'E' => Self::Ir40,
            b'F' => Self::Ir136,
            b'H' => Self::Ir107,
            _ => return Err(RegisteredError::UnsupportedRepertoire),
        };
        Ok(Some((next, rest)))
    }

    pub(super) fn replace(
        self,
        next: Self,
        rest: &[u8],
        kind: RegisteredKind,
        pending: Pending,
    ) -> Result<(Self, &[u8]), RegisteredError> {
        if kind != RegisteredKind::GeneralString || self == next {
            return Err(INVALID);
        }
        if pending != Pending::NONE {
            return Err(RegisteredError::UnsupportedRepertoire);
        }
        // ECMA-35 §8.5.2: no separate invocation after C1 designation.
        // Require immediate C1 use, but let the main loop handle that byte
        // exactly once (including a span opener). Designation is not a graphic.
        match rest.first() {
            Some(0x80..=0x9f) => Ok((next, rest)),
            Some(_) => Err(RegisteredError::UnsupportedRepertoire),
            None => Err(INVALID),
        }
    }
}
