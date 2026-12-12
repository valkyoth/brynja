//! Supplementary controls: the same octet can mean different things in each set.

use super::{Adjacent, BasicError, BasicType, G0, INVALID, Pending, g1, ir73, ir77, ir107};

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

// An explicit begin/end pair encloses characters, not opaque bytes. Keep
// the outer decoder's live G0/G1 and pending-mark state; no nested parser.
pub(super) enum Area {
    Outside,
    AfterJoin,
    Inside {
        end: u8,
        nonempty: bool,
        cyclic: bool,
    },
}

#[derive(Clone, Copy)]
pub(super) enum GraphicContext {
    Ordinary(G0, g1::State),
    AfterReset(super::ir108::Registers),
}

impl GraphicContext {
    // Validate a definition against a private copy. Only a presented
    // definition changes the registers used after END or at a chained name.
    pub(super) fn definition<'a>(
        &mut self,
        command: u8,
        rest: &'a [u8],
        primary: super::c0::Set,
    ) -> Result<&'a [u8], BasicError> {
        let mut local = *self;
        let (end, present) = if command == 0x95 {
            (
                photo_definition(rest, &mut local, primary)?,
                rest.first() == Some(&0x41),
            )
        } else {
            (
                definition(command, rest, &mut local, primary)?,
                !matches!(command, 0x80 | 0x82),
            )
        };
        if present {
            *self = local;
        }
        Ok(end)
    }

    fn change<'a>(
        &mut self,
        bytes: &'a [u8],
        primary: super::c0::Set,
    ) -> Result<(Adjacent, &'a [u8]), BasicError> {
        match self {
            Self::Ordinary(g0, g1) => {
                let (mut pending, adjacent, mut rest) = super::invocation::change(
                    BasicType::GeneralString,
                    primary,
                    (g0, g1),
                    Pending::None,
                    Adjacent::Other,
                    bytes,
                )?;
                if pending == Pending::None {
                    return adjacent
                        .is_graphic()
                        .then_some((adjacent, rest))
                        .ok_or(INVALID);
                }
                // A mark cannot borrow a base from outside its definition.
                while pending != Pending::None {
                    (pending, rest) =
                        direct_unit((*g0, *g1), pending, rest, true).ok_or(INVALID)?;
                }
                Ok((Adjacent::Graphic, rest))
            }
            Self::AfterReset(registers) => registers.macro_graphic_change(bytes, primary),
        }
    }

    fn character(self, bytes: &[u8], text: bool) -> Option<&[u8]> {
        match self {
            Self::Ordinary(_, g1)
                if text && bytes.first() == Some(&b' ') && !matches!(g1, g1::State::Left(_)) =>
            {
                bytes.get(1..)
            }
            Self::Ordinary(g0, g1) => direct_character(bytes, text, |prefix, input| {
                direct_unit((g0, g1), prefix, input, text)
            }),
            Self::AfterReset(registers) => registers.character(bytes, text),
        }
    }

    fn starts(self, primary: super::c0::Set, octet: u8, rest: &[u8]) -> bool {
        let reset = matches!(self, Self::AfterReset(_));
        match octet {
            0x20..=0x7e | 0xa0..=0xff => true,
            0x7f => match self {
                Self::Ordinary(_, g1) => matches!(g1, g1::State::Left(_)),
                Self::AfterReset(registers) => registers.graphic_at_delete(),
            },
            0x1b => {
                matches!(rest, [b'(' | b'-' | b'$', ..])
                    || rest.starts_with(b"&@\x1b$B")
                    || (reset && matches!(rest, [b'n' | b'o' | b'|' | b'}' | b'~', ..]))
            }
            byte if reset && primary.single_shift(byte).is_some() => true,
            0x0e => primary.locking_shifts(),
            0x0f => primary.locking_shifts() && matches!(rest, [0x20..=0x7e, ..]),
            _ => false,
        }
    }
}

impl Area {
    pub(super) fn may_finish(&self, last: Adjacent) -> bool {
        match self {
            Self::Outside => true,
            Self::AfterJoin => last.is_graphic(),
            Self::Inside {
                cyclic, nonempty, ..
            } => *cyclic && *nonempty && last.is_graphic(),
        }
    }

    // True consumes a delimiter. False delegates the ordinary byte to the
    // decoder, which still checks the repertoire and the whole character.
    pub(super) fn delimiter(
        &mut self,
        (set, primary): (Set, super::c0::Set),
        octet: u8,
        rest: &[u8],
        pending: Pending,
        invocation: GraphicContext,
        previous: Adjacent,
    ) -> Result<bool, BasicError> {
        if matches!(self, Self::AfterJoin) && pending == Pending::None && previous.is_graphic() {
            *self = Self::Outside;
        }
        if !matches!(self, Self::Outside) {
            if let Self::Inside { end, nonempty, .. } = self
                && octet == *end
            {
                if !*nonempty || pending != Pending::None {
                    return Err(INVALID);
                }
                *self = Self::Outside;
                return Ok(true);
            }
            // These designations and shifts require an actual first graphic
            // in the outer decoder. Never count DELETE after LS0 as one.
            if !invocation.starts(primary, octet, rest) {
                return Err(INVALID);
            }
            if let Self::Inside { nonempty, .. } = self {
                *nonempty = true;
            }
            return Ok(false);
        }
        if set.filing_operand(octet) && octet == 0x87 {
            // CUS joins two strings for filing. Require its next character
            // to complete in the live graphic decoder, not just look graphic.
            if pending != Pending::None || !previous.is_graphic() {
                return Err(INVALID);
            }
            *self = Self::AfterJoin;
            return Ok(true);
        }
        let end = match (set, octet) {
            _ if primary.starts_instruction(octet) => 0x0b, // NATS typesetting instruction
            (Set::Ir40 | Set::Ir67 | Set::Ir124, 0x88) => 0x89, // non-sorting
            (Set::Ir40 | Set::Ir67 | Set::Ir124, 0x91) => 0x92, // annotation
            (Set::Ir40, 0x93) => 0x94,                      // item specification
            (Set::Ir67 | Set::Ir124, 0x95) => 0x96,         // sorting interpolation
            (Set::Ir67 | Set::Ir124, 0x97) => 0x98,         // secondary sorting
            (Set::Ir40 | Set::Ir67 | Set::Ir124, 0x9c) => 0x9d, // keyword
            (Set::Ir40 | Set::Ir67 | Set::Ir124, 0x9e) => 0x9f, // permutation
            (Set::Ir77, 0x86) => 0x87,                      // selected area
            (Set::Ir77, 0x96) => 0x97,                      // protected area
            _ => return Ok(false),
        };
        if pending != Pending::None {
            return Err(BasicError::UnsupportedRepertoire);
        }
        *self = Self::Inside {
            end,
            nonempty: false,
            // IR 67/124 allow PSB without PSE. In this profile the second
            // part must then run to the end of the DER value.
            cyclic: set.filing_operand(octet) && octet == 0x9e && previous.is_graphic(),
        };
        Ok(true)
    }
}

// The same non-definition C1 grammar applies at top level and in a macro.
// RPC validates the following graphic but leaves it to the caller's text
// decoder. A selector/count is never interpreted as an independent graphic.
fn ir133_item(code: u8, rest: &[u8], graphics: GraphicContext) -> Result<&[u8], BasicError> {
    match (code, rest) {
        (0x80..=0x8a | 0x8e..=0x8f | 0x99..=0x9a | 0x9e..=0x9f, _) => Ok(rest),
        (0x8b, [0x41 | 0x44 | 0x45, tail @ ..])
        | (0x90, [0x48..=0x5f, tail @ ..])
        | (0x91, [0x40..=0x47 | 0x4f, tail @ ..])
        | (0x92, [0x40 | 0x4f, tail @ ..]) => Ok(tail),
        (0x98, [0x40..=0x7f, tail @ ..]) if graphics.character(tail, false).is_some() => Ok(tail),
        _ => Err(BasicError::UnsupportedRepertoire),
    }
}

// Annex B §B.3.2.9: a following definition terminates, rather than nests.
// Leave its selector and name for the main loop. Admitted presentation
// commands and graphic-set changes are parsed without invoking the macro.
fn photo_definition<'a>(
    rest: &'a [u8],
    graphics: &mut GraphicContext,
    primary: super::c0::Set,
) -> Result<&'a [u8], BasicError> {
    let [0x40..=0x42, 0x20..=0x7f, payload @ ..] = rest else {
        return Err(BasicError::UnsupportedRepertoire);
    };
    let mut body = payload;
    loop {
        body = match body {
            [0x95, 0x4f, tail @ ..] => return Ok(tail),
            [0x95, 0x40..=0x42, ..] => return Ok(body),
            [code @ 0x80..=0x9f, tail @ ..] => ir133_item(*code, tail, *graphics)?,
            [0x00..=0x1f, ..] => graphics.change(body, primary)?.1,
            _ => graphics
                .character(body, true)
                .ok_or(BasicError::UnsupportedRepertoire)?,
        };
    }
}

fn ir136_item(code: u8, rest: &[u8], previous: Adjacent) -> Result<&[u8], BasicError> {
    match (code, rest) {
        (0x88..=0x90 | 0x95..=0x9f, _) => Ok(rest),
        (0x86, [0x40..=0x7f, tail @ ..]) if matches!(previous, Adjacent::Ir136Spacing) => Ok(tail),
        (0x87, _) if matches!(previous, Adjacent::Ir136Spacing) => Ok(rest),
        _ => Err(BasicError::UnsupportedRepertoire),
    }
}

fn definition<'a>(
    command: u8,
    rest: &'a [u8],
    graphics: &mut GraphicContext,
    primary: super::c0::Set,
) -> Result<&'a [u8], BasicError> {
    let mut body = match (command, rest) {
        (0x80..=0x83, [0x20..=0x7f, tail @ ..]) | (0x84, [0x41..=0x44, tail @ ..]) => tail,
        _ => return Err(BasicError::UnsupportedRepertoire),
    };
    let mut previous = Adjacent::Other;
    loop {
        match body {
            [0x85, tail @ ..] => return Ok(tail),
            // Only a consecutive DEFD advances the slot without a name.
            [0x83, next @ ..] if command == 0x83 => body = next,
            delimiter @ [0x80..=0x84, ..] => return Ok(delimiter),
            [code @ 0x80..=0x9f, tail @ ..] => body = ir136_item(*code, tail, previous)?,
            [0x00..=0x1f, ..] => {
                (previous, body) = graphics.change(body, primary)?;
                continue;
            }
            [byte, tail @ ..] => {
                let GraphicContext::Ordinary(g0, g1) = *graphics else {
                    // Post-reset IR 136 bodies have their own picture/domain state machine.
                    return Err(BasicError::UnsupportedRepertoire);
                };
                body = graphics
                    .character(body, true)
                    .ok_or(BasicError::UnsupportedRepertoire)?;
                previous = match (g1, byte) {
                    _ if body.len() != tail.len() => Adjacent::Graphic,
                    (g1::State::Left(_), 0x20..=0x7f) | (g1::State::Right(_), 0xa0..=0xff) => {
                        g1.adjacency()
                    }
                    (_, 0x20) => Adjacent::space(Pending::None),
                    _ => Adjacent::Other.graphic(g0, *byte, true)?,
                };
                continue;
            }
            [] => return Err(BasicError::UnsupportedRepertoire),
        }
        previous = Adjacent::Other;
    }
}

// IR 133 sheet 4.92: one transmitted G-set character, or a non-spacing
// character and its following base. No scan across controls/designations.
fn direct_unit(
    (g0, g1): (G0, g1::State),
    prefix: Pending,
    bytes: &[u8],
    text: bool,
) -> Option<(Pending, &[u8])> {
    let (&byte, rest) = bytes.split_first()?;
    let next = match (g1, byte) {
        (g1::State::Left(set), 0x20..=0x7f) if set.accepts_prefix(prefix, byte | 0x80) => {
            set.left_graphic(byte).ok()?
        }
        (g1::State::Left(_), 0x20..=0x7f) => return None,
        (g1::State::Right(set), 0xa0..=0xff) if set.accepts_prefix(prefix, byte) => {
            set.graphic(byte).ok()?
        }
        (_, 0x20) if prefix != Pending::None => prefix.space().ok()?,
        (_, 0x21..=0x7e) => {
            let (next, tail) = prefix.consume(g0, byte, rest).ok()?;
            // A multibyte cell is one character. Do not treat multi-mark
            // clusters consumed in a single parser step as one operand.
            if text || matches!(g0, G0::Multibyte(_)) || tail.len() == rest.len() {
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
    text: bool,
    mut step: impl FnMut(Pending, &'a [u8]) -> Option<(Pending, &'a [u8])>,
) -> Option<&'a [u8]> {
    let (mut pending, mut tail) = step(Pending::None, bytes)?;
    while pending != Pending::None {
        (pending, tail) = step(pending, tail)?;
        if !text && pending != Pending::None {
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

    pub(super) fn filing_operand(self, byte: u8) -> bool {
        matches!(self, Self::Ir67 | Self::Ir124) && matches!(byte, 0x87 | 0x9e)
    }

    pub(super) fn initial(kind: BasicType) -> Self {
        match kind {
            BasicType::VideotexString => Self::Ir73,
            BasicType::TeletexString => Self::Ir107,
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
    ) -> Result<&[u8], BasicError> {
        match (self, first) {
            (Self::Ir73, _) if pending == Pending::None => ir73::consume(first, rest),
            (Self::Ir107, 0x8b | 0x8c) => {
                pending.control()?;
                Ok(rest)
            }
            (Self::Ir107, 0x9b) if pending == Pending::None => ir107::sequence(rest),
            (Self::Ir77, 0x9b) if pending == Pending::None => ir77::sequence(rest, previous),
            (Self::Ir77, 0x90 | 0x9d..=0x9f) if pending == Pending::None => {
                ir77::command_string(rest)
            }
            // CCH has a defined graphic operand, including SPACE. Validate
            // the predecessor but preserve both it and CCH in the DER value.
            (Self::Ir77, 0x94) if pending == Pending::None && previous.is_graphic() => Ok(rest),
            (Self::Ir133, _) if pending == Pending::None => ir133_item(first, rest, graphics),
            (Self::Ir136, _) if pending == Pending::None => ir136_item(first, rest, previous),
            // Standalone presentation controls. Do not consume a parameter,
            // execute a display command or reinterpret a shifted graphic set.
            (Self::Ir40, 0x8a)
            | (Self::Ir56, 0x88..=0x89 | 0x8c..=0x8f | 0x98..=0x9a | 0x9c..=0x9d)
            | (Self::Ir77, 0x84..=0x85 | 0x88..=0x8d | 0x93 | 0x95)
            | (Self::Ir124, 0x8b..=0x8c)
                if pending == Pending::None =>
            {
                Ok(rest)
            }
            _ => Err(BasicError::UnsupportedRepertoire),
        }
    }

    pub(super) fn designation(
        intermediate: u8,
        bytes: &[u8],
    ) -> Result<Option<(Self, &[u8])>, BasicError> {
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
            _ => return Err(BasicError::UnsupportedRepertoire),
        };
        Ok(Some((next, rest)))
    }

    pub(super) fn replace(
        self,
        next: Self,
        rest: &[u8],
        kind: BasicType,
        pending: Pending,
    ) -> Result<(Self, &[u8]), BasicError> {
        if kind != BasicType::GeneralString || self == next {
            return Err(INVALID);
        }
        if pending != Pending::None {
            return Err(BasicError::UnsupportedRepertoire);
        }
        // ECMA-35 §8.5.2: no separate invocation after C1 designation.
        // Require immediate C1 use, but let the main loop handle that byte
        // exactly once (including a span opener). Designation is not a graphic.
        match rest.first() {
            Some(0x80..=0x9f) => Ok((next, rest)),
            Some(_) => Err(BasicError::UnsupportedRepertoire),
            None => Err(INVALID),
        }
    }
}
