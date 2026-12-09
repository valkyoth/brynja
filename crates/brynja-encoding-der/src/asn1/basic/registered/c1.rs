//! Supplementary controls: the same octet can mean different things in each set.

use super::{Adjacent, BasicError, BasicType, INVALID, Pending, ir73, ir77, ir107};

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

// IR 136 sheets 4.104–105: END is consumed, but a new definition both
// terminates this one and must itself be parsed. The caller has consumed
// at least the previous introduction and identifier, so no recursion or
// zero-progress transition is possible. DEFD is not implemented.
fn definition_end(bytes: &[u8]) -> Result<&[u8], BasicError> {
    match bytes {
        [0x85, rest @ ..] => Ok(rest),
        [0x80..=0x82 | 0x84, ..] => Ok(bytes),
        _ => Err(BasicError::UnsupportedRepertoire),
    }
}

impl Set {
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
        ir6_in_gl: bool,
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
            // CCH has a defined graphic operand, including SPACE. Validate
            // the predecessor but preserve both it and CCH in the DER value.
            (Self::Ir77, 0x94) if pending == Pending::None && previous.is_graphic() => Ok(rest),
            // IR 133 sheet 4.92: RPC's *following* graphic is the operand.
            // Leave it for the ordinary graphic decoder and its adjacency rules.
            (Self::Ir133, 0x98) if ir6_in_gl && pending == Pending::None => match rest {
                [0x40..=0x7f, tail @ ..] if matches!(tail, [0x21..=0x7e, ..]) => Ok(tail),
                _ => Err(BasicError::UnsupportedRepertoire),
            },
            // T.101 (1988), Annex A §§A.3.9.3–5 explicitly maps these
            // size, flash and conceal selectors. Not all of Annex B.
            (Self::Ir133, 0x8b | 0x91 | 0x92) if pending == Pending::None => match (first, rest) {
                (0x8b, [0x41 | 0x44 | 0x45, tail @ ..])
                | (0x91, [0x40..=0x42 | 0x44 | 0x47 | 0x4f, tail @ ..])
                | (0x92, [0x40 | 0x4f, tail @ ..]) => Ok(tail),
                _ => Err(BasicError::UnsupportedRepertoire),
            },
            // IR 136 sheet 4.106: only an actual preceding SPACE in this
            // profile, not an arbitrary graphic, shifted cell or parameter.
            (Self::Ir136, 0x86 | 0x87) if matches!(previous, Adjacent::PlainSpace) => {
                match (first, rest) {
                    (0x86, [0x40..=0x7f, tail @ ..]) => Ok(tail),
                    (0x87, _) => Ok(rest),
                    _ => Err(BasicError::UnsupportedRepertoire),
                }
            }
            // Only plain IR 6 text or an empty definition; never interpret the body.
            (Self::Ir136, 0x80..=0x82) if pending == Pending::None => match rest {
                [0x20..=0x7f, body @ ..] => {
                    let end = body
                        .iter()
                        .position(|b| !ir6_in_gl || !(0x20..=0x7e).contains(b))
                        .ok_or(BasicError::UnsupportedRepertoire)?;
                    let (_, delimiter) = body.split_at(end);
                    definition_end(delimiter)
                }
                _ => Err(BasicError::UnsupportedRepertoire),
            },
            (Self::Ir136, 0x84) if pending == Pending::None => match rest {
                [0x41..=0x44, delimiter @ ..] => definition_end(delimiter), // clear texture A–D
                _ => Err(BasicError::UnsupportedRepertoire),
            },
            // Standalone presentation controls. Do not consume a parameter,
            // execute a display command or reinterpret a shifted graphic set.
            (Self::Ir40, 0x8a)
            | (Self::Ir56, 0x88..=0x89 | 0x8c..=0x8f | 0x98..=0x9a | 0x9c..=0x9d)
            | (Self::Ir77, 0x84..=0x85 | 0x88..=0x8d | 0x93 | 0x95)
            | (Self::Ir124, 0x8b..=0x8c)
            | (Self::Ir133, 0x80..=0x8a | 0x8e..=0x8f | 0x99..=0x9a | 0x9e..=0x9f)
            | (Self::Ir136, 0x88..=0x90 | 0x95..=0x9f)
                if pending == Pending::None =>
            {
                Ok(rest)
            }
            (Self::Ir40 | Self::Ir67 | Self::Ir124, 0x88 | 0x91 | 0x9c)
            | (Self::Ir40, 0x93)
            | (Self::Ir77, 0x86 | 0x96)
            | (Self::Ir67 | Self::Ir124, 0x95 | 0x97)
                if ir6_in_gl && pending == Pending::None =>
            {
                // These specific begin/end pairs occupy adjacent cells.
                // Admit one nonempty span of plain IR 6, not arbitrary
                // octets skipped until a matching terminator.
                let mut body = rest.iter();
                if !body.next().is_some_and(|b| (0x20..=0x7e).contains(b)) {
                    return Err(INVALID);
                }
                let end = first.checked_add(1).ok_or(INVALID)?;
                if body.find(|b| !(0x20..=0x7e).contains(*b)) != Some(&end) {
                    return Err(INVALID);
                }
                Ok(body.as_slice())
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
        ir6_in_gl: bool,
    ) -> Result<(Self, &[u8]), BasicError> {
        if kind != BasicType::GeneralString || self == next {
            return Err(INVALID);
        }
        if pending != Pending::None {
            return Err(BasicError::UnsupportedRepertoire);
        }
        // ECMA-35 §8.5.2: no separate invocation after C1 designation.
        let (&first, rest) = rest.split_first().ok_or(INVALID)?;
        // A designation is not the graphic operand required by our REP subset.
        Ok((
            next,
            next.consume(first, rest, Pending::None, ir6_in_gl, Adjacent::Other)?,
        ))
    }
}
