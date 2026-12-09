//! Supplementary controls: the same octet can mean different things in each set.

use super::{BasicError, BasicType, INVALID, Pending, ir73, ir107};

// ECMA-48 Tables 2–3 (1979) and §5.4.2 (1991). Counts are wire fields,
// never indexes or instructions to edit, erase or move anything.
fn ir77_sequence(bytes: &[u8]) -> Result<&[u8], BasicError> {
    let field = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
    let (row, rest) = bytes.split_at(field(bytes));
    let coordinate = |s: &[u8]| s.is_empty() || s.iter().any(|&b| b != b'0');
    match rest {
        // Relative movement, tabulation, insertion/deletion, erase character
        // scrolling and next/preceding page each take a single numeric field.
        [
            b'@'..=b'F' | b'I' | b'L' | b'M' | b'P' | b'S'..=b'V' | b'X'..=b'Z' | b'a' | b'e',
            tail @ ..,
        ]
        | [b' ', b'@' | b'A', tail @ ..] => Ok(tail), // Table 3: SL, SR
        // ED/EL/EF/EA take one selector, not a count. After ignoring leading
        // zeroes, only omitted/zero, one and two are defined (§7.2.24–28).
        [b'J' | b'K' | b'N' | b'O', tail @ ..]
            if row.split_last().is_none_or(|(&last, prefix)| {
                last <= b'2' && prefix.iter().all(|&b| b == b'0')
            }) =>
        {
            Ok(tail)
        }
        // CHA/HPA/VPA take one coordinate. CUP/CPR/HVP take two, with
        // defaults; only these last three admit an explicit second field.
        [b'G' | b'H' | b'R' | b'`' | b'd' | b'f', tail @ ..] if coordinate(row) => Ok(tail),
        [b';', after @ ..] if coordinate(row) => {
            let (col, end) = after.split_at(field(after));
            match end {
                [b'H' | b'R' | b'f', tail @ ..] if coordinate(col) => Ok(tail),
                _ => Err(BasicError::UnsupportedRepertoire),
            }
        }
        _ => Err(BasicError::UnsupportedRepertoire),
    }
}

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
    ) -> Result<&[u8], BasicError> {
        match (self, first) {
            (Self::Ir73, _) if pending == Pending::None => ir73::consume(first, rest),
            (Self::Ir107, 0x8b | 0x8c) => {
                pending.control()?;
                Ok(rest)
            }
            (Self::Ir107, 0x9b) if pending == Pending::None => ir107::sequence(rest),
            (Self::Ir77, 0x9b) if pending == Pending::None => ir77_sequence(rest),
            // Standalone presentation controls. Do not consume a parameter,
            // execute a display command or reinterpret a shifted graphic set.
            (Self::Ir40, 0x8a)
            | (Self::Ir56, 0x88..=0x89 | 0x8c..=0x8f | 0x98..=0x9a | 0x9c..=0x9d)
            | (Self::Ir77, 0x84..=0x85 | 0x88..=0x8d)
            | (Self::Ir124, 0x8b..=0x8c)
            | (Self::Ir133, 0x80..=0x8a | 0x8e..=0x8f | 0x99..=0x9a | 0x9e..=0x9f)
            | (Self::Ir136, 0x88..=0x8f | 0x95..=0x9e)
                if pending == Pending::None =>
            {
                Ok(rest)
            }
            (Self::Ir40 | Self::Ir67 | Self::Ir124, 0x88 | 0x91 | 0x9c)
            | (Self::Ir40, 0x93)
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
        Ok((next, next.consume(first, rest, Pending::None, ir6_in_gl)?))
    }
}
