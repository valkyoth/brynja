//! Reviewed 96-position G1 sets invoked in GR; G0 stays invoked in GL.

use super::{BasicError, BasicType, INVALID};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum G1 {
    Ir126,
    Ir129,
    Ir144,
    Ir153,
    Ir164,
}

impl G1 {
    pub(super) fn graphic(self, octet: u8) -> Result<(), BasicError> {
        let assigned = match self {
            // IR 126 is the 1986 registration, not the later IR 227 superset.
            Self::Ir126 => {
                octet >= 0xa0 && !matches!(octet, 0xa4 | 0xa5 | 0xaa | 0xae | 0xd2 | 0xff)
            }
            Self::Ir129 => matches!(octet, 0xa0..=0xbf | 0xdf..=0xff),
            Self::Ir144 => octet >= 0xa0,
            Self::Ir153 => matches!(octet, 0xa0 | 0xa1 | 0xad | 0xb0..=0xef | 0xf1),
            Self::Ir164 => matches!(octet, 0xe0..=0xfa),
        };
        if assigned { Ok(()) } else { Err(INVALID) }
    }
}

pub(super) fn designate(
    kind: BasicType,
    active: Option<G1>,
    bytes: &[u8],
) -> Result<(G1, &[u8]), BasicError> {
    let (&final_byte, rest) = bytes.split_first().ok_or(INVALID)?;
    let set = match final_byte {
        b'F' => G1::Ir126,
        b'}' if kind != BasicType::TeletexString => G1::Ir129,
        b'}' => return Err(INVALID),
        b'L' => G1::Ir144,
        b'O' => G1::Ir153,
        b'S' => G1::Ir164,
        _ => return Err(BasicError::UnsupportedRepertoire),
    };
    if active == Some(set) {
        return Err(INVALID);
    }
    // X.690 Table 3 initializes GL, not GR. ECMA-35 §7.3: once G1
    // has shift status, designating a replacement invokes it immediately.
    let rest = if active.is_none() {
        rest.strip_prefix(b"\x1b~").ok_or(INVALID)?
    } else {
        rest
    };
    let (&first, remaining) = rest.split_first().ok_or(INVALID)?;
    set.graphic(first)?;
    Ok((set, remaining))
}
