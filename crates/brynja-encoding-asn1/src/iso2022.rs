//! ISO 2022 chart assignments and control operands. No wire codec is selected.
//! The calling codec owns designation, invocation and fragment policy.

pub mod controls;
mod jis;
mod registered;
pub use registered::{charts::*, ir73, ir77, ir107};

/// Which initial registers and controls the calling schema selected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RegisteredKind {
    /// GraphicString.
    GraphicString,
    /// ObjectDescriptor (same graphic repertoire).
    ObjectDescriptor,
    /// GeneralString, with no private agreement.
    GeneralString,
    /// TeletexString (T.61), not Latin-1.
    TeletexString,
    /// VideotexString without an external dictionary.
    VideotexString,
}

/// Repertoire and syntax errors, independent of any TLV or schema error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RegisteredError {
    /// Invalid octets, incomplete graphic or invalid control state.
    InvalidCharacterString,
    /// A registration, operation or agreement is outside the profile.
    UnsupportedRepertoire,
    /// A dictionary load or replay exceeds the per-value ceiling.
    MacroWorkLimit,
}

impl core::fmt::Display for RegisteredError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidCharacterString => "invalid registered character string",
            Self::UnsupportedRepertoire => "unsupported character repertoire",
            Self::MacroWorkLimit => "character string replay limit exceeded",
        })
    }
}

impl core::error::Error for RegisteredError {}

/// GeneralString agreements. The normal profile accepts no CEX commands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneralStringProfile {
    display: Option<(u16, u16)>,
    private_iso6429: bool,
    cex: jis::Agreement,
}

impl GeneralStringProfile {
    /// No out-of-band agreements.
    pub const STANDARD: Self = Self {
        display: None,
        private_iso6429: false,
        cex: jis::Agreement::None,
    };

    /// Enable private ISO 6429 forms by agreement.
    #[must_use]
    pub const fn with_private_iso6429(self) -> Self {
        Self {
            private_iso6429: true,
            ..self
        }
    }

    /// Enable only the six two-byte IR 74 JAPAN/MARC controls with IR 168.
    /// Replaces any previous CEX agreement.
    #[must_use]
    pub const fn with_japan_marc_cex(self) -> Self {
        Self {
            cex: jis::Agreement::JapanMarc,
            ..self
        }
    }

    /// Select all 52 assigned JIS C 6225:1979 control extensions in IR 74.
    ///
    /// Replaces any previous CEX agreement. Unlike JAPAN/MARC, this does
    /// not require IR 168 in GL. The input must designate IR 74, and must
    /// provide SCP before a character pattern transfer unless an initial
    /// dot grid was agreed using [`Self::with_jis_c6225_grid`]. No device
    /// functions are executed. Do not send untrusted bytes to a terminal.
    #[must_use]
    pub const fn with_jis_c6225_cex(self) -> Self {
        Self {
            cex: jis::Agreement::Jis(None),
            ..self
        }
    }

    /// Select JIS C 6225 with an explicit initial device dot grid for CPT.
    /// Both dimensions must be positive. RBS restores this grid.
    pub const fn with_jis_c6225_grid(self, width: u16, height: u16) -> Option<Self> {
        if width == 0 || height == 0 {
            return None;
        }
        Some(Self {
            cex: jis::Agreement::Jis(Some((width, height))),
            ..self
        })
    }

    /// Authorize an IR 134 display with dimensions between 1 and 4095.
    pub const fn for_ir134(rows: u16, columns: u16) -> Option<Self> {
        if rows == 0 || columns == 0 || rows > 4095 || columns > 4095 {
            return None;
        }
        Some(Self {
            display: Some((rows, columns)),
            ..Self::STANDARD
        })
    }

    /// Whether private ISO 6429 forms may be accepted.
    #[must_use]
    pub const fn allows_private_iso6429(self) -> bool {
        self.private_iso6429
    }

    /// Check only a CEX selector and its parameter list (JIS §5.4).
    /// The codec checks the live C0, modes and following graphic data.
    /// Only the JAPAN/MARC agreement requires IR 168 in GL.
    pub fn cex(self, ir168_in_gl: bool, bytes: &[u8]) -> Result<&[u8], RegisteredError> {
        self.cex.parse(ir168_in_gl, bytes).map(|(_, tail)| tail)
    }

    /// Consume an IR 134 address within the agreed dimensions.
    // IR 134 sheet 4.96. A single high dimension widens BOTH fields.
    // Do not let a missing column fall through as ordinary text.
    pub fn address(self, bytes: &[u8]) -> Result<&[u8], RegisteredError> {
        let (rows, columns) = self.display.ok_or(RegisteredError::UnsupportedRepertoire)?;
        let wide = rows > 63 || columns > 63;
        let (row, rest) = coordinate(bytes, wide)?;
        let (column, tail) = coordinate(rest, wide)?;
        if row == 0 || column == 0 || row > rows || column > columns {
            return Err(RegisteredError::UnsupportedRepertoire);
        }
        Ok(tail)
    }
}

fn coordinate(bytes: &[u8], wide: bool) -> Result<(u16, &[u8]), RegisteredError> {
    match (wide, bytes) {
        (true, [hi @ 0x40..=0x7f, lo @ 0x40..=0x7f, rest @ ..]) => {
            Ok(((u16::from(hi & 0x3f) << 6) | u16::from(lo & 0x3f), rest))
        }
        (false, [cell @ 0x40..=0x7f, rest @ ..]) => Ok((u16::from(cell & 0x3f), rest)),
        _ => Err(RegisteredError::UnsupportedRepertoire),
    }
}

/// Bound IR 108 replay by eight times the contents plus dictionary length.
/// Charge every dictionary reload. No reservation is needed without IR 108.
#[must_use]
pub fn replay_allowance(bytes: &[u8], definitions: &[u8], budget: usize) -> Option<usize> {
    if !bytes.windows(3).any(|w| w == b"\x1b%A") {
        return None;
    }
    let ceiling = bytes
        .len()
        .saturating_add(definitions.len())
        .saturating_mul(8);
    Some(budget.min(ceiling))
}
