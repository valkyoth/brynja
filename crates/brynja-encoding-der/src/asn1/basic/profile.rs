//! Out-of-band agreements for GeneralString; never selected from input lengths.

use super::{BasicError, BasicType, BasicValue, DerLimits, registered};

/// Explicit GeneralString context for display addresses and privately agreed controls.
///
/// The context belongs to the calling protocol, not to the DER octets.
/// Use the same agreement at both ends. Ordinary
/// [`BasicType::GeneralString`] does not infer a display from the message.
/// Only normal, one-based addresses are supported; private row zero and
/// switching to a separate data syntax are outside this profile.
///
/// ```rust
/// use brynja_encoding_der::{BasicType, GeneralStringProfile};
///
/// let display = GeneralStringProfile::for_ir134(24, 40).unwrap();
/// let body = b"\x1b!J\x1fAA"; // address row 1, column 1
/// let value = display.from_contents(body, 6).unwrap();
/// assert_eq!(value.kind(), BasicType::GeneralString);
/// assert!(BasicType::GeneralString.from_contents(body, 6).is_err());
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneralStringProfile {
    display: Option<(u16, u16)>,
    pub(super) private_iso6429: bool,
}

impl GeneralStringProfile {
    /// The same grammar as [`BasicType::GeneralString`], without private
    /// control agreements or display dimensions.
    pub const STANDARD: Self = Self {
        display: None,
        private_iso6429: false,
    };

    /// Admit the private-use wire forms of ISO 6429 in an agreed protocol.
    ///
    /// Enables PU1/PU2 in IR 77 and private CSI parameters or finals in
    /// IR 56/77. This checks framing, **not** the meaning of private data.
    /// No command is executed. Do not send untrusted values to a terminal.
    /// This does not enable private forms for TeletexString or VideotexString.
    ///
    /// ```rust
    /// use brynja_encoding_der::GeneralStringProfile;
    /// let body = b"\x1b\x22C\x91";
    /// let ordinary = GeneralStringProfile::STANDARD;
    /// assert!(ordinary.from_contents(body, body.len()).is_err());
    /// let agreed = ordinary.with_private_iso6429();
    /// assert!(agreed.from_contents(body, body.len()).is_ok());
    /// ```
    #[must_use]
    pub const fn with_private_iso6429(self) -> Self {
        Self {
            private_iso6429: true,
            ..self
        }
    }

    /// Set the agreed IR 134 display dimensions (each 1–4095).
    /// When either exceeds 63, both coordinates use two six-bit digits.
    pub const fn for_ir134(rows: u16, columns: u16) -> Option<Self> {
        if rows == 0 || columns == 0 || rows > 4095 || columns > 4095 {
            return None;
        }
        Some(Self {
            display: Some((rows, columns)),
            ..Self::STANDARD
        })
    }

    /// Check GeneralString contents (no TLV), enforcing the public byte ceiling.
    /// The returned value writes these exact octets without the context.
    pub fn from_contents(
        self,
        contents: &[u8],
        max_octets: usize,
    ) -> Result<BasicValue<'_>, BasicError> {
        if contents.len() > max_octets {
            return Err(BasicError::ContentsLimit);
        }
        let kind = BasicType::GeneralString;
        registered::validate(kind, contents, Some(self))?;
        Ok(BasicValue { kind, contents })
    }

    /// Read exactly one primitive universal GeneralString using this agreement.
    pub fn decode_exact<const STACK: usize>(
        self,
        wire: &[u8],
        limits: DerLimits,
    ) -> Result<BasicValue<'_>, BasicError> {
        let contents = BasicType::GeneralString.primitive_contents::<STACK>(wire, limits)?;
        self.from_contents(contents, limits.value_bytes())
    }

    // IR 134 sheet 4.96. A single high dimension widens BOTH fields.
    // Do not let a missing column fall through as ordinary text.
    pub(super) fn address(self, bytes: &[u8]) -> Result<&[u8], BasicError> {
        let (rows, columns) = self.display.ok_or(BasicError::UnsupportedRepertoire)?;
        let wide = rows > 63 || columns > 63;
        let (row, rest) = coordinate(bytes, wide)?;
        let (column, tail) = coordinate(rest, wide)?;
        if row == 0 || column == 0 || row > rows || column > columns {
            return Err(BasicError::UnsupportedRepertoire);
        }
        Ok(tail)
    }
}

fn coordinate(bytes: &[u8], wide: bool) -> Result<(u16, &[u8]), BasicError> {
    match (wide, bytes) {
        (true, [hi @ 0x40..=0x7f, lo @ 0x40..=0x7f, rest @ ..]) => {
            Ok(((u16::from(hi & 0x3f) << 6) | u16::from(lo & 0x3f), rest))
        }
        (false, [cell @ 0x40..=0x7f, rest @ ..]) => Ok((u16::from(cell & 0x3f), rest)),
        _ => Err(BasicError::UnsupportedRepertoire),
    }
}
