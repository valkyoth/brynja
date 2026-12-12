//! Out-of-band agreements for GeneralString and VideotexString; never selected from input lengths.

use super::{BasicError, BasicType, BasicValue, DerLimits, registered};

/// Explicit GeneralString context for display addresses, private controls
/// and the six JAPAN/MARC control extensions.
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
    pub(super) japan_marc_cex: bool,
}

impl GeneralStringProfile {
    /// The same grammar as [`BasicType::GeneralString`], without private
    /// control agreements or display dimensions.
    pub const STANDARD: Self = Self {
        display: None,
        private_iso6429: false,
        japan_marc_cex: false,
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

    /// Admit the six JAPAN/MARC two-octet controls in a GeneralString.
    ///
    /// The caller must opt in. With IR 74 in C0 and JIS X 0208:1990
    /// (IR 168) invoked on the left, 1C hex followed by 4E–53 hex is
    /// one control. The identifier is not half a Japanese graphic.
    /// This checks the spelling, not the presentation or pairing of
    /// controls. It is neither the full JIS C 6225 command language nor
    /// a decoder for complete bibliographic records.
    ///
    /// ```rust
    /// use brynja_encoding_der::GeneralStringProfile;
    /// let body = b"\x1b&@\x1b$B!!\x1b!F\x1cN!!\x1cO";
    /// let ordinary = GeneralStringProfile::STANDARD;
    /// assert!(ordinary.from_contents(body, body.len()).is_err());
    /// let catalog = ordinary.with_japan_marc_cex();
    /// let value = catalog.from_contents(body, body.len()).unwrap();
    /// assert_eq!(value.contents(), body);
    /// ```
    #[must_use]
    pub const fn with_japan_marc_cex(self) -> Self {
        Self {
            japan_marc_cex: true,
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
        Ok(BasicValue {
            kind,
            contents,
            agreement: self != Self::STANDARD,
        })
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

/// Which IR 108 state to use when a second segment occurs in the same string.
///
/// Standard return always restores the enclosing ISO 2022 registers. This
/// choice concerns the *other* coding system on a later entry (ECMA-35
/// §15.4.2). No state crosses a DER value boundary.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VideotexReentry {
    /// Start a new session. Require NSR first if register or picture
    /// settings changed in the previous segment. This is the default.
    RequireReset,
    /// The protocol explicitly initializes a fresh session on every entry.
    Fresh,
    /// Resume the same session, including its names, locks and picture widths.
    Retain,
}

/// Agreed IR 108 (NAPLPS) context for a VideotexString.
///
/// The default [`BasicType::VideotexString`] starts without externally
/// defined names. It allows eight replay octets per input octet and uses
/// [`VideotexReentry::RequireReset`]. This profile can instead supply a
/// protocol dictionary, an explicit work limit or a re-entry rule.
///
/// This is a wire-syntax check, **not** a terminal or a transmission engine.
/// A plan writes only the original DER contents. Use the same agreement to
/// read them. A cached transition does not expand or execute a macro.
/// IR 108 uses stack storage for 96 names, cached transitions and call
/// frames. Check stack capacity on small embedded targets.
///
/// ```rust
/// use brynja_encoding_der::{BasicType, VideotexStringProfile};
///
/// let profile = VideotexStringProfile::new(5)
///     .with_definitions(b"\x80!A\x85"); // four definition bytes, one replay byte
/// let body = b"\x1b%A\x1b.z\x19!\x1b%@";
/// assert!(BasicType::VideotexString.from_contents(body, body.len()).is_err());
/// assert_eq!(profile.from_contents(body, body.len()).unwrap().contents(), body);
/// ```
#[derive(Clone, Copy)]
pub struct VideotexStringProfile<'d> {
    pub(super) definitions: &'d [u8],
    pub(super) budget: usize,
    pub(super) reentry: VideotexReentry,
    pub(super) presentation: bool,
}

impl<'d> VideotexStringProfile<'d> {
    /// Limit external definition bytes (each time loaded) plus the lengths
    /// of called bodies that need scanning. The effective limit per value
    /// is the smaller of this argument and eight times the combined length
    /// of the actual contents and supplied definitions (saturating).
    /// Zero disables extra scans; even `usize::MAX` retains the linear cap.
    /// Changing state can force repeated scans despite caching. Exceeding
    /// the limit returns [`BasicError::MacroWorkLimit`].
    pub const fn new(max_macro_octets: usize) -> Self {
        Self {
            definitions: &[],
            budget: max_macro_octets,
            reentry: VideotexReentry::RequireReset,
            presentation: false,
        }
    }

    // One allowance per value. Count the supplied dictionary once when
    // sizing it, but charge every reload. Keep schema and codec in sync.
    pub(crate) fn replay_allowance(self, bytes: &[u8]) -> Option<usize> {
        if !bytes.windows(3).any(|w| w == b"\x1b%A") {
            return None;
        }
        let ceiling = bytes
            .len()
            .saturating_add(self.definitions.len())
            .saturating_mul(8);
        Some(self.budget.min(ceiling))
    }

    /// Initialize each new IR 108 session from complete DEF or DEFT
    /// commands, including their terminating END. No segment wrappers,
    /// presented definitions or standalone commands are permitted here.
    /// The table is checked on use. A reference never consults an external
    /// device or falls back to a previously decoded value.
    pub const fn with_definitions(mut self, bytes: &'d [u8]) -> Self {
        self.definitions = bytes;
        self
    }

    /// Select how subsequent IR 108 entries in this value are interpreted.
    pub const fn with_reentry(mut self, rule: VideotexReentry) -> Self {
        self.reentry = rule;
        self
    }

    /// Accept NAPLPS presentation sequences inside IR 108.
    ///
    /// Normally each changed designation or locking shift must introduce
    /// a character immediately, and miscellaneous nonspacing marks must
    /// precede SPACE. This setting also accepts separate designation and
    /// locking commands (including redundant ones) and the Table 27
    /// overlays of X3.110 §7.1. It does not assign display semantics, enable
    /// extensions from other protocols, or relax the outer ISO 2022 syntax.
    ///
    /// ```rust
    /// use brynja_encoding_der::VideotexStringProfile;
    /// // G2 primary, then an ordinary letter, then a single-shifted letter.
    /// let body = b"\x1b%A\x1b*BX\x19Y\x1b%@";
    /// let profile = VideotexStringProfile::new(0);
    /// assert!(profile.from_contents(body, body.len()).is_err());
    /// let full = profile.with_presentation_sequences();
    /// assert_eq!(full.from_contents(body, body.len()).unwrap().contents(), body);
    /// ```
    pub const fn with_presentation_sequences(mut self) -> Self {
        self.presentation = true;
        self
    }

    /// Validate raw VideotexString contents under the agreed profile.
    pub fn from_contents<'a>(
        self,
        contents: &'a [u8],
        max_octets: usize,
    ) -> Result<BasicValue<'a>, BasicError> {
        if contents.len() > max_octets {
            return Err(BasicError::ContentsLimit);
        }
        registered::videotex(contents, self)?;
        Ok(BasicValue {
            kind: BasicType::VideotexString,
            contents,
            agreement: !self.definitions.is_empty()
                || self.reentry != VideotexReentry::RequireReset
                || self.presentation,
        })
    }

    /// Read exactly one primitive universal VideotexString (tag 21).
    pub fn decode_exact<const STACK: usize>(
        self,
        wire: &[u8],
        limits: DerLimits,
    ) -> Result<BasicValue<'_>, BasicError> {
        let contents = BasicType::VideotexString.primitive_contents::<STACK>(wire, limits)?;
        self.from_contents(contents, limits.value_bytes())
    }
}
