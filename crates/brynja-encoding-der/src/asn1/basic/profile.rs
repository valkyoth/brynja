//! Out-of-band agreements for GeneralString and VideotexString; never selected from input lengths.

use super::{BasicError, BasicType, BasicValue, DerLimits, registered};
use brynja_encoding_asn1::__codec as iso2022;

/// Explicit GeneralString context for display addresses, private controls
/// and Japanese control extensions.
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
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct GeneralStringProfile(iso2022::GeneralStringProfile);

impl core::fmt::Debug for GeneralStringProfile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl GeneralStringProfile {
    /// The same grammar as [`BasicType::GeneralString`], without private
    /// control agreements or display dimensions.
    pub const STANDARD: Self = Self(iso2022::GeneralStringProfile::STANDARD);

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
        Self(self.0.with_private_iso6429())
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
        Self(self.0.with_japan_marc_cex())
    }

    /// Select all 52 assigned JIS C 6225:1979 CEX controls in IR 74,
    /// replacing any previous CEX agreement. Unlike JAPAN/MARC this does
    /// not require IR 168 in GL. Character pattern transfer requires a
    /// preceding SCP or an agreed [initial grid](Self::with_jis_c6225_grid).
    /// Validation preserves bytes; it never repeats text or runs commands.
    ///
    /// ```rust
    /// use brynja_encoding_der::GeneralStringProfile;
    /// let body = b"\x1b!F\x1c\x22\x61\x72"; // IR 74, SAP(1,2)
    /// let jis = GeneralStringProfile::STANDARD.with_jis_c6225_cex();
    /// assert!(jis.from_contents(body, body.len()).unwrap().uses_agreement());
    /// assert!(GeneralStringProfile::STANDARD.from_contents(body, body.len()).is_err());
    /// ```
    #[must_use]
    pub const fn with_jis_c6225_cex(self) -> Self {
        Self(self.0.with_jis_c6225_cex())
    }

    /// Select JIS C 6225 with an explicit initial device dot grid for CPT.
    /// Both dimensions must be positive. RBS restores this grid.
    pub const fn with_jis_c6225_grid(self, width: u16, height: u16) -> Option<Self> {
        match self.0.with_jis_c6225_grid(width, height) {
            Some(profile) => Some(Self(profile)),
            None => None,
        }
    }

    /// Set the agreed IR 134 display dimensions (each 1–4095).
    /// When either exceeds 63, both coordinates use two six-bit digits.
    pub const fn for_ir134(rows: u16, columns: u16) -> Option<Self> {
        match iso2022::GeneralStringProfile::for_ir134(rows, columns) {
            Some(profile) => Some(Self(profile)),
            None => None,
        }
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
        registered::validate(
            iso2022::RegisteredKind::GeneralString,
            contents,
            Some(self.0),
        )
        .map_err(registered::error)?;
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
        iso2022::replay_allowance(bytes, self.definitions, self.budget)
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
        registered::videotex(contents, self).map_err(registered::error)?;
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
