//! Canonical primitive character strings with closed admitted repertoires.

use super::{Asn1Error, require_primitive};
use crate::DerElement;

/// Admitted universal character-string type.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum CharacterStringKind {
    /// ASN.1 UTF8String.
    Utf8,
    /// ASN.1 NumericString.
    Numeric,
    /// ASN.1 PrintableString.
    Printable,
    /// ASN.1 IA5String.
    Ia5,
    /// ASN.1 VisibleString.
    Visible,
    /// ASN.1 UniversalString in four-octet ISO/IEC 10646 form.
    Universal,
    /// ASN.1 BMPString in two-octet ISO/IEC 10646 form.
    Bmp,
}

impl CharacterStringKind {
    pub(super) const fn repertoire(self) -> brynja_encoding_asn1::text::CharacterStringKind {
        use brynja_encoding_asn1::text::CharacterStringKind as Kind;
        match self {
            Self::Utf8 => Kind::Utf8,
            Self::Numeric => Kind::Numeric,
            Self::Printable => Kind::Printable,
            Self::Ia5 => Kind::Ia5,
            Self::Visible => Kind::Visible,
            Self::Universal => Kind::Universal,
            Self::Bmp => Kind::Bmp,
        }
    }

    pub(super) const fn tag(self) -> u64 {
        brynja_encoding_asn1::text::string_tag(self.repertoire())
    }
}

/// One borrowed canonical DER character string.
///
/// Escape-bearing ISO/IEC 2022 types remain rejected because their character
/// registry state is not admitted at this milestone. This type intentionally
/// omits diagnostic formatting.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CharacterString<'input> {
    kind: CharacterStringKind,
    bytes: &'input [u8],
}

impl<'input> CharacterString<'input> {
    /// Validates the primitive form and the selected type's complete contents.
    pub fn decode(element: DerElement<'input>) -> Result<Self, Asn1Error> {
        let number = element.tag().number();
        let kind = match number {
            12 => CharacterStringKind::Utf8,
            18 => CharacterStringKind::Numeric,
            19 => CharacterStringKind::Printable,
            22 => CharacterStringKind::Ia5,
            26 => CharacterStringKind::Visible,
            28 => CharacterStringKind::Universal,
            30 => CharacterStringKind::Bmp,
            _ => return Err(Asn1Error::UnsupportedType),
        };
        require_primitive(element, number)?;
        Self::from_contents(kind, element.contents())
    }

    pub(super) fn from_contents(
        kind: CharacterStringKind,
        bytes: &'input [u8],
    ) -> Result<Self, Asn1Error> {
        if !brynja_encoding_asn1::text::scalars_only_legacy(kind.repertoire(), bytes) {
            return Err(Asn1Error::InvalidCharacterString);
        }
        Ok(Self { kind, bytes })
    }

    /// Returns the declared string type.
    #[must_use]
    pub const fn kind(self) -> CharacterStringKind {
        self.kind
    }

    /// Borrows the exact canonical contents octets.
    #[must_use]
    pub const fn as_bytes(self) -> &'input [u8] {
        self.bytes
    }

    /// Borrows UTF-8 text for the UTF-8 and admitted single-octet types.
    ///
    /// IA5String preserves ASCII NUL and other controls. This is not a DNS
    /// name, URI or C-string validation step; apply the consumer's rules
    /// before using the text as an identifier or passing it to another API.
    #[must_use]
    pub fn as_str(self) -> Option<&'input str> {
        match self.kind {
            CharacterStringKind::Universal | CharacterStringKind::Bmp => None,
            _ => core::str::from_utf8(self.bytes).ok(),
        }
    }
}
