//! Basic types, validated only at a complete value boundary.

use crate::{
    CharacterStringKind, DecodeError as Error, DecodeLimits,
    schema::{Schema, Slot},
};
use brynja_encoding_asn1::{iri, number, text};

mod numbers;
pub(crate) mod real;
mod registered;
mod time;

pub use numbers::{Bits, OidArcs};
pub use real::Real;
pub(crate) use registered::Agreement;
pub use registered::{GeneralStringProfile, VideotexReentry, VideotexStringProfile};
pub use time::{Clock, Date, Temporal};

/// The caller's choice of a CER basic type. Never inferred from the wire.
/// Constructed string forms use this same selection for their aggregate.
/// For structured types, constraints and tagging use [`Schema`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BasicType {
    /// BOOLEAN; 00 or FF only.
    Boolean,
    /// Minimal signed two's complement of arbitrary width.
    Integer,
    /// BIT STRING, possibly fragmented, with zero padding.
    BitString,
    /// OCTET STRING, possibly fragmented.
    OctetString,
    /// NULL.
    Null,
    /// OBJECT IDENTIFIER.
    ObjectIdentifier,
    /// ObjectDescriptor (GraphicString repertoire).
    ObjectDescriptor,
    /// REAL, without conversion to floating point.
    Real,
    /// ENUMERATED syntax only. Use [`Schema::enumerated`] to check membership.
    Enumerated,
    /// RELATIVE-OID.
    RelativeOid,
    /// TIME, including date/time points, intervals and repetition.
    Time,
    /// Restricted string with a fixed repertoire.
    CharacterString(CharacterStringKind),
    /// TeletexString (T61String), not Latin-1.
    TeletexString,
    /// VideotexString without an external dictionary.
    VideotexString,
    /// UTCTime. The century must be supplied by the consuming protocol.
    UtcTime,
    /// GeneralizedTime, UTC with seconds and optional minimal fractional seconds.
    GeneralizedTime,
    /// GraphicString.
    GraphicString,
    /// GeneralString with no out-of-band agreement.
    GeneralString,
    /// DATE, compact YYYYMMDD.
    Date,
    /// TIME-OF-DAY, compact hhmmss.
    TimeOfDay,
    /// DATE-TIME, both compact forms concatenated.
    DateTime,
    /// DURATION, designation components without the initial P.
    Duration,
    /// OID-IRI.
    OidIri,
    /// RELATIVE-OID-IRI.
    RelativeOidIri,
}

impl BasicType {
    /// Universal tag number before tagging.
    #[must_use]
    pub const fn tag(self) -> u64 {
        match self {
            Self::Boolean => 1,
            Self::Integer => 2,
            Self::BitString => 3,
            Self::OctetString => 4,
            Self::Null => 5,
            Self::ObjectIdentifier => 6,
            Self::ObjectDescriptor => 7,
            Self::Real => 9,
            Self::Enumerated => 10,
            Self::RelativeOid => 13,
            Self::Time => 14,
            Self::CharacterString(kind) => text::string_tag(kind),
            Self::TeletexString => 20,
            Self::VideotexString => 21,
            Self::UtcTime => 23,
            Self::GeneralizedTime => 24,
            Self::GraphicString => 25,
            Self::GeneralString => 27,
            Self::Date => 31,
            Self::TimeOfDay => 32,
            Self::DateTime => 33,
            Self::Duration => 34,
            Self::OidIri => 35,
            Self::RelativeOidIri => 36,
        }
    }

    // X.690 §8.23.3: restricted strings have an *implicit* outer tag;
    // their segments still have OCTET STRING identifiers, not the outer tag.
    pub(crate) const fn fragment(self) -> Option<u64> {
        match self {
            Self::BitString => Some(3),
            Self::OctetString
            | Self::CharacterString(_)
            | Self::ObjectDescriptor
            | Self::TeletexString
            | Self::VideotexString
            | Self::GraphicString
            | Self::GeneralString
            | Self::UtcTime
            | Self::GeneralizedTime => Some(4),
            _ => None,
        }
    }

    /// Validate one complete, untagged value. Only fragmented values
    /// need scratch, one byte per payload byte. Public data only.
    /// For named bits, a closed enumeration or agreed profiles, use [Schema].
    pub fn decode_exact<'a, const STACK: usize>(
        self,
        input: &'a [u8],
        limits: DecodeLimits,
        scratch: &'a mut [u8],
    ) -> Result<BasicValue<'a>, Error> {
        let mut slot = [Slot::EMPTY];
        let doc = Schema::basic(self).decode_exact::<STACK>(input, limits, &mut slot, scratch)?;
        doc.node(0).and_then(|n| n.value()).ok_or(Error::Contents)
    }

    pub(crate) fn validate(
        self,
        bytes: &[u8],
        agreement: Agreement<'_>,
        limits: &mut DecodeLimits,
    ) -> Result<(), Error> {
        limits.charge(bytes.len())?;
        let valid = match self {
            Self::Boolean => matches!(bytes, [0 | 0xff]),
            Self::Null => bytes.is_empty(),
            Self::Integer | Self::Enumerated => number::minimal_integer(bytes),
            Self::BitString | Self::OctetString => true, // Counts and padding checked before assembly.
            Self::ObjectIdentifier | Self::RelativeOid => {
                number::validate_groups_unbounded(bytes).is_ok()
            }
            Self::OidIri | Self::RelativeOidIri => {
                iri::validate(bytes, self == Self::OidIri).is_ok()
            }
            Self::Real => real::parse(bytes).is_some(),
            Self::CharacterString(kind) => text::valid_transfer(kind, bytes),
            Self::ObjectDescriptor
            | Self::TeletexString
            | Self::VideotexString
            | Self::GraphicString
            | Self::GeneralString => {
                return registered::validate(self, bytes, agreement, limits);
            }
            Self::Time
            | Self::Date
            | Self::TimeOfDay
            | Self::DateTime
            | Self::Duration
            | Self::UtcTime
            | Self::GeneralizedTime => time::parse(self, bytes).is_some(),
        };
        valid.then_some(()).ok_or(Error::Contents)
    }
}

/// A checked public value and the exact source encoding. No diagnostic
/// formatting: decoded text is not safe for display or identity comparison.
#[derive(Clone, Copy)]
pub struct BasicValue<'a> {
    pub(crate) kind: BasicType,
    pub(crate) encoded: &'a [u8],
    pub(crate) payload: &'a [u8],
    pub(crate) unused: u8,
    pub(crate) agreement: bool,
}

impl<'a> BasicValue<'a> {
    /// Type from the trusted schema, even under implicit tagging.
    pub const fn kind(self) -> BasicType {
        self.kind
    }

    /// The full source including the identifier, segments and end marker if present.
    pub const fn encoded(self) -> &'a [u8] {
        self.encoded
    }

    /// Logical payload after joining. For BIT STRING, see [Self::bits]
    /// for the final bit boundary. Never substitute this for [Self::encoded].
    pub const fn payload(self) -> &'a [u8] {
        self.payload
    }

    /// Whether a nonstandard string agreement was selected. This is not
    /// an identifier for the agreement: recheck at protocol boundaries.
    pub const fn uses_agreement(self) -> bool {
        self.agreement
    }

    /// BOOLEAN projection, or None for a different type.
    pub fn boolean(self) -> Option<bool> {
        (self.kind == BasicType::Boolean).then_some(self.payload == [0xff])
    }

    /// Exact, unrounded REAL components, or None for a different type.
    pub fn real(self) -> Option<Real<'a>> {
        (self.kind == BasicType::Real)
            .then(|| real::parse(self.payload))
            .flatten()
    }

    /// Time or date projection, or None for a different type.
    pub fn temporal(self) -> Option<Temporal<'a>> {
        time::parse(self.kind, self.payload)
    }
}
