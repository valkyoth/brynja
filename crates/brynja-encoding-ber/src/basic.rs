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
pub use real::{DecimalForm, Real, RealBase};
pub(crate) use registered::Agreement;
pub use registered::{GeneralStringProfile, VideotexReentry, VideotexStringProfile};
pub use time::{Clock, Date, DurationComponent, Temporal};

/// The caller's choice of a BER basic type. Never inferred from the wire.
/// Constructed string forms use this same selection for their aggregate.
/// For structured types, constraints and tagging use [`Schema`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BasicType {
    /// BOOLEAN; any nonzero octet is true.
    Boolean,
    /// Minimal signed two's complement of arbitrary width.
    Integer,
    /// BIT STRING, possibly fragmented, with arbitrary unused bit values.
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
    /// GeneralizedTime, including reduced precision and local time.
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

    /// Check exactly one untagged value. Primitive data borrows the input
    /// directly. Constructed strings use one scratch byte per joined
    /// payload byte. GeneralString using ESC Fe for C1 additionally needs
    /// space for its single-byte control view (at most the payload length).
    /// Scratch is public and may change on error.
    ///
    /// ```
    /// use brynja_encoding_ber::{BasicType, BerLimits, DecodeLimits};
    /// let limits = DecodeLimits {
    ///     framing: BerLimits { input_bytes: 32, depth: 2, nodes: 4, work: 36 },
    ///     value_bytes: 16, work: 64,
    /// };
    /// let wire = b"\x24\x80\x04\x01a\x04\x01b\x00\x00";
    /// let mut scratch = [0; 2];
    /// let value = BasicType::OctetString.decode_exact::<2>(wire, limits, &mut scratch)?;
    /// assert_eq!(value.payload(), b"ab");
    /// assert_eq!(value.encoded(), wire);
    /// # Ok::<(), brynja_encoding_ber::DecodeError>(())
    /// ```
    pub fn decode_exact<'a, const STACK: usize>(
        self,
        wire: &'a [u8],
        limits: DecodeLimits,
        scratch: &'a mut [u8],
    ) -> Result<BasicValue<'a>, Error> {
        let mut slots = [Slot::EMPTY];
        let doc = Schema::basic(self).decode_exact::<STACK>(wire, limits, &mut slots, scratch)?;
        doc.node(0).and_then(|n| n.value()).ok_or(Error::Schema)
    }

    pub(crate) fn validate(
        self,
        bytes: &[u8],
        agreement: Agreement<'_>,
        limits: &mut DecodeLimits,
        spare: &mut [u8],
    ) -> Result<(), Error> {
        if bytes.len() > limits.value_bytes {
            return Err(Error::ValueLimit);
        }
        limits.charge(bytes.len())?;
        let valid = match self {
            Self::Boolean => bytes.len() == 1,
            Self::Integer | Self::Enumerated => number::minimal_integer(bytes),
            Self::BitString | Self::OctetString => true, // count checked on each leaf
            Self::Null => bytes.is_empty(),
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
                return registered::validate(self, bytes, agreement, limits, spare);
            }
            Self::UtcTime
            | Self::GeneralizedTime
            | Self::Date
            | Self::TimeOfDay
            | Self::DateTime
            | Self::Time
            | Self::Duration => time::parse(self, bytes).is_some(),
        };
        valid.then_some(()).ok_or(Error::Contents)
    }
}

/// A checked public value. No Eq: different encodings can mean the same
/// thing. Valid text is not safe for display or identity comparison.
#[derive(Clone, Copy)]
pub struct BasicValue<'a> {
    pub(crate) kind: BasicType,
    pub(crate) encoded: &'a [u8],
    pub(crate) payload: &'a [u8],
    pub(crate) unused: u8,
    pub(crate) agreement: bool,
}

impl<'a> BasicValue<'a> {
    /// Type selected by the caller, even under implicit tagging.
    pub const fn kind(self) -> BasicType {
        self.kind
    }
    /// Exact received encoding including headers, segment boundaries and EOC.
    pub const fn encoded(self) -> &'a [u8] {
        self.encoded
    }
    /// Payload, concatenated for constructed strings. BIT STRING excludes
    /// count octets; use [`Self::bits`] to exclude final padding bits too.
    /// This is **not** a canonical encoding or the input to authenticate.
    pub const fn payload(self) -> &'a [u8] {
        self.payload
    }
    /// Whether this value used a nonstandard string agreement. Re-check
    /// under the receiving profile before crossing a protocol boundary.
    pub const fn uses_agreement(self) -> bool {
        self.agreement
    }
    /// Decode BER truth independently of the sender's octet choice.
    pub fn boolean(self) -> Option<bool> {
        (self.kind == BasicType::Boolean).then_some(*self.payload.first()? != 0)
    }
    /// Exact REAL components, or None for another type.
    pub fn real(self) -> Option<Real<'a>> {
        (self.kind == BasicType::Real)
            .then(|| real::parse(self.payload))
            .flatten()
    }
}
