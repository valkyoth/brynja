//! Strict, public universal primitive codecs. No schema or key semantics.

use super::{Asn1Error, CanonicalInteger, CharacterStringKind, bit_string, time, value};
use crate::{DerError, DerEvent, DerFramePlan, DerLimits, DerWriteError, Reader, TagClass};

mod duration;
mod general_time;
mod profile;
pub use profile::{GeneralStringProfile, VideotexReentry, VideotexStringProfile};
#[cfg(test)]
mod iri {
    mod tests;
}
#[cfg(kani)]
mod proofs;
mod real;
mod registered;
pub use real::RealParts;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod text_tests;

/// Universal primitive identity. ENUMERATED membership and named-bit-list
/// shortening depend on the ASN.1 schema and are not inferred here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BasicType {
    /// BOOLEAN.
    Boolean,
    /// Minimal signed two's-complement INTEGER.
    Integer,
    /// Unnamed BIT STRING (significant trailing zero bits are preserved).
    /// For a NamedBitList use [crate::schema::Schema::named_bits] instead.
    BitString,
    /// OCTET STRING.
    OctetString,
    /// NULL.
    Null,
    /// Absolute OBJECT IDENTIFIER with a packed first pair of arcs.
    /// Preserves arbitrary-width groups. Use [`crate::ObjectIdentifier`]
    /// for the narrower numeric iterator and its `u64` policy.
    ObjectIdentifier,
    /// ObjectDescriptor: descriptive text, not an identifier (GraphicString with tag 7).
    /// Admits the same reviewed graphics as GraphicString.
    ObjectDescriptor,
    /// TeletexString (T61String): reviewed G0 graphics (IR 6/87/102/103/150/165/168),
    /// G1 graphics (IR 126/144/153/156/164), reviewed IR 106/107 controls and
    /// basic T.61 presentation sequences. Not Latin-1.
    TeletexString,
    /// VideotexString: reviewed G0 graphics (IR 13/72/87/89/102/128/150/165/168), IR 1 controls,
    /// G1 graphics (IR 126/129/144/153/164), IR 73 attributes and reviewed parallel control sequences.
    /// Also admits bounded IR 108 segments. Each starts without external
    /// definitions and requires NSR on re-entry after a non-default lock,
    /// slot assignment or operand format. See [`VideotexStringProfile`]
    /// for the replay limit and explicit context. No display commands are executed.
    VideotexString,
    /// GraphicString: registered G0 and G1 graphics and SPACE. Starts in
    /// IR 6, without a primary control set for explicit LS0/LS1.
    GraphicString,
    /// GeneralString: registered graphics, SPACE, DELETE and control sets,
    /// initially IR 6 and IR 1. Data controls do not operate devices, start
    /// transport protocols or truncate the value. Shifts require a designated
    /// target and a complete operand. See [`GeneralStringProfile`] for
    /// dimensions, private ISO 6429 controls and the separate JAPAN/MARC
    /// and JIS C 6225 agreements. No terminal layout is performed.
    GeneralString,
    /// Exact binary, decimal, zero or special REAL; never converted to a host float.
    Real,
    /// ENUMERATED, carrying its associated signed integer, not its schema name.
    Enumerated,
    /// RELATIVE-OID with no packed first pair.
    RelativeOid,
    /// TIME, universal 14. Validates canonical notation for dates, clocks,
    /// date-times, intervals and recurrences. Does not resolve instants or expand a schedule.
    Time,
    /// Absolute slash-prefixed OID-IRI. Validates spelling, not arc registration.
    /// Labels can contain invisible or bidirectional formatting characters.
    /// Do not use rendered text to compare identities.
    OidIri,
    /// Relative OID-IRI. The caller supplies the starting node when resolving it.
    /// The same display limitations apply as for [`Self::OidIri`].
    RelativeOidIri,
    /// One of the seven admitted character repertoires, in its canonical contents encoding.
    /// UTF8String, BMPString and UniversalString use ISO 10646:2003 assignments
    /// (Unicode 4.0), not the latest Unicode repertoire. Escape controls
    /// before writing decoded text to terminals or logs.
    CharacterString(CharacterStringKind),
    /// UTCTime with seconds and Z; the admitted profile excludes leap seconds.
    UtcTime,
    /// UTC GeneralizedTime with seconds and optional minimal fractional seconds.
    /// Accepts 23:59:60 at a UTC month end, without asserting an actual leap
    /// insertion. [`crate::GeneralizedTime::decode`] only admits seconds 00–59.
    /// Use the same profile to validate and consume a value.
    GeneralizedTime,
    /// Calendar DATE: eight ASCII digits YYYYMMDD, with a basic year (1582–9999).
    Date,
    /// Local TIME-OF-DAY: six ASCII digits hhmmss; 240000 denotes end of day.
    /// Second 60 is a lexical marker, not a verified leap-second event.
    TimeOfDay,
    /// Local DATE-TIME: DATE followed immediately by TIME-OF-DAY, without a zone.
    DateTime,
    /// DURATION: canonical component designations without the notation's leading P.
    Duration,
}

/// Payload-free failure for a public primitive.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum BasicError {
    /// Framing or resource ceiling failure while reading.
    Framing(DerError),
    /// Input or normalized contents exceed the constructor's explicit octet ceiling.
    ContentsLimit,
    /// The cumulative IR 108 dictionary and macro replay budget was exceeded.
    MacroWorkLimit,
    /// The caller's public staging buffer cannot hold the canonical contents.
    WorkspaceTooSmall,
    /// The input contains bytes beyond the requested single value.
    TrailingData,
    /// No value is present.
    MissingValue,
    /// NULL must have empty contents.
    InvalidNull,
    /// An ISO 2022 operation or repertoire is outside this codec's profile.
    /// This does not establish that the input is valid under a broader profile.
    UnsupportedRepertoire,
    /// Tag, form, or canonical contents do not match the requested type.
    Value(Asn1Error),
}

impl BasicType {
    pub(crate) const fn tag(self) -> u64 {
        match self {
            Self::Boolean => 1,
            Self::Integer => 2,
            Self::BitString => 3,
            Self::OctetString => 4,
            Self::Null => 5,
            Self::ObjectIdentifier => 6,
            Self::ObjectDescriptor => 7,
            Self::TeletexString => 20,
            Self::VideotexString => 21,
            Self::GraphicString => 25,
            Self::GeneralString => 27,
            Self::Real => 9,
            Self::Enumerated => 10,
            Self::RelativeOid => 13,
            Self::Time => 14,
            Self::OidIri => 35,
            Self::RelativeOidIri => 36,
            Self::CharacterString(kind) => kind.tag(),
            Self::UtcTime => 23,
            Self::GeneralizedTime => 24,
            Self::Date => 31,
            Self::TimeOfDay => 32,
            Self::DateTime => 33,
            Self::Duration => 34,
        }
    }

    /// Validates canonical contents octets (not a TLV), without normalizing.
    /// The octet ceiling is checked before any data-dependent scan.
    pub fn from_contents(
        self,
        contents: &[u8],
        max_octets: usize,
    ) -> Result<BasicValue<'_>, BasicError> {
        if contents.len() > max_octets {
            return Err(BasicError::ContentsLimit);
        }
        match self {
            Self::Boolean => value::boolean_contents(contents).map(|_| ()),
            Self::Integer | Self::Enumerated => {
                CanonicalInteger::from_contents(contents).map(|_| ())
            }
            Self::BitString => bit_string::bit_contents(contents).map(|_| ()),
            Self::OidIri | Self::RelativeOidIri => {
                brynja_encoding_asn1::iri::validate(contents, self == Self::OidIri)
                    .map_err(|_| Asn1Error::InvalidOidIri)
            }
            Self::Real => real::parse(contents).map(|_| ()),
            Self::GraphicString
            | Self::ObjectDescriptor
            | Self::GeneralString
            | Self::TeletexString
            | Self::VideotexString => {
                registered::ordinary(self, contents)?;
                Ok(())
            }
            Self::Null if !contents.is_empty() => return Err(BasicError::InvalidNull),
            Self::OctetString | Self::Null => Ok(()),
            Self::ObjectIdentifier | Self::RelativeOid => {
                brynja_encoding_asn1::number::validate_groups_unbounded(contents)
                    .map_err(|_| Asn1Error::InvalidObjectIdentifier)
            }
            Self::CharacterString(kind) => {
                brynja_encoding_asn1::text::valid_transfer(kind.repertoire(), contents)
                    .then_some(())
                    .ok_or(Asn1Error::InvalidCharacterString)
            }
            Self::UtcTime => time::UtcTime::from_contents(contents).map(|_| ()),
            Self::GeneralizedTime => time::GeneralizedTime::validate_standalone(contents),
            Self::Date => time::useful::date(contents),
            Self::TimeOfDay => time::useful::time_of_day(contents),
            Self::DateTime => time::useful::date_time(contents),
            Self::Duration => duration::validate(contents),
            Self::Time => general_time::validate(contents),
        }
        .map_err(BasicError::Value)?;
        Ok(BasicValue {
            kind: self,
            contents,
            agreement: false,
        })
    }

    /// Decodes exactly one value of the requested type. Rejects a different
    /// class, tag or form, trailing bytes, and noncanonical contents.
    /// No wire input is repaired. Work is linear in the admitted frame size.
    pub fn decode_exact<const STACK: usize>(
        self,
        wire: &[u8],
        limits: DerLimits,
    ) -> Result<BasicValue<'_>, BasicError> {
        let contents = self.primitive_contents::<STACK>(wire, limits)?;
        self.from_contents(contents, limits.value_bytes())
    }

    fn primitive_contents<const STACK: usize>(
        self,
        wire: &[u8],
        limits: DerLimits,
    ) -> Result<&[u8], BasicError> {
        let mut reader = Reader::<STACK>::new(wire, limits).map_err(BasicError::Framing)?;
        let Some(DerEvent::Primitive(element) | DerEvent::ConstructedStart(element)) =
            reader.next_event().map_err(BasicError::Framing)?
        else {
            return Err(BasicError::MissingValue);
        };
        super::require_primitive(element, self.tag()).map_err(BasicError::Value)?;
        if element.encoded().len() != wire.len() {
            return Err(BasicError::TrailingData);
        }
        Ok(element.contents())
    }
}

/// Validated public contents together with their exact universal type.
/// Wide integers and base-128 OID groups are retained as borrowed octets.
///
/// ```
/// use brynja_encoding_der::{BasicType, BasicValue, DerLimits};
/// # fn example() -> Result<(), &'static str> {
/// let limits = DerLimits::builder().input_bytes(16).map_err(|_| "limit")?
///     .depth(1).map_err(|_| "limit")?.nodes(1).map_err(|_| "limit")?
///     .children(1).map_err(|_| "limit")?.identifier_octets(1).map_err(|_| "limit")?
///     .length_octets(1).map_err(|_| "limit")?.value_bytes(14).map_err(|_| "limit")?
///     .work(16).map_err(|_| "limit")?.build().map_err(|_| "limit")?;
/// // Construction may explicitly normalize; decoding never does.
/// let value = BasicValue::normalize_integer(&[0, 0, 0x80], 3).map_err(|_| "integer")?;
/// let mut wire = [0; 4];
/// value.plan::<1>(limits).map_err(|_| "plan")?.write_exact(&mut wire).map_err(|_| "write")?;
/// assert_eq!(wire, [2, 2, 0, 0x80]);
/// let read = BasicType::Integer.decode_exact::<1>(&wire, limits).map_err(|_| "decode")?;
/// assert_eq!(read.contents(), &[0, 0x80]);
/// # Ok(()) }
/// # assert_eq!(example(), Ok(()));
/// ```
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BasicValue<'a> {
    kind: BasicType,
    contents: &'a [u8],
    agreement: bool,
}

impl<'a> BasicValue<'a> {
    /// Constructs the canonical DER representation of a logical BOOLEAN.
    #[must_use]
    pub const fn boolean(value: bool) -> Self {
        Self {
            kind: BasicType::Boolean,
            contents: if value { &[0xff] } else { &[0] },
            agreement: false,
        }
    }

    /// Strips only redundant sign extension from a nonempty, signed big-endian
    /// two's-complement INTEGER. For instance, `[0x80]` means −128, not +128.
    /// For an unsigned modulus, serial or signature component, use
    /// [`Self::unsigned_integer`]; this function never supplies a positive sign.
    /// The ceiling applies to the original input, not just the shortened result.
    pub fn normalize_integer(mut signed: &'a [u8], max_octets: usize) -> Result<Self, BasicError> {
        if signed.len() > max_octets {
            return Err(BasicError::ContentsLimit);
        }
        while let Some((&first, rest)) = signed.split_first() {
            if !rest
                .first()
                .is_some_and(|&second| brynja_encoding_asn1::number::redundant_sign(first, second))
            {
                break;
            }
            signed = rest;
        }
        BasicType::Integer.from_contents(signed, max_octets)
    }

    /// Constructs a nonnegative INTEGER from a nonempty unsigned big-endian
    /// magnitude. Removes leading zeroes, preserving one octet for zero, and
    /// supplies a zero sign octet when the first significant bit is set.
    /// Both the original and canonical contents must fit `max_octets`.
    /// Uses only the necessary prefix of public caller workspace. On error
    /// the entire workspace is unchanged. No PKI range or positivity check.
    pub fn unsigned_integer(
        mut magnitude: &[u8],
        max_octets: usize,
        workspace: &'a mut [u8],
    ) -> Result<Self, BasicError> {
        if magnitude.len() > max_octets {
            return Err(BasicError::ContentsLimit);
        }
        while let [0, rest @ ..] = magnitude {
            if rest.is_empty() {
                break;
            }
            magnitude = rest;
        }
        let first = magnitude
            .first()
            .ok_or(BasicError::Value(Asn1Error::InvalidInteger))?;
        let pad = usize::from(first & 0x80 != 0);
        let len = magnitude
            .len()
            .checked_add(pad)
            .filter(|&n| n <= max_octets)
            .ok_or(BasicError::ContentsLimit)?;
        let contents = workspace
            .get_mut(..len)
            .ok_or(BasicError::WorkspaceTooSmall)?;
        let (prefix, payload) = contents
            .split_at_mut_checked(pad)
            .ok_or(BasicError::WorkspaceTooSmall)?;
        // len = pad + magnitude.len(); both borrows and all checks precede writing.
        prefix.fill(0);
        payload.copy_from_slice(magnitude);
        Ok(Self {
            kind: BasicType::Integer,
            contents,
            agreement: false,
        })
    }

    /// The universal type, not the validation profile. See [`Self::uses_agreement`].
    #[must_use]
    pub const fn kind(self) -> BasicType {
        self.kind
    }

    /// Whether validation used a nonstandard GeneralString or VideotexString
    /// agreement, even if these particular bytes also fit the ordinary grammar.
    /// Tightening only the work limit is not an agreement. This flag affects
    /// equality but is not encoded in DER and does not identify the agreement.
    /// At a protocol boundary, revalidate under the receiver's required profile.
    #[must_use]
    pub const fn uses_agreement(self) -> bool {
        self.agreement
    }

    /// Exact canonical contents, excluding identifier and length.
    #[must_use]
    pub const fn contents(self) -> &'a [u8] {
        self.contents
    }

    /// Measures the typed value and binds the validated bytes to its plan.
    pub fn plan<const STACK: usize>(
        self,
        limits: DerLimits,
    ) -> Result<BasicWritePlan<'a, STACK>, DerWriteError> {
        let frame = DerFramePlan::measure(
            TagClass::Universal,
            self.kind.tag(),
            false,
            self.contents.len(),
            limits,
        )?;
        Ok(BasicWritePlan {
            frame,
            contents: self.contents,
            agreement: self.agreement,
        })
    }
}

/// Allocation-free writer for exactly one validated public primitive.
pub struct BasicWritePlan<'a, const STACK: usize> {
    frame: DerFramePlan<STACK>,
    contents: &'a [u8],
    agreement: bool,
}

impl<const STACK: usize> BasicWritePlan<'_, STACK> {
    /// The source value's [`BasicValue::uses_agreement`] flag, not part of the wire.
    #[must_use]
    pub const fn uses_agreement(&self) -> bool {
        self.agreement
    }

    /// Required size including tag and length.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.frame.encoded_len()
    }

    /// Commits the entire value; any error leaves the destination unchanged.
    pub fn write_exact(&self, destination: &mut [u8]) -> Result<(), DerWriteError> {
        self.frame.write_exact(self.contents, destination)
    }
}
