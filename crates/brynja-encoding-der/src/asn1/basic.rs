//! Strict, public universal primitive codecs. No schema or key semantics.

use super::{Asn1Error, CanonicalInteger, bit_string, integer, object_identifier, value};
use crate::{DerError, DerEvent, DerFramePlan, DerLimits, DerWriteError, Reader, TagClass};

#[cfg(kani)]
mod proofs;
#[cfg(test)]
mod tests;

/// Universal primitive identity. ENUMERATED membership and named-bit-list
/// shortening depend on the ASN.1 schema and are not inferred here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BasicType {
    /// BOOLEAN.
    Boolean,
    /// Minimal signed two's-complement INTEGER.
    Integer,
    /// Unnamed BIT STRING (significant trailing zero bits are preserved).
    BitString,
    /// OCTET STRING.
    OctetString,
    /// NULL.
    Null,
    /// Absolute OBJECT IDENTIFIER with a packed first pair of arcs.
    ObjectIdentifier,
    /// ENUMERATED, carrying its associated signed integer, not its schema name.
    Enumerated,
    /// RELATIVE-OID with no packed first pair.
    RelativeOid,
}

/// Payload-free failure for a public primitive.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum BasicError {
    /// Framing or resource ceiling failure while reading.
    Framing(DerError),
    /// The input contains bytes beyond the requested single value.
    TrailingData,
    /// No value is present.
    MissingValue,
    /// NULL must have empty contents.
    InvalidNull,
    /// Tag, form, or canonical contents do not match the requested type.
    Value(Asn1Error),
}

impl BasicType {
    const fn tag(self) -> u64 {
        match self {
            Self::Boolean => 1,
            Self::Integer => 2,
            Self::BitString => 3,
            Self::OctetString => 4,
            Self::Null => 5,
            Self::ObjectIdentifier => 6,
            Self::Enumerated => 10,
            Self::RelativeOid => 13,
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
            return Err(BasicError::Framing(DerError::ValueLimit));
        }
        match self {
            Self::Boolean => value::boolean_contents(contents).map(|_| ()),
            Self::Integer | Self::Enumerated => {
                CanonicalInteger::from_contents(contents).map(|_| ())
            }
            Self::BitString => bit_string::bit_contents(contents).map(|_| ()),
            Self::Null if !contents.is_empty() => return Err(BasicError::InvalidNull),
            Self::OctetString | Self::Null => Ok(()),
            Self::ObjectIdentifier | Self::RelativeOid => {
                object_identifier::validate_groups(contents)
            }
        }
        .map_err(BasicError::Value)?;
        Ok(BasicValue {
            kind: self,
            contents,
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
        self.from_contents(element.contents(), limits.value_bytes())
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
}

impl<'a> BasicValue<'a> {
    /// Constructs the canonical DER representation of a logical BOOLEAN.
    #[must_use]
    pub const fn boolean(value: bool) -> Self {
        Self {
            kind: BasicType::Boolean,
            contents: if value { &[0xff] } else { &[0] },
        }
    }

    /// Strips only redundant signed extension octets from a nonempty integer.
    /// The ceiling applies to the original input, not just the shortened result.
    pub fn normalize_integer(mut signed: &'a [u8], max_octets: usize) -> Result<Self, BasicError> {
        if signed.len() > max_octets {
            return Err(BasicError::Framing(DerError::ValueLimit));
        }
        while let Some((&first, rest)) = signed.split_first() {
            if !rest
                .first()
                .is_some_and(|&second| integer::redundant_sign(first, second))
            {
                break;
            }
            signed = rest;
        }
        BasicType::Integer.from_contents(signed, max_octets)
    }

    /// The validated type (never inferred from contents alone).
    #[must_use]
    pub const fn kind(self) -> BasicType {
        self.kind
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
        })
    }
}

/// Allocation-free writer for exactly one validated public primitive.
pub struct BasicWritePlan<'a, const STACK: usize> {
    frame: DerFramePlan<STACK>,
    contents: &'a [u8],
}

impl<const STACK: usize> BasicWritePlan<'_, STACK> {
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
