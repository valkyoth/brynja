//! Bounded DER framing and canonical ASN.1 value readers for public inputs.
//! Framing preserves borrowed encodings; it does not validate schema or signatures.
#![no_std]
#![forbid(unsafe_code)]

mod asn1;
mod der;

pub use asn1::{
    Asn1Error, BitString, CanonicalInteger, CanonicalSequence, CanonicalSet, CanonicalSetOf,
    CanonicalValue, CharacterString, CharacterStringKind, GeneralizedTime, IntegerValueError,
    ObjectIdentifier, ObjectIdentifierArcs, OctetString, UtcTime,
};
pub use der::{
    DerElement, DerError, DerEvent, DerLimit, DerLimitBuildError, DerLimits, DerLimitsBuilder,
    Reader, Tag, TagClass,
};
