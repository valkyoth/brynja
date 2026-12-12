//! Bounded DER framing and canonical basic value codecs for public data.
//! [`BasicType`] validates exactly one primitive; [`BasicValue`] writes it transactionally.
//! Framing preserves borrowed encodings; it does not validate schema or signatures.
#![no_std]
#![forbid(unsafe_code)]

mod asn1;
mod der;
mod writer;

pub use asn1::basic::{
    BasicError, BasicType, BasicValue, BasicWritePlan, GeneralStringProfile, RealParts,
    VideotexReentry, VideotexStringProfile,
};
pub use writer::{DerFramePlan, DerWriteError};

pub use asn1::{
    Asn1Error, BitString, CanonicalInteger, CanonicalSequence, CanonicalSet, CanonicalSetOf,
    CanonicalValue, CharacterString, CharacterStringKind, GeneralizedTime, IntegerValueError,
    ObjectIdentifier, ObjectIdentifierArcs, OctetString, UtcTime,
};
pub use der::{
    DerElement, DerError, DerEvent, DerLimit, DerLimitBuildError, DerLimits, DerLimitsBuilder,
    Reader, Tag, TagClass,
};
