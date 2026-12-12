//! Bounded DER framing, primitive codecs and explicit schemas for public data.
//! [`BasicType`] validates exactly one primitive; [`BasicValue`] writes it transactionally.
//! [`schema::Schema`] validates exactly one document against caller-declared types.
//! Opt into `secret-output` for the separate `schema::secret` output owner.
//! Framing alone does not validate schemas. No layer verifies signatures.
#![no_std]
#![forbid(unsafe_code)]

mod asn1;
mod der;
pub mod schema;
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
