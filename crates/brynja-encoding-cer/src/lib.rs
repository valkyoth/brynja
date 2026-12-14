//! Allocation-free ASN.1 Canonical Encoding Rules (CER) input and output.
//!
//! [Reader] and [decode_exact] report **framing only**. A complete frame
//! alone does not establish canonical contents or a valid application value.
//! Offsets refer to the original input, not a normalized copy.
//! Use [BasicType::decode_exact] for a known basic type, or
//! [schema::Schema::decode_exact] and [schema::Schema::decoder] for a trusted
//! schema. Only a successful typed decode checks the selected value rules.
//! Use [schema::Schema::prepare] or [BasicType::prepare] to stage public
//! output, then commit with [schema::Document::write_exact] or
//! [BasicValue::write_exact]. For provisional sink output see [stream].
//! The optional `secret-output` feature adds separate guarded binary
//! destinations. Public reading, staging and streaming do not clear buffers.
//!
//! ```
//! use brynja_encoding_cer::{CerLimits, Reader};
//! let limits = CerLimits { input_bytes: 8, nodes: 2, depth: 1, work: 10 };
//! let mut reader = Reader::<1>::new(limits)?;
//! reader.feed(&[0x30, 0x80, 4, 2, 0, 0, 0])?;
//! reader.feed(&[0])?;
//! let frame = reader.finish()?;
//! assert_eq!(frame.contents(), 2..6);
//! assert_eq!(frame.encoded(), 0..8);
//! # Ok::<(), brynja_encoding_cer::CerError>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]

pub use brynja_encoding_asn1::{TagClass, text::CharacterStringKind};
mod basic;
pub mod schema;
pub use basic::{
    BasicType, BasicValue, Bits, Clock, Date, GeneralStringProfile, OidArcs, Real, Temporal,
    VideotexReentry, VideotexStringProfile,
};
pub use schema::stream;
mod frame;
mod limits;
mod reader;
mod writer;
pub use writer::EncodeError;

/// Untyped framing for application, context-specific and private tags.
/// This checks structure only. Use [crate::schema::Schema::prepare] for
/// canonical values, including implicitly tagged ones.
pub mod raw {
    pub use crate::writer::FramePlan;
}

pub use frame::{CerEvent, CerFrame, CerHeader, Tag};
pub use limits::{CerError, CerLimit, CerLimits, DecodeError, DecodeLimits};
pub use reader::Reader;

/// Check the framing of exactly one object. No type is selected by the tag.
/// This cannot check segmentation, contents, field presence or ordering.
pub fn decode_exact<const STACK: usize>(
    input: &[u8],
    limits: CerLimits,
) -> Result<CerFrame, CerError> {
    if input.len() > limits.input_bytes {
        return Err(CerError::Limit(CerLimit::InputBytes));
    }
    let mut reader = Reader::<STACK>::new(limits)?;
    reader.feed(input)?;
    reader.finish()
}
