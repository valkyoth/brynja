//! Bounded incremental BER decoding for public bytes.
//!
//! Use [`decode_exact`] for a slice or [`Reader`] across input chunks.
//! Framing does not validate typed contents or authorize processing. For
//! signed data, keep the exact original bytes and apply the protocol's rules.
//!
//! To check a value, select a [`BasicType`] or describe it with [`schema::Schema`].
//! Only a finished typed document authorizes access to its checked nodes.
//! This crate never selects a string repertoire or an open type from a tag alone.
//!
//! ```
//! use brynja_encoding_ber::{BerLimits, Reader};
//!
//! let limits = BerLimits { input_bytes: 8, depth: 1, nodes: 2, work: 10 };
//! let wire = [0x30, 0x80, 4, 2, 0, 0, 0, 0];
//! let mut reader = Reader::<1>::new(limits)?;
//! reader.feed(&wire[..7])?; // first byte of the terminator
//! reader.feed(&wire[7..])?;
//! let root = reader.finish()?;
//! assert_eq!(root.encoded(), 0..8);
//! assert_eq!(root.contents(), 2..6); // includes the child's two zero data bytes
//! # Ok::<(), brynja_encoding_ber::BerError>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]

pub use brynja_encoding_asn1::TagClass;
pub use brynja_encoding_asn1::text::CharacterStringKind;

mod basic;
mod frame;
mod header;
mod limits;
mod reader;
pub mod schema;

pub use basic::{
    BasicType, BasicValue, Bits, Clock, Date, DecimalForm, DurationComponent, GeneralStringProfile,
    OidArcs, Real, RealBase, Temporal, VideotexReentry, VideotexStringProfile,
};
pub use frame::{BerEvent, BerFrame, BerHeader, BerLength, Tag};
pub use limits::{BerError, BerLimit, BerLimits, DecodeError, DecodeLimits};
pub use reader::Reader;

/// Validate exactly one complete BER frame, without selecting a schema.
/// This checks framing, **not** type-specific contents, signatures or DER.
pub fn decode_exact<const STACK: usize>(
    input: &[u8],
    limits: BerLimits,
) -> Result<BerFrame, BerError> {
    if input.len() > limits.input_bytes {
        return Err(BerError::Limit(BerLimit::InputBytes));
    }
    let mut reader = Reader::<STACK>::new(limits)?;
    reader.feed(input)?;
    reader.finish()
}
