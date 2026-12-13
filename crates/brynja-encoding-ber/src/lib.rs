//! Bounded incremental BER framing for public bytes.
//!
//! Use [`decode_exact`] for a slice or [`Reader`] across input chunks.
//! Framing does not validate typed contents or authorize processing. For
//! signed data, keep the exact original bytes and apply the protocol's rules.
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

mod frame;
mod header;
mod limits;
mod reader;

pub use frame::{BerEvent, BerFrame, BerHeader, BerLength, Tag};
pub use limits::{BerError, BerLimit, BerLimits};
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
