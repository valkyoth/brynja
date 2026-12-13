//! Wire-independent ASN.1 building blocks shared by the DER and BER codecs.
//!
//! These checks operate on identifiers and complete contents, not TLVs.
//! A caller must separately select the type, framing, bounds and profile.
//! No choice of a string repertoire is inferred from untrusted input.
//! ISO 2022 state and individual operand readers are reserved for the
//! codecs. Applications should select a complete codec and string type.
//!
//! ```compile_fail
//! use brynja_encoding_asn1::iso2022::G0;
//! ```
#![no_std]
#![forbid(unsafe_code)]

mod identifier;
pub use identifier::{TagClass, TagError, high_tag_digit, identifier_parts};
pub mod iri;
mod iso2022;
pub mod number;
pub mod text;
mod time;

/// Implementation bridge for the exact-version Brynja codecs only.
/// This is public for cross-crate access, not an application validator.
#[doc(hidden)]
pub mod __codec {
    pub use super::iso2022::*;
    /// Calendar and time notation shared by both codecs.
    pub mod time {
        pub use crate::time::*;
    }
}
