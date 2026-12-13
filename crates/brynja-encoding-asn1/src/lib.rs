//! Wire-independent ASN.1 building blocks shared by the DER and BER codecs.
//!
//! These checks operate on identifiers and complete contents, not TLVs.
//! A caller must separately select the type, framing, bounds and profile.
//! No choice of a string repertoire is inferred from untrusted input.
#![no_std]
#![forbid(unsafe_code)]

mod identifier;
pub use identifier::{TagClass, TagError, high_tag_digit, identifier_parts};
pub mod iri;
pub mod iso2022;
pub mod number;
pub mod text;
