//! Portable HKDF over six SHA-2 and four fixed-output SHA-3 HMAC identities.
//!
//! Select an [`Algorithm`](crate::hkdf::Algorithm) explicitly for [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)
//! Extract/Expand. For example, use [`Prk::<Sha3_256>::extract`](crate::hkdf::Prk::extract) for a new
//! design that specifies SHA3-256. Never substitute a different hash for an
//! existing protocol or stored format, even when the output widths match.
//! No default hash, SHAKE, legacy hash or downstream plug-in is admitted.
//!
//! The [RFC 8446 §7.1](https://www.rfc-editor.org/rfc/rfc8446#section-7.1)
//! label methods retain their original SHA-2 bound, [`TlsLabelAlgorithm`](crate::hkdf::TlsLabelAlgorithm).
//! This is a framing helper, not TLS or HPKE suite selection.
//!
//! PRKs and output use caller-backed clearing owners, without allocation.
//! Caller copies, forgotten owners, compiler spills/moves, paging, aborts and
//! process termination are outside Drop-based cleanup. This is not protected
//! memory. Protocols remain responsible for input entropy and domain separation;
//! HKDF is not password hashing. TLS labels do not implement a TLS key schedule.

#![forbid(unsafe_code)]

mod derive;
pub use brynja_mac_hmac::{
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256,
};
pub use derive::{Algorithm, DerivedKey, Error, Prk};

/// Original six SHA-2 identities supported by both TLS label helpers.
/// Generic wrappers that use these helpers must use this narrower bound.
/// A protocol must still enforce the hash required by its negotiated suite.
pub trait TlsLabelAlgorithm: Algorithm {}
impl TlsLabelAlgorithm for Sha224 {}
impl TlsLabelAlgorithm for Sha256 {}
impl TlsLabelAlgorithm for Sha384 {}
impl TlsLabelAlgorithm for Sha512 {}
impl TlsLabelAlgorithm for Sha512_224 {}
impl TlsLabelAlgorithm for Sha512_256 {}

mod parameters;
pub use parameters::{ExpansionLength, ParameterError, Tls13Label};
