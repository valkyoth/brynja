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
//!
//! Optimized Linux x86-64 checks cover owner and scratch clearing calls for
//! both families. The HKDF timing results cover only SHA-2, not SHA-3.

#![forbid(unsafe_code)]

mod derive;
pub use brynja_mac_hmac::{
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256,
};
pub use derive::{Algorithm, DerivedKey, Error, Prk};

mod tls_sealed {
    pub trait Label {}
    impl Label for super::Sha224 {}
    impl Label for super::Sha256 {}
    impl Label for super::Sha384 {}
    impl Label for super::Sha512 {}
    impl Label for super::Sha512_224 {}
    impl Label for super::Sha512_256 {}
}

/// Sealed set of six SHA-2 identities supported by both label helpers.
/// This bound permits label framing, not cipher-suite selection. For example,
/// [RFC 8446 suites](https://www.rfc-editor.org/rfc/rfc8446#appendix-B.4)
/// specify SHA-256 or SHA-384; callers must enforce the negotiated hash.
///
/// ```compile_fail,E0277
/// use brynja_crypto::hkdf::{Sha3_256, TlsLabelAlgorithm};
/// fn require<A: TlsLabelAlgorithm>() {}
/// require::<Sha3_256>();
/// ```
pub trait TlsLabelAlgorithm: Algorithm + tls_sealed::Label {}
impl<A: Algorithm + tls_sealed::Label> TlsLabelAlgorithm for A {}

mod parameters;
pub use parameters::{ExpansionLength, ParameterError, Tls13Label};
