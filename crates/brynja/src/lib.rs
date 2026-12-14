//! Security-first, first-party Rust `no_std` cryptography and protocol facade.
//!
//! This release exposes all six complete portable FIPS 180-4 SHA-2 algorithms
//! and all six complete portable FIPS 202 SHA-3 and SHAKE functions through
//! distinct one-shot, streaming, and incremental-output APIs: [`crypto::sha224`],
//! [`crypto::sha256`], [`crypto::sha384`], [`crypto::sha512`],
//! [`crypto::sha512_224`], [`crypto::sha512_256`], [`crypto::sha3_224`], and
//! [`crypto::sha3_256`], [`crypto::sha3_384`], [`crypto::sha3_512`],
//! [`crypto::shake128`], and [`crypto::shake256`] plus their matching state,
//! digest, XOF-reader, canonical FIPS 202 arbitrary-bit input, and
//! arbitrary-bit SHAKE output types. Complete SP 800-185 encodings and
//! cSHAKE128/cSHAKE256, all four hardened KMAC/KMACXOF identities, and all four
//! TupleHash/TupleHashXOF identities with structural tuple-item APIs and all
//! four ParallelHash/ParallelHashXOF identities with allocation-free
//! sequential and caller-scheduled leaf APIs are also exposed through
//! [`crypto`]. Modern HMAC is exposed under [`crypto::hmac`]; portable HKDF
//! Extract/Expand and TLS 1.3 label framing for six standard SHA-2 identities
//! are exposed under [`crypto::hkdf`], using caller-backed clearing key owners.
//! Legacy HKDF-SHA-1 remains in a separate explicitly acknowledged crate and
//! is not re-exported here. HKDF qualification and scoped release review remain
//! pending; label framing is not a complete TLS key schedule.
//! It exposes checked
//! numeric/resource domains, transactional borrowed cursors, caller-owned
//! workspaces, secret-lifetime and owned-memory
//! foundations, fixed-width constant-time operations, provider capability
//! contracts with opaque exact-operation handles, and typed wall and monotonic
//! clocks. Pending certificate, external-signature, and accelerator operations
//! have an affine bounded lifecycle. An inert FIPS-aware architecture freezes
//! service, environment, SSP, self-test, and permanent-failure contracts
//! without implementing or claiming a validated module. Mandatory typed
//! security outcomes now bind exact decision domains to authoritative state,
//! including token-gated external-key destruction. Bounded observational
//! events duplicate those outcomes without gaining authority. Shared TLS and
//! DTLS record envelopes are now parsed and encoded independently of protocol
//! selection. A bounded borrowed DER reader exposes canonical framing and
//! values without schema-driven ASN.1 or X.509 semantics. This crate does not
//! provide a TLS connection API, device driver, or any cryptographic
//! algorithm outside the hash/MAC/KDF surfaces described above, portable
//! AES-GCM under `crypto::aes_gcm` and GMAC under `crypto::gmac` with the
//! respective default-off `aes-gcm` and `gmac` features, the explicit
//! `general-sha512-t` extension, raw AES blocks under `crypto::aes`
//! (`hazmat-aes-block`), and the raw IETF ChaCha20 stream under
//! `crypto::chacha20` (`hazmat-chacha20`). Neither raw cipher authenticates data.
//! Enable `poly1305` for the standalone one-time authenticator under
//! `crypto::poly1305`. This does not enable ChaCha20-Poly1305.
//! For authenticated encryption enable `chacha20poly1305` and use the sending
//! and receiving owners in `crypto::chacha20poly1305`.
//! A separate `external-key-provider` opt-in exposes reusable lifecycle contracts;
//! enabling both features adds AES-128/192/256 external-key operations, not an HSM driver.
//! AES-128 uses caller-backed clearing key/output owners;
//! it is not a mode, authenticated encryption or TLS integration, and its
//! compiler/side-channel qualification and independent review remain pending.
//! Default-off family execution and batch features
//! forward existing leaf APIs under [`crypto::sha2`], [`crypto::sha3`],
//! [`crypto::kmac`], [`crypto::tuplehash`] and [`crypto::parallelhash`]. They do
//! not enable hosted detection or change portable defaults. Cargo features do
//! not establish CPU support, secret provenance or independent verification.
//! Raw GHASH requires the explicit `hazmat-ghash` feature. It returns a secret
//! intermediate, not a public authentication tag.
//!
//! Choose the transfer syntax and schema **before** decoding. The optional
//! `ber` and `cer` features expose `brynja::ber` and `brynja::cer` independently.
//! Select `ber-secret-output` or `cer-secret-output` for guarded binary output.
//! Neither changes the strict DER reader in [`pki`]. Never retry a failed
//! canonical decode as BER.

#![no_std]

/// Whether this facade provides its complete planned protocol implementation.
///
/// This remains `false`; the exposed completed core foundations have explicit
/// flags.
pub const IMPLEMENTED: bool = false;

pub use brynja_core as core;
pub use brynja_crypto as crypto;
pub use brynja_pki as pki;
pub use brynja_protocol as protocol;
pub use brynja_tls as tls;

#[cfg(feature = "dtls")]
pub use brynja_dtls as dtls;
#[cfg(feature = "ber")]
pub use brynja_encoding_ber as ber;
#[cfg(feature = "cer")]
pub use brynja_encoding_cer as cer;
#[cfg(feature = "platform")]
pub use brynja_platform as platform;
#[cfg(feature = "quic")]
pub use brynja_quic_tls as quic_tls;

#[cfg(test)]
mod tests {
    #[cfg(feature = "hazmat-chacha20")]
    #[test]
    fn portable_chacha20_through_facade() -> Result<(), super::crypto::chacha20::Error> {
        // RFC 8439 Appendix A.1, test vector #1 (public inputs).
        let mut prefix = [0; 4];
        super::crypto::chacha20::ChaCha20::new(&[0; 32], [0; 12], 0)
            .apply_keystream_in_place(&mut prefix)?;
        assert_eq!(prefix, [0x76, 0xb8, 0xe0, 0xad]);
        Ok(())
    }

    #[test]
    fn facade_claims_only_completed_foundation_domains() {
        assert!(!::core::hint::black_box(super::IMPLEMENTED));
        assert!(::core::hint::black_box(
            super::core::READ_CURSOR_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::WRITE_CURSOR_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::WORKSPACE_ARENAS_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::SECRET_LIFETIME_CONTRACT_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::OWNED_MEMORY_ZEROIZATION_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::CONSTANT_TIME_FOUNDATION_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::PROVIDER_CONTRACTS_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::CPU_BACKEND_CONTRACT_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::CLOCK_CONTRACT_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::PENDING_OPERATION_LIFECYCLE_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::FIPS_AWARE_PROVIDER_ARCHITECTURE_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::SECURITY_OUTCOME_AUTHORITY_CONTRACT_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::core::SECURITY_EVENT_SCHEMA_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::protocol::TLS_DTLS_RECORD_FRAMING_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::pki::BOUNDED_DER_READER_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(super::crypto::SHA224_IMPLEMENTED));
        assert!(::core::hint::black_box(super::crypto::SHA256_IMPLEMENTED));
        assert!(::core::hint::black_box(super::crypto::SHA384_IMPLEMENTED));
        assert!(::core::hint::black_box(super::crypto::SHA512_IMPLEMENTED));
        assert!(::core::hint::black_box(
            super::crypto::SHA512_224_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::crypto::SHA512_256_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::crypto::SHA2_BIT_INPUT_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::crypto::SHA2_HARDENED_STATE_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(super::crypto::SHA3_224_IMPLEMENTED));
        assert!(::core::hint::black_box(super::crypto::SHA3_256_IMPLEMENTED));
        assert!(::core::hint::black_box(super::crypto::SHA3_384_IMPLEMENTED));
        assert!(::core::hint::black_box(super::crypto::SHA3_512_IMPLEMENTED));
        assert!(::core::hint::black_box(super::crypto::SHAKE128_IMPLEMENTED));
        assert!(::core::hint::black_box(super::crypto::SHAKE256_IMPLEMENTED));
        assert!(::core::hint::black_box(
            super::crypto::FIPS202_BIT_INPUT_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::crypto::FIPS202_BIT_OUTPUT_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::crypto::FIPS202_HARDENED_STATE_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(super::crypto::CSHAKE_IMPLEMENTED));
        assert!(::core::hint::black_box(super::crypto::KMAC_IMPLEMENTED));
        assert!(::core::hint::black_box(
            super::crypto::TUPLE_HASH_IMPLEMENTED
        ));
        assert!(::core::hint::black_box(
            super::crypto::PARALLEL_HASH_IMPLEMENTED
        ));
        assert_eq!(
            super::crypto::sha224(b"abc"),
            Ok(super::crypto::Sha224Digest::from_bytes([
                0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22, 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2,
                0x55, 0xb3, 0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7, 0xe3, 0x6c, 0x9d, 0xa7,
            ]))
        );
        let mut output = [];
        let cursor = super::core::WriteCursor::new(&mut output);
        assert_eq!(cursor.finish().map(|finished| finished.len()), Ok(0));
    }
}
