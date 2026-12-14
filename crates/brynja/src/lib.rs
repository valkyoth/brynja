//! Security-first, first-party Rust `no_std` cryptography and protocol facade.
//!
//! The [crypto] namespace includes SHA-3, SHAKE, all six named SHA-2 hashes,
//! cSHAKE, KMAC, TupleHash and ParallelHash, plus [HMAC](crypto::hmac) and
//! [HKDF](crypto::hkdf). Select [SHA3-256](crypto::hkdf::Sha3_256) explicitly
//! for HKDF in a design that specifies it. The TLS label helpers retain their
//! six SHA-2 identities. Legacy algorithms require separate crates.
//!
//! Enable `aes-gcm` or `chacha20poly1305` for detached authenticated encryption,
//! `gmac` for GMAC or `poly1305` for one-time authentication. Raw cipher and
//! universal-hash APIs require explicit features and are not AEADs.
//! [PKI](pki) re-exports a bounded DER reader. The `ber` and `cer` features
//! expose distinct codecs; neither changes the DER rules. Use the standalone
//! `brynja-encoding-der` crate for schema-directed DER writing.
//!
//! The [core] namespace supplies bounded cursors and workspaces, clearing
//! region owners, provider contracts, clocks and security outcomes. It is
//! not a validated FIPS module. [Protocol](protocol) handles TLS and DTLS
//! record envelopes, not a TLS connection, handshake or certificate validation.
//!
//! The `hazmat-aes-block` and `hazmat-chacha20` features expose raw AES
//! blocks and the IETF ChaCha20 stream. With `hazmat-aes-block`,
//! `external-key-provider` adds AES-128/192/256 adapter operations, not
//! a device driver. `general-sha512-t` adds nonstandard hash widths.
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
