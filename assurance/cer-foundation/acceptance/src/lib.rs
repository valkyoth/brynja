//! Package-external X.690 examples. Compile the same bodies for bare metal.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(any(feature = "facade", feature = "facade-secret"))]
use brynja::cer;
#[cfg(feature = "direct")]
use brynja_encoding_cer as cer;

#[cfg(feature = "facade-secret")]
use brynja::core as regions;
#[cfg(feature = "direct-secret")]
use brynja_core as regions;

#[cfg(not(feature = "baseline"))]
pub mod canonical;
#[cfg(any(feature = "direct-secret", feature = "facade-secret"))]
pub mod guarded;
#[cfg(any(feature = "joint", feature = "joint-facade", feature = "joint-secret"))]
pub mod joint;

#[cfg(not(feature = "baseline"))]
const LIMITS: cer::DecodeLimits = cer::DecodeLimits {
    framing: cer::CerLimits {
        input_bytes: 4096,
        depth: 6,
        nodes: 32,
        work: 8192,
    },
    value_bytes: 3072,
    work: 32768,
};

// Public examples only. Match both the writer output and the exact fixed
// reader input to a second implementation outside this Rust process.
#[cfg(not(feature = "baseline"))]
fn answer(label: &str, wire: &[u8], expected: &[u8]) {
    assert_eq!(wire, expected, "{label}");
    #[cfg(test)]
    {
        extern crate std;
        std::println!("X690-WIRE {label} {wire:02x?}");
    }
}

#[cfg(any(feature = "baseline", feature = "facade", feature = "facade-secret"))]
#[cfg_attr(test, test)]
pub fn strict_pki() {
    use brynja::pki::{DerError, DerLimits, Reader};
    let der = DerLimits::builder()
        .input_bytes(128)
        .unwrap()
        .depth(6)
        .unwrap()
        .nodes(16)
        .unwrap()
        .children(8)
        .unwrap()
        .identifier_octets(4)
        .unwrap()
        .length_octets(4)
        .unwrap()
        .value_bytes(64)
        .unwrap()
        .work(2048)
        .unwrap()
        .build()
        .unwrap();
    // This is a valid, empty CER SEQUENCE. The PKI reader remains DER.
    for (wire, err) in [
        (b"\x30\x80\0\0".as_slice(), DerError::IndefiniteLength),
        (b"\x04\x81\x01A", DerError::NonMinimalLength),
    ] {
        assert_eq!(
            Reader::<6>::new(wire, der).unwrap().next_event().err(),
            Some(err)
        );
    }
    assert!(
        Reader::<6>::new(&[2, 1, 42], der)
            .unwrap()
            .next_event()
            .is_ok()
    );
}
