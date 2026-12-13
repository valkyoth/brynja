//! Both codecs are in this packaged consumer. No feature is passed through DER.
use brynja_encoding_ber::{self as ber, BerLimits};
use brynja_encoding_der::{self as der, BasicError, BasicType, DerError, DerLimits};

const LIMITS: BerLimits = BerLimits {
    input_bytes: 4096,
    depth: 8,
    nodes: 128,
    work: 8192,
};

fn strict() -> Result<DerLimits, der::DerLimitBuildError> {
    DerLimits::builder()
        .input_bytes(4096)?
        .depth(4)?
        .nodes(128)?
        .children(128)?
        .identifier_octets(12)?
        .length_octets(9)?
        .value_bytes(4096)?
        .work(8192)?
        .build()
}

#[test]
fn ber_only_lengths_never_cross_the_der_or_pki_boundary() -> Result<(), &'static str> {
    let limits = strict().map_err(|_| "limits")?;
    for (wire, expected) in [
        (&[0x30, 0x80, 5, 0, 0, 0][..], DerError::IndefiniteLength),
        (&[4, 0x81, 1, 0x61], DerError::NonMinimalLength),
        (&[4, 0x82, 0, 1, 0x61], DerError::NonMinimalLength),
        (&[0x30, 0x81, 0], DerError::NonMinimalLength),
    ] {
        let root = super::ber_root(wire, LIMITS).map_err(|_| "BER")?;
        assert_eq!(wire.get(root.encoded()), Some(wire));
        let mut reader = der::Reader::<8>::new(wire, limits).map_err(|_| "DER")?;
        assert_eq!(reader.next_event().err(), Some(expected));
        assert_eq!(super::first(wire, limits).err(), Some(expected));
    }
    Ok(())
}

#[test]
fn framing_does_not_infer_a_type_or_an_agreement() -> Result<(), &'static str> {
    let limits = strict().map_err(|_| "limits")?;
    let noncanonical_true = &[1, 1, 1];
    let opaque = ber::decode_exact::<8>(noncanonical_true, LIMITS).map_err(|_| "BER")?;
    assert_eq!(
        noncanonical_true.get(opaque.contents()),
        Some([1].as_slice())
    );
    assert_eq!(
        BasicType::Boolean
            .decode_exact::<8>(noncanonical_true, limits)
            .err(),
        Some(BasicError::Value(der::Asn1Error::InvalidBoolean))
    );
    let t61 = &[20, 1, 0x1b];
    assert!(ber::decode_exact::<8>(t61, LIMITS).is_ok());
    assert!(
        BasicType::TeletexString
            .decode_exact::<8>(t61, limits)
            .is_err()
    );
    Ok(())
}
