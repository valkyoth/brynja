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


const TYPED: ber::DecodeLimits = ber::DecodeLimits {
    framing: LIMITS,
    value_bytes: 4096,
    work: 8192,
};

#[test]
fn boolean_value_and_der_membership_are_independent() -> Result<(), &'static str> {
    use ber::schema::{Input, Schema, Slot};
    let limits = strict().map_err(|_| "limits")?;
    for b in 0..=u8::MAX {
        let wire = [1, 1, b];
        assert_eq!(super::ber_flag(&wire, TYPED), Ok(Some(b != 0)));
        assert_eq!(BasicType::Boolean.decode_exact::<8>(&wire, limits).is_ok(), matches!(b, 0 | 255));
        let mut public = [0; 3];
        Schema::basic(ber::BasicType::Boolean)
            .prepare::<8>(Input::Primitive(&[b]), TYPED, &mut [0; 3], &mut [Slot::EMPTY], &mut [])
            .map_err(|_| "BER preparation")?
            .write_exact(&mut public).map_err(|_| "BER commit")?;
        assert_eq!(public, wire);
        let mut canonical = [0; 3];
        der::BasicValue::boolean(b != 0).plan::<8>(limits).map_err(|_| "DER plan")?
            .write_exact(&mut canonical).map_err(|_| "DER commit")?;
        assert_eq!(canonical, [1, 1, if b == 0 { 0 } else { 255 }]);
    }
    Ok(())
}

#[test]
fn ber_scalar_alternatives_do_not_relax_der() -> Result<(), &'static str> {
    use ber::BasicType as B;
    let limits = strict().map_err(|_| "limits")?;
    for (basic, strict, wire) in [
        (B::BitString, BasicType::BitString, &[3, 2, 1, 1][..]),
        (B::OctetString, BasicType::OctetString, &[0x24, 2, 4, 0]),
        (B::Real, BasicType::Real, &[9, 3, 0x90, 1, 3]),
        (B::UtcTime, BasicType::UtcTime, b"\x17\x0b8201021200Z"),
        (B::GeneralizedTime, BasicType::GeneralizedTime, b"\x18\x0a1985110621"),
        (B::Duration, BasicType::Duration, b"\x1f\x22\x040Y1D"),
        (B::GeneralString, BasicType::GeneralString, b"\x1b\x04\x1b(BX"),
    ] {
        let mut scratch = [0; 24];
        let value = basic.decode_exact::<8>(wire, TYPED, &mut scratch).map_err(|_| "BER")?;
        assert_eq!(value.encoded(), wire);
        assert!(strict.decode_exact::<8>(wire, limits).is_err());
    }
    Ok(())
}
