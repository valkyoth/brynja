//! Downstream cleanup probe. The adapter is not a dependency of DER or PKI.
#![no_std]
#![forbid(unsafe_code)]

use brynja_core::OwnedSecretRegion;
use brynja_encoding_der::{
    BasicType,
    schema::{
        Error, Limits, Schema,
        secret::{Destination, Input},
    },
};

/// Keep a concrete lifecycle for generated-code inspection. The API tests
/// separately check the bytes before the owner is dropped.
#[inline(never)]
pub fn write_and_clear(
    source: &OwnedSecretRegion<'_>,
    output: &mut [u8],
    limits: Limits,
) -> Result<(), Error> {
    let dest = Destination::new(output)?;
    let value = dest.encode::<4, 8>(
        Schema::primitive(BasicType::OctetString),
        Input::Primitive(source),
        limits,
    )?;
    drop(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use brynja_core::SecretRegionInitialization;
    use brynja_encoding_der::DerLimits;

    fn limits() -> Limits {
        let der = DerLimits::builder()
            .input_bytes(32)
            .unwrap()
            .depth(4)
            .unwrap()
            .nodes(8)
            .unwrap()
            .children(4)
            .unwrap()
            .identifier_octets(1)
            .unwrap()
            .length_octets(1)
            .unwrap()
            .value_bytes(30)
            .unwrap()
            .work(128)
            .unwrap()
            .build()
            .unwrap();
        Limits { der, work: 128 }
    }

    #[test]
    fn probe_clears_on_success_and_failure() {
        let mut bytes = [0; 2];
        let mut init = SecretRegionInitialization::begin(&mut bytes).unwrap();
        init.write(&[7, 9]).unwrap();
        let source = init.finish().unwrap();
        for size in 1..=5 {
            let mut out = [0xff; 5];
            assert_eq!(
                write_and_clear(&source, &mut out[..size], limits()).is_ok(),
                size == 4
            );
            assert_eq!(&out[..size], &([0; 5])[..size]);
        }
    }

    #[cfg(feature = "adapter")]
    #[test]
    fn explicit_adapter_handoff_preserves_independent_ownership() {
        use brynja_sanitization::{SanitizationError, SanitizedSecret};
        let input = SanitizedSecret::<2>::try_from_fn(|_| 7).unwrap();
        let mut bytes = [0; 2];
        let source = input.copy_into_brynja(&mut bytes).unwrap();
        let mut output = [0xaa; 4];
        let owner = Destination::new(&mut output)
            .unwrap()
            .encode::<4, 1>(
                Schema::primitive(BasicType::OctetString),
                Input::Primitive(&source),
                limits(),
            )
            .unwrap()
            .into_region();
        assert!(matches!(
            SanitizedSecret::<3>::try_copy_from_brynja(&owner),
            Err(SanitizationError::RegionLengthMismatch)
        ));
        let copy = SanitizedSecret::<4>::try_copy_from_brynja(&owner).unwrap();
        drop((owner, source));
        assert_eq!(output, [0; 4]);
        assert_eq!(bytes, [0; 2]);
        copy.inspect(|v| assert_eq!(v, &[4, 2, 7, 7]));
        copy.clear();
        input.clear();
    }
}
