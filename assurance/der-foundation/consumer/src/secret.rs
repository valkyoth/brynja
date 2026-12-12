//! External no_std consumer for the optional, typed DER destination.
use brynja_core::OwnedSecretRegion;
use brynja_encoding_der::{
    BasicType,
    schema::{
        Error, Limits, Schema,
        secret::{Destination, Encoded, Input},
    },
};

/// One private octet string. This does not select a key container format.
#[inline(never)]
pub fn octets<'a>(
    source: &OwnedSecretRegion<'_>,
    output: &'a mut [u8],
    limits: Limits,
) -> Result<Encoded<'a>, Error> {
    Destination::new(output)?.encode::<4, 1>(
        Schema::primitive(BasicType::OctetString),
        Input::Primitive(source),
        limits,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use brynja_core::SecretRegionInitialization;
    use brynja_encoding_der::{
        DerLimits,
        schema::{Field, Slot, secret::Child},
    };

    fn limits() -> Limits {
        let der = DerLimits::builder()
            .input_bytes(512)
            .unwrap()
            .depth(4)
            .unwrap()
            .nodes(8)
            .unwrap()
            .children(4)
            .unwrap()
            .identifier_octets(2)
            .unwrap()
            .length_octets(3)
            .unwrap()
            .value_bytes(500)
            .unwrap()
            .work(4096)
            .unwrap()
            .build()
            .unwrap();
        Limits { der, work: 4096 }
    }

    #[test]
    fn nested_private_octets_and_public_version() {
        let l = limits();
        let version = Schema::primitive(BasicType::Integer);
        let fields = [
            Field::required(version),
            Field::required(Schema::primitive(BasicType::OctetString)),
        ];
        let sequence = Schema::sequence(&fields).unwrap();
        let mut slots = [Slot::EMPTY];
        let public = version
            .decode_exact::<4>(&[2, 1, 0], l, &mut slots)
            .unwrap();
        let mut source = [0; 2];
        let mut init = SecretRegionInitialization::begin(&mut source).unwrap();
        init.write(&[0x12, 0x34]).unwrap();
        let region = init.finish().unwrap();
        let mut inner = [0xee; 4];
        let child = octets(&region, &mut inner, l).unwrap();
        let mut output = [0xaa; 9];
        let children = [Child::field(1, &child), Child::public(0, &public)];
        let value = Destination::new(&mut output)
            .unwrap()
            .encode::<4, 3>(sequence, Input::Children(&children), l)
            .unwrap()
            .into_region();
        drop((region, child));
        assert_eq!(source, [0; 2]);
        assert_eq!(inner, [0; 4]);
        assert_eq!(value.expose(), &[0x30, 7, 2, 1, 0, 4, 2, 0x12, 0x34]);
        drop(value);
        assert_eq!(output, [0; 9]);
    }

    #[test]
    fn long_form_and_late_failure() {
        let mut source = [0; 128];
        let mut init = SecretRegionInitialization::begin(&mut source).unwrap();
        init.write(&[7; 128]).unwrap();
        let region = init.finish().unwrap();
        let mut out = [0xff; 131];
        let mut l = limits();
        l.work = 131;
        assert_eq!(octets(&region, &mut out, l).err(), Some(Error::Work));
        assert_eq!(out, [0; 131]);
        let result = octets(&region, &mut out, limits()).unwrap().into_region();
        assert_eq!(&result.expose()[..3], &[4, 0x81, 0x80]);
        assert_eq!(&result.expose()[3..], &[7; 128]);
        drop(result);
        assert_eq!(out, [0; 131]);
    }
}
