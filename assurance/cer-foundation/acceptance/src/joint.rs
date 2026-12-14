//! One schema per row, tested independently rather than by fallback.
use crate::{LIMITS, answer, canonical, cer};
#[cfg(not(feature = "joint"))]
use brynja::ber;
#[cfg(feature = "joint")]
use brynja_encoding_ber as ber;
use brynja_encoding_der as der;

const BER: ber::DecodeLimits = ber::DecodeLimits {
    framing: ber::BerLimits {
        input_bytes: 4096,
        depth: 6,
        nodes: 32,
        work: 8192,
    },
    value_bytes: 3072,
    work: 32768,
};

fn limits() -> der::DerLimits {
    der::DerLimits::builder()
        .input_bytes(4096)
        .unwrap()
        .depth(6)
        .unwrap()
        .nodes(32)
        .unwrap()
        .children(16)
        .unwrap()
        .identifier_octets(4)
        .unwrap()
        .length_octets(4)
        .unwrap()
        .value_bytes(3072)
        .unwrap()
        .work(32768)
        .unwrap()
        .build()
        .unwrap()
}

#[cfg_attr(test, test)]
pub fn syntax_selection() {
    let long = [0x61; 1001];
    let mut flat = [0x61; 1005];
    flat[..4].copy_from_slice(&[4, 0x82, 3, 233]);
    let split = canonical::octets();
    // (wire, value, BER, DER, CER), including a malformed fragment.
    for (wire, payload, b, d, c) in [
        (&[4, 1, 0x61][..], &long[..1], true, true, true),
        (&[4, 0x81, 1, 0x61], &long[..1], true, false, false),
        (&[0x24, 3, 4, 1, 0x61], &long[..1], true, false, false),
        (&flat, &long, true, true, false),
        (&split, &long, true, false, true),
        (&[0x24, 0x80, 2, 1, 0x61, 0, 0], &[], false, false, false),
    ] {
        let mut assembly = [0; 1001];
        let bv = ber::BasicType::OctetString.decode_exact::<6>(wire, BER, &mut assembly);
        assert_eq!(bv.ok().map(|v| v.payload()), b.then_some(payload));
        let dv = der::BasicType::OctetString.decode_exact::<6>(wire, limits());
        assert_eq!(dv.ok().map(|v| v.contents()), d.then_some(payload));
        let cv = cer::BasicType::OctetString.decode_exact::<6>(wire, LIMITS, &mut assembly);
        assert_eq!(cv.ok().map(|v| v.payload()), c.then_some(payload));
    }

    let mut dest = [0; 1005];
    der::BasicType::OctetString
        .from_contents(&long, 1001)
        .unwrap()
        .plan::<6>(limits())
        .unwrap()
        .write_exact(&mut dest)
        .unwrap();
    answer("der-flat", &dest, &flat);
    dest.fill(0);
    ber::schema::Schema::basic(ber::BasicType::OctetString)
        .prepare::<6>(
            ber::schema::Input::Primitive(&long),
            BER,
            &mut [0; 1005],
            &mut [ber::schema::Slot::EMPTY],
            &mut [],
        )
        .unwrap()
        .write_exact(&mut dest)
        .unwrap();
    answer("ber-flat", &dest, &flat);
}

#[cfg_attr(test, test)]
pub fn sequence_forms() {
    let bi = ber::schema::Schema::basic(ber::BasicType::Integer);
    let di = der::schema::Schema::primitive(der::BasicType::Integer);
    let ci = cer::schema::Schema::basic(cer::BasicType::Integer);
    let b = bi.sequence_of(1, 3).unwrap();
    let d = di.sequence_of(1, 3).unwrap();
    let c = ci.sequence_of(1, 3).unwrap();
    let dl = der::schema::Limits {
        der: limits(),
        work: 32768,
    };
    for (wire, valid_ber, valid_der, valid_cer) in [
        (&[0x30, 3, 2, 1, 42][..], true, true, false),
        (&[0x30, 128, 2, 1, 42, 0, 0], true, false, true),
        (&[0x30, 0x81, 3, 2, 1, 42], true, false, false),
        (&[0x30, 128, 2, 1, 42, 0], false, false, false),
    ] {
        assert_eq!(
            b.decode_exact::<6>(wire, BER, &mut [ber::schema::Slot::EMPTY; 4], &mut [])
                .is_ok(),
            valid_ber
        );
        assert_eq!(
            d.decode_exact::<6>(wire, dl, &mut [der::schema::Slot::EMPTY; 4])
                .is_ok(),
            valid_der
        );
        assert_eq!(
            c.decode_exact::<6>(wire, LIMITS, &mut [cer::schema::Slot::EMPTY; 4], &mut [])
                .is_ok(),
            valid_cer
        );
    }
}
