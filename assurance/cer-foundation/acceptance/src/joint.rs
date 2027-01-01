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

/// All 52 assigned JIS C 6225 CEX commands in one GeneralString. End
/// with a 5 x 3 unpacked character pattern. Its SCP parameter list is
/// split between CER fragments; the six nibbles belong to the CPT.
#[cfg_attr(test, test)]
pub fn jis_c6225() {
    let dp = der::GeneralStringProfile::STANDARD.with_jis_c6225_cex();
    let bp = ber::GeneralStringProfile::STANDARD.with_jis_c6225_cex();
    let cp = cer::GeneralStringProfile::STANDARD.with_jis_c6225_cex();
    let bs = ber::schema::Schema::general_string(bp);
    let cs = cer::schema::Schema::general_string(cp);
    let mut body = [b'A'; 1011];
    // Each identifier once, with SCP and CPT reserved for the boundary.
    let commands = b"\x1b!F\x1c!q\x1c\x22ar\x1c#abct\x1c$p\x1c%p\x1c&u\x1c'!p\
        \x1c(cy\x1c)abcp\x1c*g!w\x1c+v\x1c,hx\x1c-adq\x1c.ct\x1c/ar\
        \x1c1!q\x1c3qAB\x1c4r\
        \x1c@\x1cA\x1cB\x1cC\x1cD\x1cE\x1cF\x1cG\x1cH\x1cI\x1cJ\x1cK\
        \x1cLx\x1cM\x1cNx\x1cO\x1cPx\x1cQ\x1cRxy\x1cS\x1cTx\x1cU\x1cVx\x1cW\
        \x1cXx\x1cY\x1cZABC\x1c[\x1c\\AB\x1c]\x1c^x\x1c_xy";
    body[..commands.len()].copy_from_slice(commands);
    body[997..].copy_from_slice(b"\x1c0es\x1c2pA01234?");
    let mut seen = [false; 256];
    for pair in body.windows(2).filter(|pair| pair[0] == 0x1c) {
        let id = usize::from(pair[1]);
        assert!(matches!(id, 0x21..=0x34 | 0x40..=0x5f) && !seen[id]);
        seen[id] = true;
    }
    assert_eq!(seen.into_iter().filter(|v| *v).count(), 52);
    let mut flat = [0; 1015];
    flat[..4].copy_from_slice(&[27, 0x82, 3, 243]);
    flat[4..].copy_from_slice(&body);
    let mut split = [0; 1021];
    split[..6].copy_from_slice(&[0x3b, 0x80, 4, 0x82, 3, 232]);
    split[6..1006].copy_from_slice(&body[..1000]);
    split[1006..1008].copy_from_slice(&[4, 11]);
    split[1008..1019].copy_from_slice(&body[1000..]);

    let mut assembly = [0; 1011];
    assert!(
        der::BasicType::GeneralString
            .decode_exact::<6>(&flat, limits())
            .is_err()
    );
    assert!(
        ber::BasicType::GeneralString
            .decode_exact::<6>(&split, BER, &mut assembly)
            .is_err()
    );
    assert!(
        cer::BasicType::GeneralString
            .decode_exact::<6>(&split, LIMITS, &mut assembly)
            .is_err()
    );
    assert!(dp.decode_exact::<6>(&split, limits()).is_err());
    assert!(
        cs.decode_exact::<6>(
            &flat,
            LIMITS,
            &mut [cer::schema::Slot::EMPTY],
            &mut assembly
        )
        .is_err()
    );

    let dv = dp.decode_exact::<6>(&flat, limits()).unwrap();
    assert!(dv.uses_agreement());
    assert_eq!(dv.contents(), body);
    let mut dest = [0xa5; 1015];
    let plan = dp
        .from_contents(&body, body.len())
        .unwrap()
        .plan::<6>(limits())
        .unwrap();
    assert!(plan.write_exact(&mut dest[..1014]).is_err());
    assert_eq!(dest, [0xa5; 1015]);
    plan.write_exact(&mut dest).unwrap();
    assert_eq!(dest, flat);

    for wire in [&split[..], &flat[..]] {
        let mut slots = [ber::schema::Slot::EMPTY];
        let doc = bs
            .decode_exact::<6>(wire, BER, &mut slots, &mut assembly)
            .unwrap();
        let value = doc.node(0).unwrap().value().unwrap();
        assert!(value.uses_agreement());
        assert_eq!(value.payload(), body);
    }
    dest.fill(0);
    bs.prepare::<6>(
        ber::schema::Input::Primitive(&body),
        BER,
        &mut [0; 1015],
        &mut [ber::schema::Slot::EMPTY],
        &mut [],
    )
    .unwrap()
    .write_exact(&mut dest)
    .unwrap();
    assert_eq!(dest, flat);

    let mut slots = [cer::schema::Slot::EMPTY];
    let doc = cs
        .decode_exact::<6>(&split, LIMITS, &mut slots, &mut assembly)
        .unwrap();
    let value = doc.node(0).unwrap().value().unwrap();
    assert!(value.uses_agreement());
    assert_eq!(value.payload(), body);
    let mut stage = [0; 1021];
    for valid in [true, false] {
        let result = cs.prepare::<6>(
            cer::schema::Input::Primitive(&body),
            LIMITS,
            &mut stage,
            cer::schema::Workspace {
                slots: &mut slots,
                scratch: &mut assembly,
                order: &mut [],
            },
        );
        if valid {
            assert_eq!(result.unwrap().encoded(), split);
            // Change the final nibble into an ordinary (otherwise valid) graphic.
            body[1010] = b'@';
            flat[1014] = b'@';
            split[1018] = b'@';
        } else {
            assert!(result.is_err());
        }
    }
    assert!(
        cs.decode_exact::<6>(&split, LIMITS, &mut slots, &mut assembly)
            .is_err()
    );
    assert!(
        bs.decode_exact::<6>(&split, BER, &mut [ber::schema::Slot::EMPTY], &mut assembly)
            .is_err()
    );
    assert!(dp.decode_exact::<6>(&flat, limits()).is_err());
    assert!(dp.from_contents(&body, body.len()).is_err());
    assert!(
        bs.prepare::<6>(
            ber::schema::Input::Primitive(&body),
            BER,
            &mut [0; 1015],
            &mut [ber::schema::Slot::EMPTY],
            &mut [],
        )
        .is_err()
    );
}
