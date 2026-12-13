//! Typed BER content fixtures. All expected answers are independent of DER.
use brynja_encoding_ber::{
    BasicType::{self, *},
    BerLimits, DecimalForm, DecodeError as Error, DecodeLimits, Real as Parts, RealBase,
    schema::{Schema, Slot},
};

const LIMITS: DecodeLimits = DecodeLimits {
    framing: BerLimits {
        input_bytes: 4096,
        depth: 8,
        nodes: 256,
        work: 8192,
    },
    value_bytes: 2048,
    work: 16384,
};

fn tlv(kind: BasicType, bytes: &[u8]) -> Vec<u8> {
    let n = u8::try_from(kind.tag()).unwrap_or_default();
    let mut wire = if n < 31 { vec![n] } else { vec![31, n] };
    // Two redundant length octets are deliberate for every short input.
    let len = u16::try_from(bytes.len()).unwrap_or_default();
    wire.extend([0x83, 0]);
    wire.extend(len.to_be_bytes());
    wire.extend(bytes);
    wire
}

fn cases(kind: BasicType, yes: &[&[u8]], no: &[&[u8]]) -> Result<(), Error> {
    for &body in yes {
        let wire = tlv(kind, body);
        let value = kind.decode_exact::<8>(&wire, LIMITS, &mut [])?;
        assert_eq!(value.payload(), body);
        assert_eq!(value.encoded(), wire);
        assert_eq!(value.kind(), kind);
    }
    for &body in no {
        assert_eq!(
            kind.decode_exact::<8>(&tlv(kind, body), LIMITS, &mut [])
                .err(),
            Some(Error::Contents),
            "{kind:?}: {body:?}"
        );
    }
    Ok(())
}

#[test]
fn boolean_all_octets_and_padded_lengths() -> Result<(), Error> {
    for n in 0..=u8::MAX {
        for wire in [&[1, 1, n][..], &tlv(Boolean, &[n])] {
            let v = Boolean.decode_exact::<8>(wire, LIMITS, &mut [])?;
            assert_eq!(v.boolean(), Some(n != 0));
            assert_eq!(v.encoded(), wire);
        }
    }
    cases(Boolean, &[], &[b"", &[0, 0]])?;
    for kind in [
        Boolean,
        Integer,
        Null,
        ObjectIdentifier,
        RelativeOid,
        Real,
        Enumerated,
        Time,
        Date,
        TimeOfDay,
        DateTime,
        Duration,
        OidIri,
        RelativeOidIri,
    ] {
        let mut wire = tlv(kind, &[]);
        *wire.first_mut().ok_or(Error::Workspace)? |= 0x20;
        assert_eq!(
            kind.decode_exact::<8>(&wire, LIMITS, &mut []).err(),
            Some(Error::Tag)
        );
    }
    Ok(())
}

#[test]
fn null_is_always_empty() -> Result<(), Error> {
    cases(Null, &[b""], &[&[0], &[5, 0]])?;
    assert_eq!(
        Null.decode_exact::<8>(&[5, 0], LIMITS, &mut [])?.boolean(),
        None
    );
    Ok(())
}

#[test]
fn signed_integer_boundaries_and_machine_projection() -> Result<(), Error> {
    for n in i16::MIN..=i16::MAX {
        let [a, b] = n.to_be_bytes();
        let short = i8::try_from(n).is_ok();
        let wide = [2, 2, a, b];
        let narrow = [2, 1, b];
        let wire = if short { &narrow[..] } else { &wide[..] };
        let v = Integer.decode_exact::<8>(wire, LIMITS, &mut [])?;
        assert_eq!(v.integer()?, i128::from(n));
        if short {
            assert_eq!(
                Integer.decode_exact::<8>(&wide, LIMITS, &mut []).err(),
                Some(Error::Contents)
            );
        }
    }
    for n in [i128::MIN, i128::MAX] {
        assert_eq!(
            Integer
                .decode_exact::<8>(&tlv(Integer, &n.to_be_bytes()), LIMITS, &mut [])?
                .integer()?,
            n
        );
    }
    let huge = tlv(Integer, &[0x01; 257]);
    let v = Integer.decode_exact::<8>(&huge, LIMITS, &mut [])?;
    assert_eq!(v.integer(), Err(Error::Range));
    assert_eq!(v.payload().len(), 257);
    cases(Integer, &[], &[&[]])
}

#[test]
fn enumerated_membership_and_extensions() -> Result<(), Error> {
    let allowed: &[&[u8]] = &[&[0xff], &[0], &[0, 128]];
    let enumeration = Schema::enumerated(allowed)?;
    for bytes in allowed {
        let wire = tlv(Enumerated, bytes);
        let mut slots = [Slot::EMPTY];
        let doc = enumeration.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut [])?;
        assert_eq!(
            doc.node(0)
                .and_then(|n| n.value())
                .ok_or(Error::Schema)?
                .payload(),
            *bytes
        );
    }
    for (wire, problem) in [
        (&[10, 1, 1][..], Error::Constraint),
        (&[10, 2, 0, 1][..], Error::Contents),
    ] {
        assert_eq!(
            enumeration
                .decode_exact::<8>(wire, LIMITS, &mut [Slot::EMPTY], &mut [])
                .err(),
            Some(problem)
        );
    }
    assert!(Schema::enumerated(&[]).is_err());
    assert!(Schema::enumerated(&[&[0], &[0]]).is_err());
    assert!(Schema::enumerated(&[&[0xff, 0xff]]).is_err());
    Ok(())
}

#[test]
fn binary_real_uses_base_scale_and_signed_exponent() -> Result<(), Error> {
    for (bits, expected) in [
        (0, RealBase::Two),
        (16, RealBase::Eight),
        (32, RealBase::Sixteen),
    ] {
        for scale in 0..=3 {
            for sign in [0, 64] {
                for (width, exponent) in [
                    (0, &[0xfe][..]),
                    (1, &[0xff, 0xfe]),
                    (2, &[0xff, 0xff, 0xfe]),
                    (3, &[1, 0xfe]),
                ] {
                    let mut body = vec![0x80 | bits | (scale << 2) | sign | width];
                    body.extend(exponent);
                    body.extend([0, 6]);
                    let wire = tlv(Real, &body);
                    let value = Real.decode_exact::<8>(&wire, LIMITS, &mut [])?;
                    let Some(Parts::Binary {
                        negative,
                        mantissa,
                        scale: s,
                        base,
                        exponent: e,
                    }) = value.real()
                    else {
                        return Err(Error::Contents);
                    };
                    assert_eq!((negative, s, base), (sign == 64, scale, expected));
                    assert_eq!(mantissa, [0, 6]);
                    assert_eq!(e.last(), Some(&0xfe));
                    assert_eq!(e.len(), if width == 3 { 1 } else { exponent.len() });
                }
            }
        }
    }
    cases(
        Real,
        &[&[0x83, 2, 0, 128, 1], &[0x83, 2, 255, 127, 1]],
        &[
            &[0xb0, 0, 1],
            &[0x80],
            &[0x80, 0],
            &[0x80, 1, 0, 0],
            &[0x83, 0, 1],
            &[0x83, 3, 0, 0],
            &[0x83, 2, 0, 0, 1],
            &[0x83, 2, 255, 128, 1],
        ],
    )
}

#[test]
fn real_special_values() -> Result<(), Error> {
    for (wire, n) in [
        (&[9, 0][..], 0),
        (&[9, 1, 0x40], 1),
        (&[9, 1, 0x41], 2),
        (&[9, 1, 0x42], 3),
        (&[9, 1, 0x43], 4),
    ] {
        let v = Real.decode_exact::<8>(wire, LIMITS, &mut [])?;
        let kind = match v.real() {
            Some(Parts::PlusZero) => 0,
            Some(Parts::PlusInfinity) => 1,
            Some(Parts::MinusInfinity) => 2,
            Some(Parts::NotANumber) => 3,
            Some(Parts::MinusZero) => 4,
            _ => return Err(Error::Contents),
        };
        assert_eq!(kind, n);
    }
    cases(Real, &[], &[&[0x40, 0], &[0x44], &[0x7f]])
}

#[test]
fn decimal_real_field_grammar_and_signs() -> Result<(), Error> {
    for (field, form, negative, whole, fraction, exponent) in [
        (
            &b"\x01  +001"[..],
            DecimalForm::Nr1,
            false,
            &b"001"[..],
            &b""[..],
            None,
        ),
        (b"\x02-,015", DecimalForm::Nr2, true, b"", b"015", None),
        (
            b"\x03 -1.50e-002",
            DecimalForm::Nr3,
            true,
            b"1",
            b"50",
            Some(&b"-002"[..]),
        ),
        (
            b"\x032.E+0",
            DecimalForm::Nr3,
            false,
            b"2",
            b"",
            Some(b"+0"),
        ),
        (
            b"\x031.E+00",
            DecimalForm::Nr3,
            false,
            b"1",
            b"",
            Some(b"+00"),
        ),
    ] {
        let wire = tlv(Real, field);
        let v = Real.decode_exact::<8>(&wire, LIMITS, &mut [])?;
        let Some(Parts::Decimal {
            form: f,
            negative: n,
            whole: w,
            fraction: d,
            exponent: e,
        }) = v.real()
        else {
            return Err(Error::Contents);
        };
        assert_eq!((f, n, w, d, e), (form, negative, whole, fraction, exponent));
    }
    cases(
        Real,
        &[b"\x02+2,", b"\x03.4E7", b"\x03+3,41e+98"],
        &[
            b"\x00",
            b"\x04+1",
            b"\x01",
            b"\x01-0",
            b"\x01  ",
            b"\x011 2",
            b"\x011.0",
            b"\x02+",
            b"\x02.",
            b"\x02.0",
            b"\x02 1.0 ",
            b"\x021",
            b"\x021.0.0",
            b"\x031E2",
            b"\x03.1E",
            b"\x03.1E+",
            b"\x031.e0",
            b"\x031.e-00",
            b"\x031.E0",
            b"\x031.E00",
            b"\x031.E-0",
            b"\x03.0e2",
            b"\x031.e1e2",
        ],
    )
}

#[test]
fn absolute_oid_root_pairs_and_large_arcs() -> Result<(), Error> {
    for (packed, root, second) in [
        (0, 0, 0),
        (39, 0, 39),
        (40, 1, 0),
        (79, 1, 39),
        (80, 2, 0),
        (127, 2, 47),
    ] {
        let wire = [6, 1, packed];
        let value = ObjectIdentifier.decode_exact::<8>(&wire, LIMITS, &mut [])?;
        assert_eq!(
            value
                .arcs()
                .ok_or(Error::Schema)?
                .collect::<Result<Vec<_>, _>>()?,
            [root, second]
        );
    }
    // 80 + u64::MAX = 2^64 + 79, still projecting to two u64 arcs.
    let wire = [6, 10, 0x82, 128, 128, 128, 128, 128, 128, 128, 128, 79];
    let value = ObjectIdentifier.decode_exact::<8>(&wire, LIMITS, &mut [])?;
    assert_eq!(
        value
            .arcs()
            .ok_or(Error::Schema)?
            .collect::<Result<Vec<_>, _>>()?,
        [2, u64::MAX]
    );
    let wide = [6, 10, 0x82, 128, 128, 128, 128, 128, 128, 128, 128, 80];
    let v = ObjectIdentifier.decode_exact::<8>(&wide, LIMITS, &mut [])?;
    assert_eq!(
        v.arcs().ok_or(Error::Schema)?.collect::<Vec<_>>(),
        [Ok(2), Err(Error::Range)]
    );
    cases(
        ObjectIdentifier,
        &[&[0x81, 0]],
        &[&[], &[128, 0], &[42, 0x81], &[42, 0x80, 1]],
    )
}

#[test]
fn relative_oid_unpacked_and_minimal() -> Result<(), Error> {
    let v = RelativeOid.decode_exact::<8>(&[13, 6, 42, 0x81, 0, 0x81, 0x80, 0], LIMITS, &mut [])?;
    assert_eq!(
        v.arcs()
            .ok_or(Error::Schema)?
            .collect::<Result<Vec<_>, _>>()?,
        [42, 128, 16384]
    );
    cases(RelativeOid, &[&[0]], &[&[], &[128], &[0x80, 1], &[0, 0x81]])
}

#[test]
fn oid_iri_absolute_labels() -> Result<(), Error> {
    cases(
        OidIri,
        &[b"/1/2/840", b"/ISO/Registration-Authority"],
        &[b"1/2", b"/3/2", b"/0//1", b"/1/03", b"/1/\xff", b"/"],
    )
}

#[test]
fn relative_oid_iri_labels() -> Result<(), Error> {
    cases(
        RelativeOidIri,
        &[b"3/2", b"label/0", "é".as_bytes()],
        &[b"", b"/1", b"a/", b"03", b"a//b", b"\x80"],
    )
}
