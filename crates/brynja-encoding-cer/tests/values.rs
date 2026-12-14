//! Independent contents examples for X.690 §§8 and 11.
use brynja_encoding_cer::{
    BasicType::{self, *},
    CerLimits, DecodeError as E, DecodeLimits, Real as Parts, Temporal,
};
const LIMITS: DecodeLimits = DecodeLimits {
    framing: CerLimits {
        input_bytes: 8192,
        depth: 8,
        nodes: 100,
        work: 8292,
    },
    value_bytes: 4096,
    work: 20000,
};

// Fixture labels supply the tags; never use the codec to produce expected bytes.
fn cases(tag: u8, kind: BasicType, yes: &[&[u8]], no: &[&[u8]]) -> Result<(), E> {
    assert_eq!(kind.tag(), u64::from(tag));
    for (admit, list) in [(true, yes), (false, no)] {
        for &body in list {
            let mut wire = if tag < 31 { vec![tag] } else { vec![31, tag] };
            let n = u8::try_from(body.len()).map_err(|_| E::Range)?;
            assert!(n < 128);
            wire.push(n);
            wire.extend(body);
            let result = kind.decode_exact::<8>(&wire, LIMITS, &mut []);
            let mut stage = vec![0x55; wire.len()];
            let prepared = kind.prepare::<8>(
                brynja_encoding_cer::schema::Input::Primitive(body),
                LIMITS,
                &mut stage,
                &mut [],
            );
            if admit {
                assert_eq!(prepared.map(|v| v.encoded()), Ok(wire.as_slice()));
                let v = result?;
                assert_eq!(v.encoded(), wire);
                assert_eq!(v.payload(), body);
                assert_eq!(v.kind(), kind);
            } else {
                assert_eq!(
                    prepared.err(),
                    Some(brynja_encoding_cer::EncodeError::Validation(E::Contents))
                );
                assert_eq!(result.err(), Some(E::Contents), "{kind:?} {body:?}");
            }
        }
    }
    Ok(())
}

#[test]
fn boolean_and_null_exact_forms() -> Result<(), E> {
    for n in 0..=u8::MAX {
        let wire = [1, 1, n];
        let value = Boolean.decode_exact::<8>(&wire, LIMITS, &mut []);
        if matches!(n, 0 | 255) {
            assert_eq!(value?.boolean(), Some(n == 255));
        } else {
            assert_eq!(value.err(), Some(E::Contents));
        }
    }
    cases(1, Boolean, &[], &[b"", b"\0\0"])?;
    cases(5, Null, &[b""], &[b"\0"])?;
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
        let n = u8::try_from(kind.tag()).map_err(|_| E::Range)?;
        let mut wire = if n < 31 {
            vec![0x20 | n]
        } else {
            vec![0x3f, n]
        };
        wire.extend([0x80, 0, 0]);
        assert_eq!(
            kind.decode_exact::<8>(&wire, LIMITS, &mut []).err(),
            Some(E::Tag)
        );
    }
    Ok(())
}

#[test]
fn signed_integer_and_enumerated_keep_full_width() -> Result<(), E> {
    for kind in [Integer, Enumerated] {
        let tag = u8::try_from(kind.tag()).map_err(|_| E::Range)?;
        cases(
            tag,
            kind,
            &[b"\x80", b"\x00", b"\xff", b"\x00\x80", b"\xff\x7f"],
            &[b"", b"\x00\x7f", b"\xff\x80", b"\xff\xff", b"\0\0"],
        )?;
        for n in i16::MIN..=i16::MAX {
            let [a, b] = n.to_be_bytes();
            let wire = [tag, 2, a, b];
            let parsed = kind.decode_exact::<8>(&wire, LIMITS, &mut []);
            if i8::try_from(n).is_ok() {
                assert_eq!(parsed.err(), Some(E::Contents));
                let short = [tag, 1, b];
                assert_eq!(
                    kind.decode_exact::<8>(&short, LIMITS, &mut [])?.integer()?,
                    i128::from(n)
                );
            } else {
                assert_eq!(parsed?.integer()?, i128::from(n));
            }
        }
        let wide = [&[tag, 17, 1][..], &[0; 16]].concat();
        let val = kind.decode_exact::<8>(&wide, LIMITS, &mut [])?;
        assert_eq!(val.integer(), Err(E::Range));
        assert_eq!(val.payload().len(), 17);
    }
    Ok(())
}

#[test]
fn oid_groups_wide_arcs_and_iris() -> Result<(), E> {
    for (tag, kind) in [(6, ObjectIdentifier), (13, RelativeOid)] {
        cases(
            tag,
            kind,
            &[b"\0", b"\x81\0", b"\x81\x80\0\x01"],
            &[b"", b"\x80\0", b"\x2a\x80\x01", b"\x81"],
        )?;
    }
    let abs = ObjectIdentifier.decode_exact::<8>(b"\x06\x03\x2a\x86\x48", LIMITS, &mut [])?;
    assert_eq!(
        abs.arcs().ok_or(E::Tag)?.collect::<Result<Vec<_>, _>>()?,
        [1, 2, 840]
    );
    let rel = RelativeOid.decode_exact::<8>(b"\x0d\x03\x2a\x86\x48", LIMITS, &mut [])?;
    assert_eq!(
        rel.arcs().ok_or(E::Tag)?.collect::<Result<Vec<_>, _>>()?,
        [42, 840]
    );
    let big = [&[6, 11][..], &[0x81; 10], &[0]].concat();
    let mut arcs = ObjectIdentifier
        .decode_exact::<8>(&big, LIMITS, &mut [])?
        .arcs()
        .ok_or(E::Tag)?;
    assert_eq!(arcs.next(), Some(Ok(2)));
    assert_eq!(arcs.next(), Some(Err(E::Range)));
    assert_eq!(arcs.next(), None);
    cases(
        35,
        OidIri,
        &[b"/ISO/Member-Body/US"],
        &[b"ISO", b"/ISO//US", b"/\xff"],
    )?;
    cases(
        36,
        RelativeOidIri,
        &[b"Member-Body/US"],
        &[b"/ISO", b"", b"a/"],
    )
}

#[test]
fn canonical_real_never_rounds() -> Result<(), E> {
    cases(
        9,
        Real,
        &[
            b"",
            b"@",
            b"A",
            b"B",
            b"C",
            b"\x80\x00\x01",
            b"\x81\0\x80\x01",
            b"\x83\x04\x00\x80\x00\x00\xff",
            b"\x031.E+0",
            b"\x03-75.E-2",
            b"\x03125.E3",
        ],
        &[
            b"D",
            b"\x40\0",
            b"\x80",
            b"\x80\0\0",
            b"\x80\0\x02",
            b"\x81\0\0\x01",
            b"\x83\x01\0\x01",
            b"\x84\0\x01",
            b"\x90\0\x01",
            b"\x80\0\0\x03",
            b"\x011",
            b"\x021.0",
            b"\x030.E+0",
            b"\x03+1.E-2",
            b"\x031.E0",
            b"\x0310.E-1",
            b"\x031.E+1",
            b"\x031.E-0",
            b"\x031.E02",
            b"\x031,2E1",
        ],
    )?;
    let v = Real.decode_exact::<8>(b"\x09\x03\xc0\xfe\x03", LIMITS, &mut [])?;
    assert!(matches!(
        v.real(),
        Some(Parts::Binary {
            negative: true,
            magnitude: [3],
            exponent: [254]
        })
    ));
    let v = Real.decode_exact::<8>(b"\x09\x08\x03-75.E-2", LIMITS, &mut [])?;
    assert!(matches!(
        v.real(),
        Some(Parts::Decimal {
            negative: true,
            coefficient: b"75",
            exponent: b"-2"
        })
    ));
    Ok(())
}

#[test]
fn utc_and_generalized_time_are_canonical_not_local() -> Result<(), E> {
    cases(
        23,
        UtcTime,
        &[b"000229000000Z", b"991231235959Z"],
        &[
            b"9912312359Z",
            b"991231235959",
            b"991231235960Z",
            b"991231240000Z",
            b"991231235959+0000",
            b"990229000000Z",
        ],
    )?;
    cases(
        24,
        GeneralizedTime,
        &[
            b"20240229000000Z",
            b"20001231235960Z",
            b"19920521000000.001Z",
        ],
        &[
            b"202402290000Z",
            b"20230229000000Z",
            b"20240229000000+0000",
            b"20240229000000.10Z",
            b"20240229000000.Z",
            b"20240229000000,1Z",
            b"20240229240000Z",
            b"20240228235960Z",
            b"20240229000060Z",
        ],
    )?;
    let v = UtcTime.decode_exact::<8>(b"\x17\x0d000229000000Z", LIMITS, &mut [])?;
    let time = v.temporal().ok_or(E::Tag)?;
    assert_eq!(time.utc_date(20).ok_or(E::Range)?.year, 2000);
    assert_eq!(time.utc_date(19), None);
    let v = GeneralizedTime.decode_exact::<8>(b"\x18\x1120240229000000.1Z", LIMITS, &mut [])?;
    assert!(matches!(v.temporal(),Some(Temporal::GeneralizedTime(_,t)) if t.fraction==b"1"));
    Ok(())
}

#[test]
fn time_intervals_and_useful_types_enforce_canonical_notation() -> Result<(), E> {
    cases(
        31,
        Date,
        &[b"15820101", b"20000229"],
        &[b"15811231", b"19000229", b"2024-01-01"],
    )?;
    cases(
        32,
        TimeOfDay,
        &[b"240000", b"235960"],
        &[b"240001", b"23:59:59", b"0000"],
    )?;
    cases(
        33,
        DateTime,
        &[b"20240229240000"],
        &[b"20240229240000Z", b"20240229T120000"],
    )?;
    cases(
        34,
        Duration,
        &[b"29MT0.00M", b"1Y", b"T1.2S"],
        &[b"P1Y", b"T1,2S", b"0Y1D", b""],
    )?;
    cases(
        14,
        Time,
        &[
            b"2024-02-29",
            b"09:30:01.5+01",
            b"R2/2024-01-01/P1D",
            b"09:00+02/10:00",
        ],
        &[
            b"2024-02-30",
            b"09:30:01,5+01",
            b"09:30:01+01:00",
            b"09:00+02/10:00+02",
            b"P0Y1D",
        ],
    )
}
