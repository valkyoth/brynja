//! Wire examples independently spelled from the associated type definitions.
use brynja_encoding_ber::schema::{External, ExternalEncoding as Encoding, Identification as Id};
use brynja_encoding_ber::{
    BasicType::*,
    BerLimits, DecodeError as Error, DecodeLimits,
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

const INT: Schema<'static> = Schema::basic(Integer);

fn check(schema: Schema<'_>, wire: &[u8]) -> Result<(), Error> {
    schema.decode_exact::<8>(wire, LIMITS, &mut [Slot::EMPTY; 16], &mut [0; 64])?;
    Ok(())
}

#[test]
fn instance_of_matches_type_id_and_explicit_value() -> Result<(), Error> {
    let bound = External::instance_of(&[42], &INT)?;
    let schema = bound.schema()?;
    let wire = [0x28, 8, 6, 1, 42, 0xa0, 3, 2, 1, 9];
    let mut slots = [Slot::EMPTY; 4];
    let doc = schema.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut [])?;
    assert!(doc.children(0).map(|n| n.field()).eq([0, 1]));
    assert!(doc.children(2).map(|n| n.encoded()).eq([&[2, 1, 9][..]]));
    for index in [1, 3, doc.node_count(), usize::MAX] {
        assert_eq!(doc.children(index).count(), 0);
    }
    assert_eq!(
        doc.child(0, 0)
            .and_then(|n| n.value())
            .ok_or(Error::Schema)?
            .kind(),
        ObjectIdentifier
    );
    assert_eq!(
        doc.child(0, 1).map(|n| n.encoded()),
        Some(&[0xa0, 3, 2, 1, 9][..])
    );
    assert_eq!(
        doc.child(2, 0)
            .and_then(|n| n.value())
            .ok_or(Error::Schema)?
            .integer()?,
        9
    );
    for body in [
        &[6, 1, 43, 0xa0, 3, 2, 1, 9][..],
        &[6, 1, 42, 0xa0, 2, 5, 0],
        &[6, 1, 42, 0x80, 1, 9],
        &[6, 1, 42, 0xa0, 0],
        &[6, 1, 42, 7, 0, 0xa0, 3, 2, 1, 9],
        &[6, 1, 42, 0xa0, 6, 2, 1, 9, 2, 1, 9],
        &[6, 1, 42, 0x81, 3, 2, 1, 9],
        &[0xa0, 3, 2, 1, 9],
    ] {
        assert!(check(schema, &[&[0x28, 128], body, &[0, 0]].concat()).is_err());
    }
    Ok(())
}

#[test]
fn external_reference_combinations_and_encoding_alternatives() -> Result<(), Error> {
    assert!(External::new(None, None, false, Encoding::Octets).is_err());
    assert!(External::new(Some(&[128]), None, false, Encoding::Octets).is_err());
    assert!(External::new(None, Some(&[0, 0]), false, Encoding::Bits).is_err());
    let direct = External::new(Some(&[42]), None, false, Encoding::Single(&INT))?;
    check(direct.schema()?, &[0x28, 8, 6, 1, 42, 0xa0, 3, 2, 1, 9])?;
    let indirect = External::new(None, Some(&[5]), false, Encoding::Bits)?;
    for segment in [&[0x82, 2, 3, 0xbf][..], &[0xa2, 4, 3, 2, 3, 0xbf]] {
        let wire = [&[0x28, 128, 2, 1, 5], segment, &[0, 0]].concat();
        let mut slots = [Slot::EMPTY; 3];
        let mut joined = [0];
        let doc = indirect
            .schema()?
            .decode_exact::<8>(&wire, LIMITS, &mut slots, &mut joined)?;
        let bits = doc
            .child(0, 1)
            .and_then(|n| n.value()?.bits())
            .ok_or(Error::Schema)?;
        assert_eq!(bits.len_bits()?, 5);
        assert_eq!(bits.bytes(), [0xbf]);
    }
    let both = External::new(Some(&[42]), Some(&[5]), true, Encoding::Octets)?;
    for body in [&[0x81, 1, 9][..], &[0xa1, 3, 4, 1, 9]] {
        for descriptor in [&[][..], &[7, 1, b'X'], &[0x27, 3, 4, 1, b'X']] {
            let wire = [&[0x28, 128, 6, 1, 42, 2, 1, 5], descriptor, body, &[0, 0]].concat();
            let mut slots = [Slot::EMPTY; 5];
            let mut scratch = [0; 2];
            let doc = both
                .schema()?
                .decode_exact::<8>(&wire, LIMITS, &mut slots, &mut scratch)?;
            assert_eq!(doc.child(0, 2).is_some(), !descriptor.is_empty());
            assert_eq!(
                doc.child(0, 3)
                    .and_then(|n| n.value())
                    .ok_or(Error::Schema)?
                    .payload(),
                [9]
            );
        }
    }
    for body in [
        &[6, 1, 42, 2, 1, 4, 0x81, 0][..],
        &[6, 1, 42, 0x81, 0],
        &[2, 1, 5, 6, 1, 42, 0x81, 0],
        &[6, 1, 42, 2, 1, 5, 0x82, 1, 0],
        &[6, 1, 42, 2, 1, 5, 7, 1, 0, 0x81, 0],
        &[6, 1, 42, 2, 1, 5],
    ] {
        assert!(check(both.schema()?, &[&[0x28, 128], body, &[0, 0]].concat()).is_err());
    }
    assert!(check(indirect.schema()?, &[0x28, 6, 2, 1, 5, 0x82, 1, 1]).is_err());
    assert!(check(indirect.schema()?, &[0x28, 8, 2, 1, 5, 7, 0, 0x82, 1, 0]).is_err());
    Ok(())
}

fn identifications(tag: u8, base: Schema<'static>) -> Result<(), Error> {
    // Automatic tags [0]..[5] inside an explicit [0]; the prohibited
    // descriptor still consumes [1]. The data uses [2] in both types.
    let options = [
        (
            Id::Syntaxes(&[42], &[43]),
            &[0xa0, 6, 0x80, 1, 42, 0x81, 1, 43][..],
        ),
        (Id::Syntax(&[42]), &[0x81, 1, 42]),
        (Id::PresentationContext(&[7]), &[0x82, 1, 7]),
        (
            Id::Negotiation(&[7], &[43]),
            &[0xa3, 6, 0x80, 1, 7, 0x81, 1, 43],
        ),
        (Id::TransferSyntax(&[43]), &[0x84, 1, 43]),
        (Id::Fixed, &[0x85, 0]),
    ];
    for (i, &(_, id)) in options.iter().enumerate() {
        let wire = [
            &[tag, 128, 0xa0, 128],
            id,
            &[0, 0, 0xa2, 128, 4, 1, 9, 0, 0, 0, 0],
        ]
        .concat();
        let mut slots = [Slot::EMPTY; 6];
        let mut scratch = [0];
        let doc = base.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut scratch)?;
        assert_eq!(doc.child(1, 0).and_then(|n| n.choice()), Some(i));
        assert_eq!(
            doc.child(0, 1)
                .and_then(|n| n.value())
                .ok_or(Error::Schema)?
                .payload(),
            [9]
        );
        for (j, &(candidate, _)) in options.iter().enumerate() {
            let schema = if tag == 0x2b {
                candidate.embedded_pdv()?
            } else {
                candidate.character_string()?
            };
            assert_eq!(
                check(schema, &wire),
                if i == j {
                    Ok(())
                } else {
                    Err(Error::Constraint)
                }
            );
        }
    }
    for body in [
        &[0xa0, 2, 0x85, 0][..],
        &[0x82, 0],
        &[0x85, 0, 0x82, 0],
        &[0xa0, 2, 0x85, 0, 0x81, 0, 0x82, 0],
        &[0xa0, 2, 0x86, 0, 0x82, 0],
        &[0xa0, 2, 0x85, 0, 4, 0],
        &[0xa0, 2, 0x81, 0, 0x82, 0],
        &[0xa0, 3, 0x81, 1, 0x80, 0x82, 0],
        &[0xa0, 2, 0xa3, 0, 0x82, 0],
    ] {
        assert!(check(base, &[&[tag, 128], body, &[0, 0]].concat()).is_err());
    }
    Ok(())
}

#[test]
fn embedded_pdv_identification_and_data() -> Result<(), Error> {
    identifications(0x2b, Schema::EMBEDDED_PDV)?;
    assert!(Id::Syntaxes(&[42], &[]).embedded_pdv().is_err());
    let bound = Id::Syntaxes(&[42], &[43]).embedded_pdv()?;
    for (a, b) in [(42, 44), (40, 43)] {
        assert_eq!(
            check(
                bound,
                &[0x2b, 12, 0xa0, 8, 0xa0, 6, 0x80, 1, a, 0x81, 1, b, 0x82, 0]
            ),
            Err(Error::Constraint)
        );
    }
    Ok(())
}

#[test]
fn unrestricted_character_string_syntax_and_transfer_octets() -> Result<(), Error> {
    identifications(0x3d, Schema::CHARACTER_STRING)?;
    assert!(Id::Negotiation(&[0, 0], &[42]).character_string().is_err());
    let bound = Id::Syntax(&[42]).character_string()?;
    check(bound, &[0x3d, 8, 0xa0, 3, 0x81, 1, 42, 0x82, 1, 255])?;
    assert_eq!(
        check(bound, &[0x3d, 7, 0xa0, 3, 0x81, 1, 43, 0x82, 0]),
        Err(Error::Constraint)
    );
    Ok(())
}
