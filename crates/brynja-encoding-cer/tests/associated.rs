//! Associated types and open fields are bound by the caller, never guessed.
use brynja_encoding_cer::{
    BasicType::*,
    CerLimits, DecodeError as E, DecodeLimits,
    schema::{Bound, External, ExternalEncoding as Encoding, Identification as Id, Schema, Slot},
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

fn check(s: Schema<'_>, wire: &[u8]) -> Result<(), E> {
    s.decode_exact::<8>(wire, LIMITS, &mut [Slot::EMPTY; 12], &mut [0; 1024])
        .map(|_| ())
}

#[test]
fn open_pairs_require_a_unique_matching_wire_selector() -> Result<(), E> {
    let int = Schema::basic(Integer);
    let entries = [
        (&[1][..], Bound::Required(Schema::basic(Boolean))),
        (&[2], Bound::Optional(Schema::basic(Null))),
        (&[3], Bound::Absent),
    ];
    let dynamic = Schema::bind_open_table(&int, &entries)?;
    for (selector, body, ok) in [
        (1, &[1, 1, 255][..], true),
        (1, &[1, 1, 1], false),
        (1, &[5, 0], false),
        (1, &[], false),
        (2, &[5, 0], true),
        (2, &[], true),
        (2, &[5, 0, 5, 0], false),
        (2, &[2, 1, 0], false),
        (3, &[], true),
        (3, &[5, 0], false),
        (4, &[], false),
        (4, &[5, 0], false),
    ] {
        let wire = [&[0x30, 128, 2, 1, selector][..], body, &[0, 0]].concat();
        assert_eq!(check(dynamic, &wire).is_ok(), ok);
        for id in 1..=3 {
            let key = [id];
            let pair = Schema::bind_open_pair(int, &key, &entries)?;
            assert_eq!(check(pair.schema()?, &wire).is_ok(), ok && selector == id);
        }
    }
    let duplicate = [(&[1][..], Bound::Absent), (&[1][..], Bound::Required(int))];
    assert!(Schema::bind_open_table(&int, &duplicate).is_err());
    assert!(Schema::bind_open_pair(int, &[1], &duplicate).is_err());
    assert!(Schema::bind_open_table(&int, &[]).is_err());
    assert!(Schema::bind_open_table(&Schema::basic(OctetString), &entries).is_err());
    assert!(Schema::bind_open_table(&int, &[(&[0, 1], Bound::Absent)]).is_err());
    Ok(())
}

#[test]
fn enum_and_oid_discriminators_check_syntax_and_membership() -> Result<(), E> {
    let allowed = &[&[0][..], &[1]];
    let enumeration = Schema::enumerated(allowed)?;
    assert!(Schema::enumerated(&[]).is_err());
    assert!(Schema::enumerated(&[&[0], &[0]]).is_err());
    assert!(Schema::enumerated(&[&[255, 255]]).is_err());
    assert!(enumeration.exact_contents(&[2]).is_err());
    check(enumeration, &[10, 1, 1])?;
    assert_eq!(check(enumeration, &[10, 1, 2]), Err(E::Constraint));
    let entries = [(&[42][..], Bound::Required(enumeration))];
    for (kind, tag) in [(ObjectIdentifier, 6), (RelativeOid, 13)] {
        let schema = Schema::basic(kind);
        assert!(schema.exact_contents(&[0x80]).is_err());
        let seq = Schema::bind_open_table(&schema, &entries)?;
        check(seq, &[0x30, 128, tag, 1, 42, 10, 1, 1, 0, 0])?;
        assert_eq!(
            check(seq, &[0x30, 128, tag, 1, 43, 10, 1, 1, 0, 0]),
            Err(E::Constraint)
        );
        assert_eq!(
            check(seq, &[0x30, 128, tag, 1, 42, 10, 1, 2, 0, 0]),
            Err(E::Constraint)
        );
    }
    Ok(())
}

#[test]
fn external_and_instance_of_require_the_bound_transfer() -> Result<(), E> {
    let int = Schema::basic(Integer);
    let instance = External::instance_of(&[42], &int)?;
    let wire = &[0x28, 128, 6, 1, 42, 0xa0, 128, 2, 1, 9, 0, 0, 0, 0];
    check(instance.schema()?, wire)?;
    assert_eq!(
        check(
            instance.schema()?,
            &[0x28, 128, 6, 1, 43, 0xa0, 128, 2, 1, 9, 0, 0, 0, 0]
        ),
        Err(E::Constraint)
    );
    assert!(
        check(
            instance.schema()?,
            &[0x28, 128, 6, 1, 42, 0xa0, 128, 5, 0, 0, 0, 0, 0]
        )
        .is_err()
    );
    assert!(External::new(None, None, false, Encoding::Bits).is_err());
    let indirect = External::new(None, Some(&[5]), false, Encoding::Bits)?;
    check(
        indirect.schema()?,
        &[0x28, 128, 2, 1, 5, 0x82, 2, 3, 0xb8, 0, 0],
    )?;
    assert_eq!(
        check(
            indirect.schema()?,
            &[0x28, 128, 2, 1, 5, 0x82, 2, 3, 0xbf, 0, 0]
        ),
        Err(E::Contents)
    );
    let both = External::new(Some(&[42]), Some(&[5]), true, Encoding::Octets)?;
    check(
        both.schema()?,
        &[0x28, 128, 6, 1, 42, 2, 1, 5, 7, 1, b'A', 0x81, 1, 9, 0, 0],
    )?;
    check(
        both.schema()?,
        &[0x28, 128, 6, 1, 42, 2, 1, 5, 0x81, 0, 0, 0],
    )?;
    assert!(check(both.schema()?, wire).is_err());
    Ok(())
}

#[test]
fn pdv_and_character_string_bind_all_six_identifications() -> Result<(), E> {
    let options = [
        (
            Id::Syntaxes(&[42], &[43]),
            &[0xa0, 128, 0x80, 1, 42, 0x81, 1, 43, 0, 0][..],
        ),
        (Id::Syntax(&[42]), &[0x81, 1, 42]),
        (Id::PresentationContext(&[7]), &[0x82, 1, 7]),
        (
            Id::Negotiation(&[7], &[43]),
            &[0xa3, 128, 0x80, 1, 7, 0x81, 1, 43, 0, 0],
        ),
        (Id::TransferSyntax(&[43]), &[0x84, 1, 43]),
        (Id::Fixed, &[0x85, 0]),
    ];
    for (tag, base) in [
        (0x2b, Schema::EMBEDDED_PDV),
        (0x3d, Schema::CHARACTER_STRING),
    ] {
        for (i, &(_, id)) in options.iter().enumerate() {
            let wire = [&[tag, 128, 0xa0, 128], id, &[0, 0, 0x82, 1, 9, 0, 0]].concat();
            check(base, &wire)?;
            for (j, &(candidate, _)) in options.iter().enumerate() {
                let s = if tag == 0x2b {
                    candidate.embedded_pdv()?
                } else {
                    candidate.character_string()?
                };
                assert_eq!(
                    check(s, &wire),
                    if i == j { Ok(()) } else { Err(E::Constraint) }
                );
            }
        }
        assert!(
            check(
                base,
                &[tag, 128, 0xa0, 128, 0x85, 0, 0, 0, 0x81, 0, 0x82, 0, 0, 0]
            )
            .is_err()
        );
    }
    assert!(Id::Syntax(&[128]).embedded_pdv().is_err());
    assert!(Id::Negotiation(&[0, 1], &[42]).character_string().is_err());
    Ok(())
}
