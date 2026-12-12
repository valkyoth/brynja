//! Exercise schemas from a separate no_std crate against package archives.
use BasicType::{Boolean, Integer, Null, OctetString};
use TagClass::{Application, ContextSpecific as C, Universal};
use brynja_encoding_der::{
    BasicType, CharacterStringKind, DerError, DerLimits, DerWriteError, TagClass,
    VideotexStringProfile, schema::*,
};
mod acceptance;
mod conformance;
mod strings;

const INT: Schema<'static> = Schema::primitive(Integer);
const BOOL: Schema<'static> = Schema::primitive(Boolean);
const ONE: &[u8] = &[2, 1, 1];
const TRUE: &[u8] = &[1, 1, 255];
const FALSE: &[u8] = &[1, 1, 0];
fn limits() -> Limits {
    sized_limits(8, 4096, 4)
}
fn sized_limits(depth: usize, bytes: usize, length_octets: usize) -> Limits {
    let der = DerLimits::builder()
        .input_bytes(bytes)
        .unwrap()
        .depth(depth)
        .unwrap()
        .nodes(64)
        .unwrap()
        .children(64)
        .unwrap()
        .identifier_octets(11)
        .unwrap()
        .length_octets(length_octets)
        .unwrap()
        .value_bytes(bytes)
        .unwrap()
        .work(bytes * 8)
        .unwrap()
        .build()
        .unwrap();
    Limits { der, work: 65536 }
}
fn read(schema: Schema<'_>, wire: &[u8]) -> Result<(), Error> {
    let mut slots = [Slot::EMPTY; 64];
    let doc = schema.decode_exact::<8>(wire, limits(), &mut slots)?;
    assert_eq!(doc.encoded().as_ptr(), wire.as_ptr());
    assert_eq!(doc.node(0).unwrap().element().encoded(), wire);
    assert!(doc.node(doc.node_count()).is_none());
    Ok(())
}
fn emit(schema: Schema<'_>, input: Input<'_, '_>, expected: &[u8]) {
    let mut slots = [Slot::EMPTY; 64];
    let mut stage = [0u8; 256];
    let doc = schema
        .prepare::<8>(input, limits(), &mut stage, &mut slots)
        .unwrap();
    assert_eq!(doc.encoded(), expected);
    let mut output = [0xa5; 260];
    for n in [0, expected.len() - 1, expected.len() + 1] {
        assert_eq!(
            doc.write_exact(&mut output[..n]),
            Err(Error::Write(DerWriteError::DestinationLength))
        );
        assert_eq!(output, [0xa5; 260]);
    }
    doc.write_exact(&mut output[..expected.len()]).unwrap();
    assert_eq!(&output[..expected.len()], expected);
    read(schema, expected).unwrap();
}
fn reject_write(schema: Schema<'_>, children: &mut [Child<'_>]) -> Error {
    schema
        .prepare::<8>(
            Input::Children(children),
            limits(),
            &mut [0; 256],
            &mut [Slot::EMPTY; 64],
        )
        .err()
        .unwrap()
}

#[test]
fn enumeration_and_named_bit_constraints() {
    assert!(Schema::enumerated(&[]).is_err());
    assert!(Schema::enumerated(&[&[0], &[0]]).is_err());
    assert!(Schema::enumerated(&[&[0, 1]]).is_err());
    let declared = Schema::enumerated(&[&[0], &[0, 128], &[255]]).unwrap();
    emit(declared, Input::Primitive(&[0, 128]), &[10, 2, 0, 128]);
    assert_eq!(read(declared, &[10, 1, 1]), Err(Error::Constraint));
    let named = Schema::named_bits(9);
    emit(named, Input::Primitive(&[0]), &[3, 1, 0]);
    emit(named, Input::Primitive(&[7, 0, 128]), &[3, 3, 7, 0, 128]);
    for bytes in [&[3, 2, 0, 0][..], &[3, 2, 0, 2], &[3, 3, 6, 0, 64]] {
        assert!(read(Schema::primitive(BasicType::BitString), bytes).is_ok());
        assert_eq!(read(named, bytes), Err(Error::Constraint));
        assert_eq!(
            named
                .prepare::<8>(
                    Input::Primitive(&bytes[2..]),
                    limits(),
                    &mut [0; 16],
                    &mut [Slot::EMPTY]
                )
                .err(),
            Some(Error::Constraint)
        );
    }
}

#[test]
fn external_and_instance_of_bind_identifier_and_encoding() {
    use ExternalEncoding::{Bits, Octets};
    assert!(External::new(None, None, false, Octets).is_err());
    assert!(External::instance_of(&[128], &INT).is_err());
    let desc = External::instance_of(&[42], &INT).unwrap();
    let schema = desc.schema().unwrap();
    let oid = &[6, 1, 42];
    let single = &[160, 3, 2, 1, 1];
    emit(
        schema,
        Input::Children(&mut [Child::field(0, oid), Child::field(1, single)]),
        &[40, 8, 6, 1, 42, 160, 3, 2, 1, 1],
    );
    assert_eq!(
        read(schema, &[40, 8, 6, 1, 43, 160, 3, 2, 1, 1]),
        Err(Error::Constraint)
    );
    for input in [
        &[40, 8, 6, 1, 42, 160, 3, 1, 1, 255][..],
        &[40, 6, 6, 1, 42, 129, 1, 65],
        &[40, 11, 6, 1, 42, 7, 1, 65, 160, 3, 2, 1, 1],
    ] {
        assert!(read(schema, input).is_err());
    }
    let bytes = External::new(None, Some(&[1]), true, Octets).unwrap();
    let octets = &[129, 1, 65];
    emit(
        bytes.schema().unwrap(),
        Input::Children(&mut [Child::field(0, ONE), Child::field(2, octets)]),
        &[40, 6, 2, 1, 1, 129, 1, 65],
    );
    emit(
        bytes.schema().unwrap(),
        Input::Children(&mut [
            Child::field(0, ONE),
            Child::field(1, &[7, 1, 65]),
            Child::field(2, octets),
        ]),
        &[40, 9, 2, 1, 1, 7, 1, 65, 129, 1, 65],
    );
    let bits = External::new(Some(&[42]), Some(&[1]), false, Bits).unwrap();
    let schema = bits.schema().unwrap();
    emit(
        schema,
        Input::Children(&mut [
            Child::field(0, oid),
            Child::field(1, ONE),
            Child::field(2, &[130, 2, 0, 65]),
        ]),
        &[40, 10, 6, 1, 42, 2, 1, 1, 130, 2, 0, 65],
    );
    assert!(read(schema, &[40, 10, 6, 1, 42, 2, 1, 1, 130, 2, 1, 65]).is_err());
}

#[test]
fn embedded_pdv_and_character_string_identifications() {
    for (schema, tag) in [(Schema::EMBEDDED_PDV, 43), (Schema::CHARACTER_STRING, 61)] {
        for (arm, id) in [
            &[160, 8, 160, 6, 128, 1, 42, 129, 1, 43][..],
            &[160, 3, 129, 1, 42],
            &[160, 3, 130, 1, 1],
            &[160, 8, 163, 6, 128, 1, 1, 129, 1, 42],
            &[160, 3, 132, 1, 42],
            &[160, 2, 133, 0],
        ]
        .into_iter()
        .enumerate()
        {
            let mut wire = [0u8; 15];
            wire[0] = tag;
            wire[1] = (id.len() + 3) as u8;
            let data = &[130, 1, 65];
            wire[2..2 + id.len()].copy_from_slice(id);
            wire[2 + id.len()..5 + id.len()].copy_from_slice(data);
            let wire = &wire[..5 + id.len()];
            emit(
                schema,
                Input::Children(&mut [Child::field(0, id), Child::field(1, data)]),
                wire,
            );
            let mut slots = [Slot::EMPTY; 6];
            let doc = schema
                .decode_exact::<8>(wire, limits(), &mut slots)
                .unwrap();
            assert_eq!(doc.node(2).unwrap().choice(), Some(arm));
        }
        for bad in [
            &[tag, 7, 160, 2, 134, 0, 130, 1, 65][..],
            &[tag, 7, 160, 2, 133, 0, 4, 1, 65],
            &[tag, 10, 160, 2, 133, 0, 129, 1, 65, 130, 1, 65],
            &[tag, 8, 160, 3, 129, 1, 128, 130, 1, 65],
        ] {
            assert!(read(schema, bad).is_err());
        }
    }
}

#[test]
fn sequence_optional_defaults_and_declared_field_identity() {
    let mut slots = [Slot::EMPTY];
    let default = BOOL.decode_exact::<8>(FALSE, limits(), &mut slots).unwrap();
    let fields = [
        Field::required(INT),
        Field::optional(INT),
        Field::defaulted(&default),
    ];
    let seq = Schema::sequence(&fields).unwrap();
    let basic = [48, 3, 2, 1, 1];
    emit(
        seq,
        Input::Children(&mut [Child::field(2, FALSE), Child::field(0, ONE)]),
        &basic,
    );
    emit(
        seq,
        Input::Children(&mut [
            Child::field(2, TRUE),
            Child::field(1, ONE),
            Child::field(0, ONE),
        ]),
        &[48, 9, 2, 1, 1, 2, 1, 1, 1, 1, 255],
    );
    assert_eq!(
        reject_write(seq, &mut [Child::field(1, ONE)]),
        Error::Membership
    );
    assert_eq!(
        reject_write(seq, &mut [Child::field(0, ONE), Child::field(0, ONE)]),
        Error::Membership
    );
    assert_eq!(
        reject_write(
            seq,
            &mut [
                Child::field(0, ONE),
                Child::field(2, FALSE),
                Child::field(2, FALSE)
            ]
        ),
        Error::Membership
    );
    assert_eq!(
        read(seq, &[48, 6, 2, 1, 1, 1, 1, 0]),
        Err(Error::DefaultPresent)
    );
    for bad in [
        &[48, 0][..],
        &[48, 3, 1, 1, 255],
        &[48, 6, 1, 1, 255, 2, 1, 1],
        &[48, 3, 2, 1, 1, 5, 0],
        &[48, 3, 2, 2, 1],
        &[48, 3, 2, 1, 1, 0],
    ] {
        assert!(read(seq, bad).is_err());
    }
}

#[test]
fn ambiguous_schemas_are_rejected_before_use() {
    let wrapper = INT.explicit(C, 0).unwrap();
    let retag = BOOL.implicit(C, 0).unwrap();
    assert!(Schema::choice(&[wrapper, retag]).is_err());
    assert!(Schema::choice(&[]).is_err());
    assert!(
        Schema::sequence(&[
            Field::optional(INT),
            Field::optional(BOOL),
            Field::required(INT)
        ])
        .is_err()
    );
    let arms = [INT, BOOL];
    let either = Schema::choice(&arms).unwrap();
    assert!(Schema::set(&[Field::required(either), Field::optional(INT)]).is_err());
    assert!(Schema::sequence(&[Field::optional(either), Field::required(BOOL)]).is_err());
    assert!(Schema::choice(&[either]).is_err());
    assert!(either.implicit(C, 1).is_err());
    assert!(INT.implicit(Universal, 3).is_err());
    assert!(INT.explicit(Universal, 9).is_err());
    assert!(INT.sequence_of(2, 1).is_err());
    let oid = Schema::primitive(BasicType::ObjectIdentifier);
    assert!(Schema::bind_open_pair(oid, b"a", &[]).is_err());
    let duplicate = [
        (b"a".as_slice(), Bound::Required(INT)),
        (b"a", Bound::Absent),
    ];
    assert!(Schema::bind_open_pair(oid, b"a", &duplicate).is_err());
    assert!(Schema::bind_open_pair(oid, &[128], &[(&[128], Bound::Absent)]).is_err());
    let entries = [
        (&[42][..], Bound::Optional(Schema::primitive(Null))),
        (&[43][..], Bound::Required(BOOL)),
        (&[44][..], Bound::Absent),
    ];
    let pair = Schema::bind_open_pair(oid, &[43], &entries).unwrap();
    let bound = pair.schema().unwrap();
    emit(
        bound,
        Input::Children(&mut [Child::field(0, &[6, 1, 43]), Child::field(1, TRUE)]),
        &[48, 6, 6, 1, 43, 1, 1, 255],
    );
    assert_eq!(
        read(bound, &[48, 6, 6, 1, 42, 1, 1, 255]),
        Err(Error::Constraint)
    );
    assert_eq!(
        reject_write(
            bound,
            &mut [Child::field(0, &[6, 1, 42]), Child::field(1, TRUE)]
        ),
        Error::Constraint
    );
    assert!(read(bound, &[48, 6, 6, 1, 43, 2, 1, 1]).is_err());
    assert_eq!(
        reject_write(
            bound,
            &mut [Child::field(0, &[6, 1, 43]), Child::field(1, ONE)]
        ),
        Error::Tag
    );
    assert!(read(bound, &[48, 3, 1, 1, 255]).is_err());
    assert!(read(bound, &[48, 3, 6, 1, 43]).is_err());
    for id in [42, 44] {
        let selector = [id];
        let pair = Schema::bind_open_pair(oid, &selector, &entries).unwrap();
        let schema = pair.schema().unwrap();
        let identifier = [6, 1, id];
        let first = Child::field(0, &identifier);
        emit(schema, Input::Children(&mut [first]), &[48, 3, 6, 1, id]);
        let with_null = [48, 5, 6, 1, id, 5, 0];
        let mut children = [first, Child::field(1, &[5, 0])];
        if id == 42 {
            emit(schema, Input::Children(&mut children), &with_null);
        } else {
            assert!(read(schema, &with_null).is_err());
            assert_eq!(reject_write(schema, &mut children), Error::Membership);
        }
        assert!(read(schema, &[48, 6, 6, 1, id, 1, 1, 255]).is_err());
        assert!(read(schema, &[48, 7, 6, 1, id, 5, 0, 5, 0]).is_err());
    }
}

#[test]
fn tagged_values_keep_original_bytes_and_selected_alternatives() {
    // X.690 8.14.4 example Type2..Type5.
    let text = Schema::primitive(BasicType::CharacterString(CharacterStringKind::Visible));
    let app = text.implicit(Application, 3).unwrap();
    let wrap = app.explicit(C, 2).unwrap();
    let nested = wrap.implicit(Application, 7).unwrap();
    let first = b"\x43\x05Jones";
    let last = b"\x67\x07\x43\x05Jones";
    emit(app, Input::Primitive(b"Jones"), first);
    emit(
        wrap,
        Input::Children(&mut [Child::item(first)]),
        b"\xa2\x07\x43\x05Jones",
    );
    emit(nested, Input::Children(&mut [Child::item(first)]), last);
    emit(
        app.implicit(C, 2).unwrap(),
        Input::Primitive(b"Jones"),
        b"\x82\x05Jones",
    );
    let arms = [INT, nested];
    let choice = Schema::choice(&arms).unwrap();
    emit(choice, Input::Choice(last), last);
    let mut slots = [Slot::EMPTY; 2];
    let doc = choice
        .decode_exact::<8>(last, limits(), &mut slots)
        .unwrap();
    assert_eq!(doc.node(0).unwrap().choice(), Some(1));
    let child = doc.node(1).unwrap();
    assert_eq!(child.parent(), Some(0));
    assert_eq!(child.element().encoded().as_ptr(), last[2..].as_ptr());
    assert_eq!(child.value().unwrap().contents(), b"Jones");
    for bad in [
        &b"\x47\x00"[..],
        b"\x67\x00",
        b"\x67\x04\x43\x00\x43\x00",
        b"\x67\x02\x63\x00",
        b"\x67\x03\x43\x01\x00",
    ] {
        assert!(read(choice, bad).is_err());
    }
}
#[test]
fn sets_order_by_selected_tag_and_count_choice_once() {
    let alternatives = [INT, Schema::primitive(Null)];
    let either = Schema::choice(&alternatives).unwrap();
    let fields = [
        Field::required(either),
        Field::required(Schema::primitive(OctetString)),
    ];
    let set = Schema::set(&fields).unwrap();
    let octets = &[4, 0];
    emit(
        set,
        Input::Children(&mut [Child::field(1, octets), Child::field(0, ONE)]),
        &[49, 5, 2, 1, 1, 4, 0],
    );
    emit(
        set,
        Input::Children(&mut [Child::field(0, &[5, 0]), Child::field(1, octets)]),
        &[49, 4, 4, 0, 5, 0],
    );
    assert_eq!(
        read(set, &[49, 7, 2, 1, 1, 4, 0, 5, 0]),
        Err(Error::Membership)
    );
    assert_eq!(read(set, &[49, 5, 4, 0, 2, 1, 1]), Err(Error::Ordering));
    assert_eq!(read(set, &[49, 4, 4, 0, 4, 0]), Err(Error::Ordering));
    // Class and number, not raw identifier byte or constructed bit.
    let fields = [
        Field::required(INT.explicit(C, 0).unwrap()),
        Field::required(INT.implicit(C, 31).unwrap()),
    ];
    let set = Schema::set(&fields).unwrap();
    emit(
        set,
        Input::Children(&mut [
            Child::field(1, &[159, 31, 1, 1]),
            Child::field(0, &[160, 3, 2, 1, 1]),
        ]),
        &[49, 9, 160, 3, 2, 1, 1, 159, 31, 1, 1],
    );
}

#[test]
fn collection_cardinality_sort_work_and_reader_limits() {
    let set = INT.set_of(1, 3).unwrap();
    let seq = INT.sequence_of(1, 3).unwrap();
    let big = &[2, 2, 0, 128];
    let small = &[2, 1, 255];
    let mut list = [Child::item(big), Child::item(small), Child::item(small)];
    emit(
        seq,
        Input::Children(&mut list),
        &[48, 10, 2, 2, 0, 128, 2, 1, 255, 2, 1, 255],
    );
    let sorted = [49, 10, 2, 1, 255, 2, 1, 255, 2, 2, 0, 128];
    let mut limited = limits();
    limited.work = 11;
    assert_eq!(
        set.prepare::<8>(
            Input::Children(&mut list),
            limited,
            &mut [0; 16],
            &mut [Slot::EMPTY; 4]
        )
        .err(),
        Some(Error::Work)
    );
    emit(set, Input::Children(&mut list), &sorted);
    assert_eq!(
        read(set, &[49, 7, 2, 2, 0, 128, 2, 1, 255]),
        Err(Error::Ordering)
    );
    assert_eq!(read(set, &[49, 0]), Err(Error::Membership));
    assert!(read(INT.set_of(0, 0).unwrap(), &[49, 0]).is_ok());
    assert!(read(INT.set_of(0, 2).unwrap(), &sorted).is_err());
    assert!(read(BOOL.set_of(0, 4).unwrap(), &sorted).is_err());
    assert_eq!(
        set.decode_exact::<8>(&sorted, limits(), &mut [Slot::EMPTY; 3])
            .err(),
        Some(Error::Workspace)
    );
    assert_eq!(
        set.decode_exact::<1>(&sorted, limits(), &mut [Slot::EMPTY; 4])
            .err(),
        Some(Error::Framing(DerError::InvalidLimits))
    );
    assert_eq!(
        set.prepare::<8>(
            Input::Children(&mut list),
            limits(),
            &mut [0; 11],
            &mut [Slot::EMPTY; 4]
        )
        .err(),
        Some(Error::Workspace)
    );
}
