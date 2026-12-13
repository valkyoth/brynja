//! BER schema selection and declaration-index lookup independent of wire order.
use brynja_encoding_ber::{
    BasicType::*,
    BerLimits, DecodeError as Error, DecodeLimits,
    schema::{Field, Schema, Slot},
};
use brynja_encoding_ber::{TagClass::*, schema::Bound};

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
const FLAG: Schema<'static> = Schema::basic(Boolean);
const NIL: Schema<'static> = Schema::basic(Null);

fn check(schema: Schema<'_>, wire: &[u8]) -> Result<(), Error> {
    schema.decode_exact::<8>(wire, LIMITS, &mut [Slot::EMPTY; 16], &mut [0; 64])?;
    Ok(())
}

#[test]
fn sequence_tracks_omission_and_explicit_default() -> Result<(), Error> {
    let mut constants = [Slot::EMPTY];
    let yes = FLAG.decode_exact::<8>(&[1, 1, 1], LIMITS, &mut constants, &mut [])?;
    let fields = [
        Field::optional(NIL),
        Field::required(INT),
        Field::defaulted(&yes),
    ];
    let seq = Schema::sequence(&fields)?;
    assert_eq!(
        fields.last().and_then(|f| f.default_encoding()),
        Some(&[1, 1, 1][..])
    );
    assert_eq!(fields.first().and_then(|f| f.default_encoding()), None);
    for optional in [&[][..], &[5, 0]] {
        for extra in [&[][..], &[1, 1, 1], &[1, 1, 255], &[1, 1, 0]] {
            let wire = [&[0x30, 0x80], optional, &[2, 1, 9], extra, &[0, 0]].concat();
            let mut slots = [Slot::EMPTY; 4];
            let doc = seq.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut [])?;
            assert_eq!(doc.encoded(), wire);
            assert_eq!(
                doc.child(0, 0).map(|n| n.encoded()),
                (!optional.is_empty()).then_some(optional)
            );
            assert_eq!(
                doc.child(0, 1)
                    .and_then(|n| n.value())
                    .ok_or(Error::Schema)?
                    .integer()?,
                9
            );
            assert_eq!(
                doc.child(0, 2).and_then(|n| n.value()?.boolean()),
                extra.last().map(|b| *b != 0)
            );
            assert!(doc.child(0, 3).is_none());
        }
    }
    for body in [
        &[][..],
        &[5, 0],
        &[1, 1, 1, 2, 1, 9],
        &[2, 1, 9, 5, 0],
        &[2, 1, 9, 2, 1, 9],
        &[2, 1, 9, 4, 0],
    ] {
        assert_eq!(
            check(seq, &[&[0x30, 128], body, &[0, 0]].concat()),
            Err(Error::Membership)
        );
    }
    Ok(())
}

#[test]
fn set_accepts_every_order_but_not_duplicate_alternatives() -> Result<(), Error> {
    let mut constants = [Slot::EMPTY];
    let default = INT.decode_exact::<8>(&[2, 1, 9], LIMITS, &mut constants, &mut [])?;
    let options = [NIL, Schema::basic(OctetString)];
    let fields = [
        Field::required(Schema::choice(&options)?),
        Field::defaulted(&default),
        Field::required(FLAG),
    ];
    let set = Schema::set(&fields)?;
    let elements = [&[5, 0][..], &[2, 1, 9], &[1, 1, 1]];
    let mut count = 0usize;
    for &a in &elements {
        for &b in &elements {
            for &c in &elements {
                let wire = [&[0x31, 128], a, b, c, &[0, 0]].concat();
                if a == b || b == c || c == a {
                    assert_eq!(check(set, &wire), Err(Error::Membership));
                    continue;
                }
                let mut slots = [Slot::EMPTY; 4];
                let doc = set.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut [])?;
                assert!(doc.children(0).map(|n| n.encoded()).eq([a, b, c]));
                for (i, &item) in elements.iter().enumerate() {
                    assert_eq!(doc.child(0, i).map(|n| n.encoded()), Some(item));
                }
                assert_eq!(doc.node(1).map(|n| n.encoded()), Some(a));
                assert_eq!(doc.child(0, 0).and_then(|n| n.choice()), Some(0));
                count = count.saturating_add(1);
            }
        }
    }
    assert_eq!(count, 6);
    check(set, &[0x31, 5, 1, 1, 2, 4, 0])?;
    assert_eq!(
        check(set, &[0x31, 7, 5, 0, 1, 1, 1, 4, 0]),
        Err(Error::Membership)
    );
    assert_eq!(
        check(set, &[0x31, 5, 5, 0, 2, 1, 9]),
        Err(Error::Membership)
    );
    Ok(())
}

#[test]
fn ambiguous_schemas_are_rejected_before_receiving_data() -> Result<(), Error> {
    for list in [&[][..], &[INT, INT]] {
        assert_eq!(Schema::choice(list).err(), Some(Error::Schema));
    }
    let choices = [NIL, INT];
    let choice = Schema::choice(&choices)?;
    assert!(Schema::choice(&[choice, FLAG]).is_err());
    assert!(choice.implicit(ContextSpecific, 0).is_err());
    assert!(INT.implicit(Universal, 30).is_err());
    assert!(INT.explicit(Universal, 30).is_err());
    assert!(Schema::choice(&[NIL.implicit(Private, 0)?, INT.explicit(Private, 0)?]).is_err());
    let adjacent = [
        Field::optional(choice),
        Field::optional(FLAG),
        Field::required(INT),
    ];
    assert!(Schema::set(&adjacent).is_err());
    assert!(Schema::sequence(&adjacent).is_err());
    let required = [Field::required(INT), Field::required(INT)];
    assert!(Schema::set(&required).is_err());
    check(Schema::sequence(&required)?, &[0x30, 6, 2, 1, 1, 2, 1, 2])?;
    let separated = [
        Field::optional(choice),
        Field::required(FLAG),
        Field::required(INT),
    ];
    check(Schema::sequence(&separated)?, &[0x30, 6, 1, 1, 1, 2, 1, 0])?;
    Ok(())
}

#[test]
fn collection_ordinal_order_and_count_bounds() -> Result<(), Error> {
    assert!(INT.sequence_of(1, 0).is_err());
    assert!(INT.set_of(3, 2).is_err());
    for (tag, limited, empty) in [
        (0x30, INT.sequence_of(2, 3)?, INT.sequence_of(0, 0)?),
        (0x31, INT.set_of(2, 3)?, INT.set_of(0, 0)?),
    ] {
        check(empty, &[tag, 0])?;
        assert_eq!(check(empty, &[tag, 3, 2, 1, 0]), Err(Error::Membership));
        assert_eq!(check(limited, &[tag, 0]), Err(Error::Membership));
        assert_eq!(check(limited, &[tag, 3, 2, 1, 1]), Err(Error::Membership));
        assert_eq!(check(limited, &[tag, 5, 2, 1, 1, 5, 0]), Err(Error::Tag));
        assert_eq!(
            check(limited, &[tag, 12, 2, 1, 0, 2, 1, 1, 2, 1, 2, 2, 1, 3]),
            Err(Error::Membership)
        );
        for expected in [&[7u8, 7][..], &[10, 7, 10], &[10, 10, 7], &[7, 10, 10]] {
            let mut wire = vec![tag, 128];
            for &n in expected {
                wire.extend([2, 1, n]);
            }
            wire.extend([0, 0]);
            let mut slots = [Slot::EMPTY; 4];
            let doc = limited.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut [])?;
            assert_eq!(doc.encoded(), wire);
            for (i, &n) in expected.iter().enumerate() {
                let item = doc.child(0, i).ok_or(Error::Schema)?;
                assert_eq!(item.parent(), Some(0));
                assert_eq!(item.field(), i);
                assert_eq!(item.value().ok_or(Error::Schema)?.integer()?, i128::from(n));
            }
        }
    }
    Ok(())
}

#[test]
fn choice_never_falls_back_to_unlisted_universal_types() -> Result<(), Error> {
    let options = [NIL, FLAG, Schema::basic(OctetString)];
    let choice = Schema::choice(&options)?;
    for (wire, selected) in [
        (&[5, 0][..], 0),
        (&[1, 1, 3], 1),
        (&[4, 0], 2),
        (&[0x24, 0], 2),
    ] {
        let mut slots = [Slot::EMPTY];
        let doc = choice.decode_exact::<8>(wire, LIMITS, &mut slots, &mut [])?;
        assert_eq!(doc.node_count(), 1);
        assert_eq!(doc.node(0).and_then(|n| n.choice()), Some(selected));
    }
    for tag in [7, 20, 21, 25, 27] {
        assert_eq!(check(choice, &[tag, 0]), Err(Error::Tag));
        assert_eq!(check(choice, &[tag | 32, 0]), Err(Error::Tag));
    }
    assert_eq!(check(choice, &[0x21, 0]), Err(Error::Tag));
    assert_eq!(check(choice, &[1, 0]), Err(Error::Contents));
    Ok(())
}

#[test]
fn prefixes_preserve_forms_and_explicit_cardinality() -> Result<(), Error> {
    let inner = Schema::basic(OctetString).implicit(ContextSpecific, 31)?;
    let explicit = inner.explicit(Application, 128)?;
    for child in [&[0x9f, 31, 1, 9][..], &[0xbf, 31, 3, 4, 1, 9]] {
        let wire = [&[0x7f, 129, 0, 128], child, &[0, 0]].concat();
        let mut slots = [Slot::EMPTY; 2];
        let mut scratch = [0];
        let doc = explicit.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut scratch)?;
        let item = doc.child(0, 0).ok_or(Error::Membership)?;
        assert_eq!(item.encoded(), child);
        assert_eq!(item.value().ok_or(Error::Schema)?.payload(), [9]);
        assert!(doc.node(0).and_then(|n| n.value()).is_none());
    }
    let wrapped = NIL.explicit(ContextSpecific, 0)?;
    for wire in [
        &[0x80, 2, 5, 0][..],
        &[0xa0, 0],
        &[0xa0, 4, 5, 0, 5, 0],
        &[0xa0, 2, 4, 0],
    ] {
        assert!(check(wrapped, wire).is_err());
    }
    check(wrapped.implicit(Private, 1)?, &[0xe1, 2, 5, 0])?;
    check(INT.implicit(Application, 2)?, &[0x42, 1, 2])?;
    assert_eq!(
        check(INT.implicit(Application, 2)?, &[0x62, 0]),
        Err(Error::Tag)
    );
    Ok(())
}

#[test]
fn open_pair_requires_one_binding_and_the_same_wire_selector() -> Result<(), Error> {
    let id = Schema::basic(ObjectIdentifier);
    let entries: [(&[u8], Bound<'_>); 3] = [
        (b"*", Bound::Required(INT)),
        (b"+", Bound::Optional(NIL)),
        (b",", Bound::Absent),
    ];
    assert!(Schema::bind_open_pair(id, b"-", &entries).is_err());
    assert!(
        Schema::bind_open_pair(
            INT,
            b"1",
            &[(b"1", Bound::Absent), (b"1", Bound::Required(INT))]
        )
        .is_err()
    );
    assert!(Schema::bind_open_pair(FLAG, &[0], &[(&[0], Bound::Absent)]).is_err());
    let required = Schema::bind_open_pair(id, b"*", &entries)?;
    let optional = Schema::bind_open_pair(id, b"+", &entries)?;
    let absent = Schema::bind_open_pair(id, b",", &entries)?;
    check(required.schema()?, &[0x30, 7, 6, 129, 1, 42, 2, 1, 5])?;
    assert_eq!(
        check(required.schema()?, &[0x30, 6, 6, 1, 43, 2, 1, 5]),
        Err(Error::Constraint)
    );
    assert_eq!(
        check(required.schema()?, &[0x30, 3, 6, 1, 42]),
        Err(Error::Membership)
    );
    assert_eq!(
        check(required.schema()?, &[0x30, 5, 6, 1, 42, 5, 0]),
        Err(Error::Membership)
    );
    check(optional.schema()?, &[0x30, 3, 6, 1, 43])?;
    check(optional.schema()?, &[0x30, 5, 6, 1, 43, 5, 0])?;
    check(absent.schema()?, &[0x30, 3, 6, 1, 44])?;
    assert_eq!(
        check(absent.schema()?, &[0x30, 5, 6, 1, 44, 5, 0]),
        Err(Error::Membership)
    );
    Ok(())
}

#[test]
fn extensions_preserve_unknowns_but_not_invalid_known_fields() -> Result<(), Error> {
    let root = [Field::required(INT), Field::optional(NIL)];
    let additions = [Field::optional(FLAG)];
    let seq = Schema::sequence_extensible(&root, &additions)?;
    assert_eq!(
        Schema::sequence_extensible(&root, &[Field::required(FLAG)]).err(),
        Some(Error::Schema)
    );
    // An older sender knows only the root, even for a defaulted addition.
    let older = b"\x30\x03\x02\x01\x07";
    check(seq, older)?;
    let mut constants = [Slot::EMPTY];
    let yes = FLAG.decode_exact::<8>(&[1, 1, 1], LIMITS, &mut constants, &mut [])?;
    let defaults = [Field::defaulted(&yes)];
    check(Schema::sequence_extensible(&root, &defaults)?, older)?;
    let wire = b"\x30\x80\x02\x01\x07\x01\x01\xff\xa0\x80\x05\x00\0\0\x81\x00\0\0";
    let mut slots = [Slot::EMPTY; 5];
    let doc = seq.decode_exact::<8>(wire, LIMITS, &mut slots, &mut [])?;
    assert_eq!(doc.node_count(), 5);
    assert!(doc.child(0, 1).is_none());
    assert_eq!(
        doc.child(0, 2).and_then(|n| n.value()?.boolean()),
        Some(true)
    );
    let ext = doc.child(0, 3).ok_or(Error::Membership)?;
    assert!(ext.is_opaque() && ext.value().is_none());
    assert_eq!(ext.encoded(), b"\xa0\x80\x05\x00\0\0");
    assert_eq!(doc.child(0, 4).map(|n| n.encoded()), Some(&b"\x81\0"[..]));
    assert_eq!(
        check(Schema::sequence(&root)?, wire),
        Err(Error::Membership)
    );
    for bad in [
        &b"\x30\x02\x80\x00"[..],
        b"\x30\x03\x01\x01\xff",
        b"\x30\x06\x02\x01\x07\x02\x01\x01",
        b"\x30\x07\x02\x01\x07\x80\x00\x05\x00",
        b"\x30\x08\x02\x01\x07\x80\x00\x01\x01\xff",
    ] {
        assert_eq!(check(seq, bad), Err(Error::Membership));
    }
    assert_eq!(
        check(seq, b"\x30\x05\x02\x01\x07\x01\x00"),
        Err(Error::Contents)
    );
    assert!(Schema::sequence_extensible(&root, &[Field::optional(INT)]).is_err());
    assert!(Schema::set_extensible(&root, &[Field::optional(Schema::opaque())]).is_err());
    Ok(())
}

#[test]
fn extensible_sets_keep_membership_and_disjoint_identifiers() -> Result<(), Error> {
    let options = [INT, FLAG];
    let root = [Field::required(Schema::choice(&options)?)];
    let additions = [Field::optional(NIL)];
    let set = Schema::set_extensible(&root, &additions)?;
    assert_eq!(
        Schema::set_extensible(&root, &[Field::required(NIL)]).err(),
        Some(Error::Schema)
    );
    let older = b"\x31\x03\x02\x01\x07";
    check(set, older)?;
    let mut constants = [Slot::EMPTY];
    let nil = NIL.decode_exact::<8>(&[5, 0], LIMITS, &mut constants, &mut [])?;
    let defaults = [Field::defaulted(&nil)];
    check(Schema::set_extensible(&root, &defaults)?, older)?;
    check(set, b"\x31\x09\x80\x00\x05\x00\x40\x00\x01\x01\xff")?;
    for bad in [
        &b"\x31\x02\x80\x00"[..],
        b"\x31\x02\x05\x00",
        b"\x31\x07\x80\x00\x01\x01\xff\xa0\x00",
        b"\x31\x06\x02\x01\x07\x01\x01\xff",
        b"\x31\x07\x05\x00\x01\x01\xff\x05\x00",
    ] {
        assert_eq!(check(set, bad), Err(Error::Membership));
    }
    Ok(())
}

#[test]
fn opaque_and_extensible_choice_keep_frame_limits() -> Result<(), Error> {
    let arms = [INT, FLAG];
    let open = Schema::choice_extensible(&arms)?;
    let wire = b"\xa0\x80\x30\x02\x05\x00\0\0";
    for schema in [open, Schema::opaque()] {
        let mut slots = [Slot::EMPTY];
        let mut retained = [0; 8];
        let mut stream = schema.decoder::<8>(LIMITS, &mut slots, &mut [], &mut retained)?;
        for b in wire {
            stream.feed(core::slice::from_ref(b))?;
        }
        let doc = stream.finish()?;
        let root = doc.node(0).ok_or(Error::Membership)?;
        assert!(root.is_opaque() && root.choice().is_none() && root.value().is_none());
        assert_eq!(root.encoded(), wire);
        assert_eq!(doc.node_count(), 1);
        assert!(check(schema, b"\xa0\x80\x30\x02\x05\x00").is_err());
        assert!(check(schema, b"\xa0\x02\x05\x01").is_err());
        assert!(check(schema, b"\x80\x00\x81\x00").is_err());
        let mut limits = LIMITS;
        limits.framing.nodes = 2;
        assert!(matches!(
            schema.decode_exact::<8>(wire, limits, &mut slots, &mut []),
            Err(Error::Framing(_))
        ));
        limits = LIMITS;
        limits.value_bytes = 3;
        assert_eq!(
            schema
                .decode_exact::<8>(wire, limits, &mut slots, &mut [])
                .err(),
            Some(Error::ValueLimit)
        );
    }
    let mut slots = [Slot::EMPTY];
    let one = DecodeLimits { work: 1, ..LIMITS };
    Schema::opaque().decode_exact::<8>(wire, one, &mut slots, &mut [])?;
    let none = DecodeLimits { work: 0, ..LIMITS };
    assert_eq!(
        Schema::opaque()
            .decode_exact::<8>(wire, none, &mut slots, &mut [])
            .err(),
        Some(Error::Work)
    );
    let known = open.decode_exact::<8>(b"\x02\x01\x05", LIMITS, &mut slots, &mut [])?;
    assert_eq!(known.node(0).and_then(|n| n.choice()), Some(0));
    assert_eq!(check(open, b"\x02\x00"), Err(Error::Contents));
    assert_eq!(check(open, b"\x22\x00"), Err(Error::Tag));
    assert!(Schema::set(&[Field::optional(open), Field::required(NIL)]).is_err());
    assert!(Schema::sequence(&[Field::optional(INT), Field::required(open)]).is_err());
    Ok(())
}

#[test]
fn open_table_selects_from_completed_wire_discriminator() -> Result<(), Error> {
    let id = Schema::basic(ObjectIdentifier);
    let entries: [(&[u8], Bound<'_>); 4] = [
        (b"*", Bound::Required(INT)),
        (b"+", Bound::Optional(NIL)),
        (b",", Bound::Absent),
        (b"-", Bound::Required(Schema::opaque())),
    ];
    let table = Schema::bind_open_table(&id, &entries)?;
    let wire = b"\x30\x80\x06\x81\x01*\x02\x01\x07\0\0";
    let mut slots = [Slot::EMPTY; 3];
    for split in 0..=wire.len() {
        let (left, right) = wire.split_at(split);
        let mut retained = [0; 11];
        let mut decoder = table.decoder::<8>(LIMITS, &mut slots, &mut [], &mut retained)?;
        decoder.feed(left)?;
        decoder.feed(right)?;
        let doc = decoder.finish()?;
        assert_eq!(
            doc.child(0, 1)
                .and_then(|n| n.value())
                .ok_or(Error::Schema)?
                .integer()?,
            7
        );
        assert_eq!(doc.encoded(), wire);
    }
    check(table, b"\x30\x03\x06\x01+")?;
    check(table, b"\x30\x05\x06\x01+\x05\x00")?;
    check(table, b"\x30\x03\x06\x01,")?;
    check(table, b"\x30\x05\x06\x01-\xa0\x00")?;
    for bad in [
        &b"\x30\x03\x06\x01*"[..],
        b"\x30\x05\x06\x01*\x05\x00",
        b"\x30\x05\x06\x01,\x05\x00",
        b"\x30\x07\x06\x01+\x05\x00\x05\x00",
        b"\x30\x00",
    ] {
        assert!(check(table, bad).is_err());
    }
    assert_eq!(check(table, b"\x30\x03\x06\x01."), Err(Error::Constraint));
    assert_eq!(
        check(table, b"\x30\x05\x06\x01.\x05\x00"),
        Err(Error::Constraint)
    );
    assert!(Schema::bind_open_table(&id, &[]).is_err());
    assert!(Schema::bind_open_table(&id, &[(b"*".as_slice(), Bound::Absent); 2]).is_err());
    assert!(Schema::bind_open_table(&id, &[(b"\x80", Bound::Absent)]).is_err());
    assert!(Schema::bind_open_table(&FLAG, &entries).is_err());
    // Three tag selections, two payload octets, one entry and one key octet.
    let exact = DecodeLimits { work: 7, ..LIMITS };
    table.decode_exact::<8>(wire, exact, &mut slots, &mut [])?;
    let short = DecodeLimits { work: 6, ..LIMITS };
    assert_eq!(
        table
            .decode_exact::<8>(wire, short, &mut slots, &mut [])
            .err(),
        Some(Error::Work)
    );
    Ok(())
}
