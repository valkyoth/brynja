//! Fixed schemas with independent wire answers for §§8.9–18 and 8.24.
use super::{Input, LIMITS, Schema, ber, pair, receive};
use ber::schema::{Bound, Child, External, ExternalEncoding, Field, Identification, Slot};
use ber::{
    BasicType as B,
    LengthForm::{Definite, Indefinite},
    TagClass::ContextSpecific,
};

const INT: Schema<'static> = Schema::basic(B::Integer);
const EMPTY: Schema<'static> = Schema::basic(B::Null);
const N: &[u8] = b"\x02\x01\xfe";
const FLAG: &[u8] = b"\x01\x01\x01";

#[cfg_attr(test, test)]
pub fn fields_and_defaults() {
    // Default TRUE is permitted both explicitly and by omission.
    let mut slots = [Slot::EMPTY];
    let yes = Schema::basic(B::Boolean)
        .decode_exact::<6>(b"\x01\x01\xff", LIMITS, &mut slots, &mut [])
        .unwrap();
    let default = Field::defaulted(&yes);
    let fields = [Field::required(INT), Field::optional(EMPTY), default];
    let seq = Schema::sequence(&fields).unwrap();
    let set = Schema::set(&fields).unwrap();
    let n = Child::field(0, N);
    let flag = Child::field(2, FLAG);
    for (schema, explicit, wire) in [
        (seq, [n, flag], b"\x30\x80\x02\x01\xfe\x01\x01\x01\0\0"),
        (set, [flag, n], b"\x31\x80\x01\x01\x01\x02\x01\xfe\0\0"),
    ] {
        pair(
            schema,
            Input::Children(Indefinite, &explicit),
            wire,
            |doc| {
                assert_eq!(doc.child(0, 0).unwrap().value().unwrap().integer(), Ok(-2));
                assert!(doc.child(0, 1).is_none());
                assert_eq!(
                    doc.child(0, 2).unwrap().value().unwrap().boolean(),
                    Some(true)
                );
            },
        );
        let omitted = [wire[0], 3, 2, 1, 254];
        pair(schema, Input::Children(Definite, &[n]), &omitted, |doc| {
            assert_eq!(doc.node_count(), 2);
            assert!(doc.child(0, 2).is_none());
            assert_eq!(default.default_encoding(), Some(&b"\x01\x01\xff"[..]));
        });
    }
}

#[cfg_attr(test, test)]
pub fn collections() {
    let children = [Child::item(N), Child::item(b"\x02\x01\x03"), Child::item(N)];
    for (schema, wire) in [
        (
            INT.sequence_of(3, 3).unwrap(),
            b"\x30\x09\x02\x01\xfe\x02\x01\x03\x02\x01\xfe",
        ),
        (
            INT.set_of(3, 3).unwrap(),
            b"\x31\x09\x02\x01\xfe\x02\x01\x03\x02\x01\xfe",
        ),
    ] {
        pair(schema, Input::Children(Definite, &children), wire, |doc| {
            let items = doc
                .children(0)
                .map(|child| (child.field(), child.value().unwrap().integer().unwrap()));
            assert!(items.eq([(0, -2), (1, 3), (2, -2)]));
        });
    }
}

#[cfg_attr(test, test)]
pub fn choice_and_tags() {
    // Implicit [128] uses two base-128 digits. Explicit [1] wraps a NULL.
    let high = INT.implicit(ContextSpecific, 128).unwrap();
    let wrapper = EMPTY.explicit(ContextSpecific, 1).unwrap();
    let options = [high, wrapper];
    let choice = Schema::choice(&options).unwrap();
    let implicit = b"\x9f\x81\x00\x01\xfe";
    let explicit = b"\xa1\x80\x05\0\0\0";
    pair(high, Input::signed(&[254]).unwrap(), implicit, |d| {
        assert_eq!(d.node(0).unwrap().value().unwrap().integer(), Ok(-2));
    });
    pair(
        wrapper,
        Input::Children(Indefinite, &[Child::item(b"\x05\0")]),
        explicit,
        |d| {
            assert_eq!(d.node(1).unwrap().value().unwrap().kind(), B::Null);
        },
    );
    for (i, wire) in [implicit.as_slice(), explicit.as_slice()]
        .into_iter()
        .enumerate()
    {
        pair(choice, Input::Selected(wire), wire, |d| {
            assert_eq!(d.node(0).unwrap().choice(), Some(i));
            assert_eq!(d.node(0).unwrap().encoded(), wire);
        });
    }
}

#[cfg_attr(test, test)]
pub fn open_values_and_opaque_policy() {
    // Bind only within one SEQUENCE. A different record's selector is
    // never an input to this table.
    let key = Schema::basic(B::ObjectIdentifier);
    let entries: &[(&[u8], Bound<'_>)] = &[(b"+", Bound::Required(INT)), (b"*", Bound::Absent)];
    let table = Schema::bind_open_table(&key, entries).unwrap();
    let record = [Child::field(0, b"\x06\x01+"), Child::field(1, N)];
    pair(
        table,
        Input::Children(Definite, &record),
        b"\x30\x06\x06\x01+\x02\x01\xfe",
        |d| {
            assert!(
                d.child(0, 0)
                    .unwrap()
                    .value()
                    .unwrap()
                    .arcs()
                    .unwrap()
                    .eq([Ok(1), Ok(3)])
            );
            assert_eq!(d.child(0, 1).unwrap().value().unwrap().integer(), Ok(-2));
        },
    );
    assert!(
        table
            .decode_exact::<6>(
                b"\x30\x06\x06\x01*\x02\x01\xfe",
                LIMITS,
                &mut [Slot::EMPTY; 3],
                &mut []
            )
            .is_err()
    );
    let arms = [INT, EMPTY];
    let closed = Schema::choice(&arms).unwrap();
    let open = Schema::choice_extensible(&arms).unwrap();
    // Framing alone accepts an unfamiliar [3]. Only allow a known,
    // type-checked arm into the application's dispatch.
    let allowed =
        |n: ber::schema::Node<'_>| !n.is_opaque() && n.choice().is_some() && n.value().is_some();
    receive(open, N, |d| assert!(allowed(d.node(0).unwrap())));
    let other = b"\x83\x01\xff";
    assert!(
        closed
            .decode_exact::<6>(other, LIMITS, &mut [Slot::EMPTY], &mut [])
            .is_err()
    );
    for schema in [open, Schema::opaque()] {
        pair(schema, Input::Selected(other), other, |d| {
            let n = d.node(0).unwrap();
            assert!(n.is_opaque());
            assert_eq!(n.encoded(), other);
            assert!(n.choice().is_none() && n.value().is_none());
            assert!(!allowed(n));
        });
    }
    assert!(
        open.decode_exact::<6>(b"\x02\0", LIMITS, &mut [Slot::EMPTY], &mut [])
            .is_err()
    );
}

#[cfg_attr(test, test)]
pub fn associated_types() {
    // INSTANCE OF and EXTERNAL use universal 8 but distinct descriptors.
    let instance = External::instance_of(&[43], &INT).unwrap();
    let fields = [
        Child::field(0, b"\x06\x01+"),
        Child::field(1, b"\xa0\x03\x02\x01\xfe"),
    ];
    pair(
        instance.schema().unwrap(),
        Input::Children(Definite, &fields),
        b"\x28\x08\x06\x01+\xa0\x03\x02\x01\xfe",
        |d| {
            assert_eq!(d.node_count(), 4);
            assert_eq!(d.node(3).unwrap().value().unwrap().integer(), Ok(-2));
        },
    );
    let x = External::new(None, Some(&[7]), false, ExternalEncoding::Octets).unwrap();
    let fields = [
        Child::field(0, b"\x02\x01\x07"),
        Child::field(1, b"\x81\x02XY"),
    ];
    pair(
        x.schema().unwrap(),
        Input::Children(Indefinite, &fields),
        b"\x28\x80\x02\x01\x07\x81\x02XY\0\0",
        |d| {
            assert_eq!(d.child(0, 0).unwrap().value().unwrap().integer(), Ok(7));
            assert_eq!(d.child(0, 1).unwrap().value().unwrap().payload(), b"XY");
        },
    );
    // EMBEDDED PDV and unrestricted CHARACTER STRING: fixed [5] NULL
    // identification within [0], followed by the [2] value octets.
    let fields = [
        Child::field(0, b"\xa0\x02\x85\0"),
        Child::field(1, b"\x82\x02XY"),
    ];
    for (schema, wire) in [
        (
            Identification::Fixed.embedded_pdv().unwrap(),
            b"\x2b\x08\xa0\x02\x85\0\x82\x02XY",
        ),
        (
            Identification::Fixed.character_string().unwrap(),
            b"\x3d\x08\xa0\x02\x85\0\x82\x02XY",
        ),
    ] {
        pair(schema, Input::Children(Definite, &fields), wire, |d| {
            assert_eq!(d.node(2).unwrap().value().unwrap().kind(), B::Null);
            assert_eq!(d.child(0, 1).unwrap().value().unwrap().payload(), b"XY");
        });
    }
}
