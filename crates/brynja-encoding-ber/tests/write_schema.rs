//! Public structured output keeps BER order and checks each supplied boundary.
mod encode;
use brynja_encoding_ber::{
    BasicType::*,
    EncodeError as Error,
    LengthForm::{Definite, Indefinite, Long},
    TagClass::Application,
    schema::{
        Bound, Child, External, ExternalEncoding, Field, Identification as Id,
        Input::{Children, Primitive, Segments, Selected},
        Schema, Segment, Slot,
    },
};
use encode::{LIMITS, check, reject};

const INT: Schema<'static> = Schema::basic(Integer);
const NIL: Schema<'static> = Schema::basic(Null);
const NINE: &[u8] = &[2, 1, 9];
const ZERO: &[u8] = &[2, 1, 0];
const EMPTY: &[u8] = &[5, 0];
const ID: &[u8] = &[6, 1, 42];

#[test]
fn sequence_and_set_use_declaration_indices_and_preserve_defaults() -> Result<(), Error> {
    let mut constants = [Slot::EMPTY];
    let yes =
        Schema::basic(Boolean).decode_exact::<8>(&[1, 1, 1], LIMITS, &mut constants, &mut [])?;
    let fields = [
        Field::optional(NIL),
        Field::required(INT),
        Field::defaulted(&yes),
    ];
    let a = Child::field(0, EMPTY);
    let b = Child::field(1, NINE);
    let c = Child::field(2, &[1, 1, 1]);
    let sequence = Schema::sequence(&fields)?;
    let set = Schema::set(&fields)?;
    check(sequence, Children(Definite, &[b]), &[0x30, 3, 2, 1, 9])?;
    check(
        sequence,
        Children(Indefinite, &[a, b, c]),
        &[0x30, 128, 5, 0, 2, 1, 9, 1, 1, 1, 0, 0],
    )?;
    check(
        set,
        Children(Long(2), &[c, b, a]),
        &[0x31, 130, 0, 8, 1, 1, 1, 2, 1, 9, 5, 0],
    )?;
    check(set, Children(Indefinite, &[b]), &[0x31, 128, 2, 1, 9, 0, 0])?;
    reject(sequence, Children(Definite, &[b, a]));
    for schema in [sequence, set] {
        for bad in [
            &[b, b][..],
            &[a, c],
            &[Child::item(NINE)],
            &[Child::field(2, NINE)],
        ] {
            reject(schema, Children(Definite, bad));
        }
    }
    Ok(())
}

#[test]
fn collections_preserve_order_and_enforce_one_item_per_child() -> Result<(), Error> {
    let a = Child::item(NINE);
    let b = Child::item(ZERO);
    for (schema, tag) in [(INT.sequence_of(0, 3)?, 0x30), (INT.set_of(0, 3)?, 0x31)] {
        check(schema, Children(Definite, &[]), &[tag, 0])?;
        check(
            schema,
            Children(Indefinite, &[a, b, b]),
            &[tag, 128, 2, 1, 9, 2, 1, 0, 2, 1, 0, 0, 0],
        )?;
        for bad in [
            &[a, b, b, b][..],
            &[Child::item(EMPTY)],
            &[Child::field(0, NINE)],
            &[Child::item(&[2, 1, 9, 2, 1, 0])],
            &[Child::item(&[2]), Child::item(&[1, 9, 2, 1, 0])],
        ] {
            reject(schema, Children(Definite, bad));
        }
    }
    reject(INT.set_of(1, 2)?, Children(Definite, &[]));
    Ok(())
}

#[test]
fn implicit_explicit_and_choice_preserve_effective_form() -> Result<(), Error> {
    let app = INT.implicit(Application, 128)?;
    let high = &[0x5f, 0x81, 0, 1, 42];
    check(app, Primitive(&[42]), high)?;
    let tagged = Schema::basic(OctetString).implicit(Application, 2)?;
    check(
        tagged,
        Segments(Indefinite, &[Segment::Octets(b"x")]),
        b"\x62\x80\x04\x01x\0\0",
    )?;
    let options = [app, NIL];
    let choice = Schema::choice(&options)?;
    for selected in [&high[..], EMPTY] {
        check(choice, Selected(selected), selected)?;
    }
    reject(choice, Selected(NINE));
    reject(choice, Primitive(&[42]));
    let explicit = choice.explicit(Application, 3)?;
    let child = Child::item(high);
    check(
        explicit,
        Children(Indefinite, &[child]),
        &[0x63, 128, 0x5f, 0x81, 0, 1, 42, 0, 0],
    )?;
    for bad in [&[][..], &[child, child], &[Child::item(NINE)]] {
        reject(explicit, Children(Definite, bad));
    }
    Ok(())
}

#[test]
fn extension_placement_and_opaque_selection() -> Result<(), Error> {
    let roots = [Field::required(INT)];
    let additions = [Field::optional(NIL)];
    let root = Child::field(0, NINE);
    let extension = Child::field(2, &[0x85, 0]);
    let seq = Schema::sequence_extensible(&roots, &additions)?;
    let set = Schema::set_extensible(&roots, &additions)?;
    check(
        seq,
        Children(Definite, &[root, extension]),
        &[0x30, 5, 2, 1, 9, 0x85, 0],
    )?;
    check(
        set,
        Children(Definite, &[extension, root]),
        &[0x31, 5, 0x85, 0, 2, 1, 9],
    )?;
    reject(seq, Children(Definite, &[extension, root]));
    reject(
        set,
        Children(Definite, &[root, Child::field(2, &[5, 1, 1])]),
    );
    let arms = [INT, NIL];
    let open = Schema::choice_extensible(&arms)?;
    for schema in [Schema::opaque(), open] {
        let wire = &[0xa0, 128, 4, 0, 0, 0];
        check(schema, Selected(wire), wire)?;
        reject(schema, Selected(&[4, 0, 4, 0]));
    }
    reject(open, Selected(&[2, 0]));
    Ok(())
}

#[test]
fn bound_open_types_and_discriminator_table() -> Result<(), Error> {
    let id = Schema::basic(ObjectIdentifier);
    let entries: [(&[u8], Bound<'_>); 3] = [
        (b"*", Bound::Required(INT)),
        (b"+", Bound::Optional(NIL)),
        (b",", Bound::Absent),
    ];
    let pair = Schema::bind_open_pair(id, b"*", &entries)?;
    let table = Schema::bind_open_table(&id, &entries)?;
    let key = Child::field(0, ID);
    let value = Child::field(1, NINE);
    for schema in [pair.schema()?, table] {
        check(
            schema,
            Children(Definite, &[key, value]),
            &[0x30, 6, 6, 1, 42, 2, 1, 9],
        )?;
        reject(schema, Children(Definite, &[key]));
        reject(schema, Children(Definite, &[key, Child::field(1, EMPTY)]));
        reject(
            schema,
            Children(Definite, &[Child::field(0, &[6, 1, 44]), value]),
        );
        reject(
            schema,
            Children(Definite, &[Child::field(0, &[6, 1, 45]), value]),
        );
    }
    check(
        table,
        Children(Definite, &[Child::field(0, &[6, 1, 43])]),
        &[0x30, 3, 6, 1, 43],
    )?;
    Ok(())
}

#[test]
fn instance_and_external_reference_encodings() -> Result<(), Error> {
    let instance = External::instance_of(&[42], &INT)?;
    let single = External::new(Some(&[42]), None, false, ExternalEncoding::Single(&INT))?;
    let id = Child::field(0, ID);
    let value = Child::field(1, &[0xa0, 3, 2, 1, 9]);
    for schema in [instance.schema()?, single.schema()?] {
        check(
            schema,
            Children(Definite, &[id, value]),
            &[0x28, 8, 6, 1, 42, 0xa0, 3, 2, 1, 9],
        )?;
        reject(
            schema,
            Children(Definite, &[Child::field(0, &[6, 1, 43]), value]),
        );
        reject(
            schema,
            Children(Definite, &[id, Child::field(1, &[0xa0, 2, 5, 0])]),
        );
    }
    let indirect = External::new(None, Some(&[5]), false, ExternalEncoding::Bits)?;
    let context = &[2, 1, 5];
    check(
        indirect.schema()?,
        Children(
            Indefinite,
            &[
                Child::field(0, context),
                Child::field(1, &[0x82, 2, 3, 255]),
            ],
        ),
        &[0x28, 128, 2, 1, 5, 0x82, 2, 3, 255, 0, 0],
    )?;
    let both = External::new(Some(&[42]), Some(&[5]), true, ExternalEncoding::Octets)?;
    let fields = [
        id,
        Child::field(1, context),
        Child::field(2, b"\x07\x01A"),
        Child::field(3, &[0x81, 1, 9]),
    ];
    check(
        both.schema()?,
        Children(Definite, &fields),
        &[0x28, 12, 6, 1, 42, 2, 1, 5, 7, 1, 65, 0x81, 1, 9],
    )
}

#[test]
fn embedded_pdv_and_unrestricted_character_identification() -> Result<(), Error> {
    for (binding, code) in [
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
    ] {
        let first = [&[0xa0, 128][..], code, &[0, 0]].concat();
        let data = &[0xa2, 128, 4, 1, 9, 0, 0];
        let parts = [Child::field(0, &first), Child::field(1, data)];
        let input = Children(Indefinite, &parts);
        for (outer, schema) in [
            (0x2b, binding.embedded_pdv()?),
            (0x3d, binding.character_string()?),
        ] {
            let answer = [&[outer, 128][..], &first, data, &[0, 0]].concat();
            check(schema, input, &answer)?;
            reject(schema, Children(Indefinite, &[Child::field(0, &first)]));
        }
        reject(Id::Syntax(&[44]).embedded_pdv()?, input);
        reject(Id::Syntax(&[44]).character_string()?, input);
    }
    Ok(())
}
