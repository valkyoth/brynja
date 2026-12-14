//! Output order, membership and one-child-per-descriptor contracts.
use brynja_encoding_cer::{
    BasicType::*,
    CerLimits, DecodeError as D, DecodeLimits, EncodeError as E,
    TagClass::{self, ContextSpecific as C},
    schema::{
        Bound, Child, External, ExternalEncoding as Transfer, Field, Identification as Id, Input,
        Schema, Slot, Workspace,
    },
};
const LIMITS: DecodeLimits = DecodeLimits {
    framing: CerLimits {
        input_bytes: 8192,
        depth: 8,
        nodes: 100,
        work: 8292,
    },
    value_bytes: 4096,
    work: 40000,
};

fn produce(
    s: Schema<'_>,
    input: Input<'_>,
    limits: DecodeLimits,
    order: &mut [usize],
    dst: &mut [u8],
) -> Result<(), E> {
    let n = s.encoded_len::<8>(input, limits)?;
    let mut stage = vec![0x55; n];
    let mut slots = [Slot::EMPTY; 48];
    let mut scratch = [0; 4096];
    let d = s.prepare::<8>(
        input,
        limits,
        &mut stage,
        Workspace {
            slots: &mut slots,
            scratch: &mut scratch,
            order,
        },
    )?;
    assert_eq!(d.encoded().len(), n);
    d.write_exact(dst)
}

fn exact(s: Schema<'_>, children: &[Child<'_>], expected: &[u8]) -> Result<(), E> {
    let mut dst = vec![0x55; expected.len()];
    let mut order = vec![usize::MAX; children.len()];
    produce(s, Input::Children(children), LIMITS, &mut order, &mut dst)?;
    assert_eq!(dst, expected);
    s.decode_exact::<8>(expected, LIMITS, &mut [Slot::EMPTY; 48], &mut [0; 4096])?;
    Ok(())
}

#[test]
fn nested_choice_set_and_explicit_tag_use_schema_order() -> Result<(), E> {
    let int = Schema::basic(Integer);
    let b = [int.implicit(C, 2)?, int.implicit(C, 4)?];
    let b = Schema::choice(&b)?;
    let wrapped = b.explicit(C, 1)?;
    let inner = [int.implicit(C, 6)?, int.implicit(C, 0)?];
    let outer = [int.implicit(C, 5)?, Schema::choice(&inner)?];
    let branch = Schema::choice(&outer)?;
    let fields = [
        Field::required(int.implicit(C, 3)?),
        Field::required(wrapped),
        Field::required(branch),
    ];
    let set = Schema::set(&fields)?;
    let a = Child::field(0, &[0x83, 1, 1]);
    let wrapped_wire = [0xa1, 128, 0x84, 1, 2, 0, 0];
    exact(wrapped, &[Child::item(&[0x84, 1, 2])], &wrapped_wire)?;
    let b = Child::field(1, &wrapped_wire);
    for n in [5, 6, 0] {
        let wire = [0x80 | n, 1, 3];
        let mut selected = [0; 3];
        produce(
            branch,
            Input::Selected(&wire),
            LIMITS,
            &mut [],
            &mut selected,
        )?;
        assert_eq!(wire, selected);
        let c = Child::field(2, &selected);
        let expected = [
            0x31,
            128,
            0x80 | n,
            1,
            3,
            0xa1,
            128,
            0x84,
            1,
            2,
            0,
            0,
            0x83,
            1,
            1,
            0,
            0,
        ];
        for order in [
            [a, b, c],
            [a, c, b],
            [b, a, c],
            [b, c, a],
            [c, a, b],
            [c, b, a],
        ] {
            exact(set, &order, &expected)?;
        }
    }
    let null = Schema::basic(Null);
    let fields = [
        Field::required(null.implicit(TagClass::Private, 0)?),
        Field::required(null.implicit(C, 31)?),
        Field::required(Schema::sequence(&[])?.implicit(C, 1)?),
    ];
    exact(
        Schema::set(&fields)?.implicit(C, 128)?,
        &[
            Child::field(0, &[0xc0, 0]),
            Child::field(1, &[0x9f, 31, 0]),
            Child::field(2, &[0xa1, 128, 0, 0]),
        ],
        &[
            0xbf, 129, 0, 128, 0xa1, 128, 0, 0, 0x9f, 31, 0, 0xc0, 0, 0, 0,
        ],
    )?;
    Ok(())
}

#[test]
fn defaults_omit_exact_values_but_never_hide_duplicates() -> Result<(), E> {
    let int = Schema::basic(Integer);
    let tag = int.explicit(C, 1)?;
    let wire = [0xa1, 128, 2, 1, 7, 0, 0];
    let mut slots = [Slot::EMPTY; 2];
    let default = tag.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut [])?;
    let fields = [
        Field::defaulted(&default),
        Field::optional(Schema::basic(Boolean)),
        Field::required(Schema::basic(Null).implicit(C, 3)?),
    ];
    let same = Child::field(0, &wire);
    let changed = Child::field(0, &[0xa1, 128, 2, 1, 6, 0, 0]);
    let required = Child::field(2, &[0x83, 0]);
    for (tag, s) in [
        (0x30, Schema::sequence(&fields)?),
        (0x31, Schema::set(&fields)?),
    ] {
        for children in [&[same, required][..], &[required]] {
            exact(s, children, &[tag, 128, 0x83, 0, 0, 0])?;
        }
        exact(
            s,
            &[changed, required],
            &[tag, 128, 0xa1, 128, 2, 1, 6, 0, 0, 0x83, 0, 0, 0],
        )?;
        for items in [
            [same, same, required],
            [same, changed, required],
            [changed, same, required],
        ] {
            let mut out = [0x55; 6];
            assert_eq!(
                produce(s, Input::Children(&items), LIMITS, &mut [0; 3], &mut out),
                Err(E::Validation(D::Membership))
            );
            assert_eq!(out, [0x55; 6]);
        }
    }
    Ok(())
}

#[test]
fn set_of_complete_tlvs_duplicates_and_sorting_cost() -> Result<(), E> {
    let int = Schema::basic(Integer);
    let list = int.sequence_of(1, 2)?;
    let bag = list.set_of(2, 4)?;
    let a = &[0x30, 128, 2, 1, 1, 0, 0][..];
    let b = &[0x30, 128, 2, 1, 1, 2, 1, 2, 0, 0][..];
    let c = &[0x30, 128, 2, 1, 255, 0, 0][..];
    let expected = [&[0x31, 128][..], a, b, b, c, &[0, 0]].concat();
    let children = [c, b, a, b].map(Child::item);
    exact(bag, &children, &expected)?;
    let input = Input::Children(&children);
    let mut dst = vec![0x55; expected.len()];
    assert_eq!(
        produce(bag, input, LIMITS, &mut [0; 3], &mut dst),
        Err(E::Workspace)
    );
    assert_eq!(
        produce(
            bag,
            input,
            DecodeLimits { work: 5, ..LIMITS },
            &mut [0; 4],
            &mut dst
        ),
        Err(E::Validation(D::Work))
    );
    assert!(dst.iter().all(|&b| b == 0x55));
    let bytes = [Child::item(&[2, 1, 9]), Child::item(&[2, 1, 1])];
    exact(list, &bytes, &[0x30, 128, 2, 1, 9, 2, 1, 1, 0, 0])?;
    assert_eq!(
        produce(list, Input::Children(&bytes), LIMITS, &mut [], &mut dst),
        Err(E::DestinationLength)
    );
    assert!(dst.iter().all(|&b| b == 0x55));
    Ok(())
}

#[test]
fn descriptors_cannot_merge_or_relabel_siblings() -> Result<(), E> {
    let n = Schema::basic(Null);
    let list = n.sequence_of(2, 2)?;
    let fields = [Field::required(n), Field::required(n)];
    let s = Schema::sequence(&fields)?;
    let mut dst = [0x55; 8];
    let wrong = [
        [Child::item(&[5]), Child::item(&[0, 5, 0])],
        [Child::item(&[5, 0, 5, 0]), Child::item(&[])],
        [Child::field(0, &[5, 0]), Child::item(&[5, 0])],
    ];
    for children in wrong {
        assert_eq!(
            produce(list, Input::Children(&children), LIMITS, &mut [], &mut dst),
            Err(E::Validation(D::Membership))
        );
    }
    for children in [
        [Child::field(1, &[5, 0]), Child::field(0, &[5, 0])],
        [Child::field(0, &[5, 0]), Child::field(usize::MAX, &[5, 0])],
        [Child::field(0, &[5]), Child::field(1, &[0, 5, 0])],
    ] {
        assert_eq!(
            produce(s, Input::Children(&children), LIMITS, &mut [], &mut dst),
            Err(E::Validation(D::Membership))
        );
    }
    assert_eq!(dst, [0x55; 8]);
    Ok(())
}

#[test]
fn open_selectors_and_transfers_are_rechecked() -> Result<(), E> {
    let int = Schema::basic(Integer);
    let allowed = [&[1][..], &[3]];
    let enumeration = Schema::enumerated(&allowed)?;
    let entries = [
        (&[1][..], Bound::Required(enumeration)),
        (&[2], Bound::Optional(int)),
        (&[3], Bound::Absent),
    ];
    let table = Schema::bind_open_table(&int, &entries)?;
    let pair = Schema::bind_open_pair(int, &[1], &entries)?;
    for s in [table, pair.schema()?] {
        let id = Child::field(0, &[2, 1, 1]);
        exact(
            s,
            &[id, Child::field(1, &[10, 1, 3])],
            &[48, 128, 2, 1, 1, 10, 1, 3, 0, 0],
        )?;
        assert!(exact(s, &[id], &[48, 128, 2, 1, 1, 0, 0]).is_err());
        assert_eq!(
            exact(s, &[id, Child::field(1, &[10, 1, 2])], &[0; 10]),
            Err(E::Validation(D::Constraint))
        );
    }
    for n in [2, 3] {
        exact(
            table,
            &[Child::field(0, &[2, 1, n])],
            &[48, 128, 2, 1, n, 0, 0],
        )?;
    }
    assert_eq!(
        exact(table, &[Child::field(0, &[2, 1, 4])], &[0; 7]),
        Err(E::Validation(D::Constraint))
    );

    let instance = External::instance_of(&[42], &int)?;
    let external = External::new(Some(&[42]), None, false, Transfer::Single(&int))?;
    for s in [instance.schema()?, external.schema()?] {
        exact(
            s,
            &[
                Child::field(0, &[6, 1, 42]),
                Child::field(1, &[160, 128, 2, 1, 9, 0, 0]),
            ],
            &[40, 128, 6, 1, 42, 160, 128, 2, 1, 9, 0, 0, 0, 0],
        )?;
    }
    let indirect = External::new(None, Some(&[5]), false, Transfer::Bits)?;
    exact(
        indirect.schema()?,
        &[
            Child::field(0, &[2, 1, 5]),
            Child::field(1, &[130, 2, 3, 184]),
        ],
        &[40, 128, 2, 1, 5, 130, 2, 3, 184, 0, 0],
    )?;
    let both = External::new(Some(&[42]), Some(&[5]), true, Transfer::Octets)?;
    exact(
        both.schema()?,
        &[
            Child::field(0, &[6, 1, 42]),
            Child::field(1, &[2, 1, 5]),
            Child::field(2, &[7, 1, 65]),
            Child::field(3, &[129, 1, 9]),
        ],
        &[40, 128, 6, 1, 42, 2, 1, 5, 7, 1, 65, 129, 1, 9, 0, 0],
    )?;
    Ok(())
}

#[test]
fn every_identification_matches_the_manual_envelope() -> Result<(), E> {
    for (id, choice) in [
        (
            Id::Syntaxes(&[42], &[43]),
            &[160, 128, 128, 1, 42, 129, 1, 43, 0, 0][..],
        ),
        (Id::Syntax(&[42]), &[129, 1, 42]),
        (Id::PresentationContext(&[7]), &[130, 1, 7]),
        (
            Id::Negotiation(&[7], &[43]),
            &[163, 128, 128, 1, 7, 129, 1, 43, 0, 0],
        ),
        (Id::TransferSyntax(&[43]), &[132, 1, 43]),
        (Id::Fixed, &[133, 0]),
    ] {
        let wrapper = [&[160, 128][..], choice, &[0, 0]].concat();
        for (outer, schema) in [(43, id.embedded_pdv()?), (61, id.character_string()?)] {
            let expected = [
                &[outer, 128, 160, 128][..],
                choice,
                &[0, 0, 130, 1, 9, 0, 0],
            ]
            .concat();
            exact(
                schema,
                &[Child::field(0, &wrapper), Child::field(1, &[130, 1, 9])],
                &expected,
            )?;
        }
    }
    Ok(())
}
