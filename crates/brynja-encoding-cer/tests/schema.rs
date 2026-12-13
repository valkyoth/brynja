//! Public schema contract. Explicitly exercise the X.690 §9.3 example.
use brynja_encoding_cer::{
    BasicType::*,
    CerLimits, DecodeError as E, DecodeLimits,
    TagClass::{self, ContextSpecific as C},
    schema::{Field, MAX_CHOICE_DEPTH, Schema, Slot},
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
    s.decode_exact::<8>(wire, LIMITS, &mut [Slot::EMPTY; 24], &mut [0; 2048])
        .map(|_| ())
}

fn wrap(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    [&[tag, 0x80][..], &parts.concat(), &[0, 0]].concat()
}

#[test]
fn x690_nested_untagged_choice_orders_by_lowest_possible_tag() -> Result<(), E> {
    // §9.3: a [3], b [1] CHOICE{[2],[4]}, e CHOICE{f CHOICE{[5],[6]}, i CHOICE{[0]}}.
    let integer = Schema::basic(Integer);
    let implicit = |n| integer.implicit(C, n);
    let b_options = [implicit(2)?, implicit(4)?];
    let b = Schema::choice(&b_options)?;
    let f = [implicit(5)?, implicit(6)?];
    let i = [implicit(0)?];
    let e = [Schema::choice(&f)?, Schema::choice(&i)?];
    let fields = [
        Field::required(implicit(3)?),
        Field::required(b.explicit(C, 1)?),
        Field::required(Schema::choice(&e)?),
    ];
    let schema = Schema::set(&fields)?;
    let a = &[0x83, 1, 1];
    let b = wrap(0xa1, &[&[0x84, 1, 2]]);
    for (leaf, n) in [5, 6, 0].into_iter().enumerate() {
        let e = &[0x80 | n, 1, 3];
        let good = wrap(0x31, &[e, &b, a]);
        let mut slots = [Slot::EMPTY; 5];
        let doc = schema.decode_exact::<8>(&good, LIMITS, &mut slots, &mut [])?;
        assert_eq!(
            doc.children(0).map(|v| v.field()).collect::<Vec<_>>(),
            [2, 1, 0]
        );
        assert_eq!(
            doc.child(0, 2).ok_or(E::Tag)?.choice(),
            Some(usize::from(n == 0))
        );
        assert_eq!(doc.child(0, 2).ok_or(E::Tag)?.choice_leaf(), Some(leaf));
        assert_eq!(doc.child(2, 0).ok_or(E::Tag)?.choice(), Some(1));
        assert_eq!(doc.child(2, 0).ok_or(E::Tag)?.choice_leaf(), Some(1));
        assert_eq!(doc.child(0, 0).ok_or(E::Tag)?.choice_leaf(), None);
        assert_eq!(doc.child(0, 0).ok_or(E::Tag)?.encoded(), a);
        for bad in [
            wrap(0x31, &[&b, a, e]),
            wrap(0x31, &[e, a, &b]),
            wrap(0x31, &[e, &[0x86, 1, 2], &b, a]),
        ] {
            assert_eq!(check(schema, &bad), Err(E::Order));
        }
    }
    Ok(())
}

#[test]
fn nested_choice_leaf_is_local_to_each_explicit_wrapper() -> Result<(), E> {
    let a = [Schema::basic(Null), Schema::basic(Integer)];
    let b = [Schema::basic(Boolean), Schema::basic(OctetString)];
    let first = Schema::choice(&a)?;
    let nested = [Schema::choice(&b)?, Schema::basic(Real)];
    let options = [first, Schema::choice(&nested)?, first.explicit(C, 7)?];
    let root = Schema::choice(&options)?;
    for (wire, outer, leaf) in [
        (&[5, 0][..], 0, 0),
        (&[2, 1, 7], 0, 1),
        (&[1, 1, 255], 1, 2),
        (&[4, 0], 1, 3),
        (&[9, 0], 1, 4),
        (&[0xa7, 0x80, 2, 1, 7, 0, 0], 2, 5),
    ] {
        let mut slots = [Slot::EMPTY; 2];
        let doc = root.decode_exact::<8>(wire, LIMITS, &mut slots, &mut [])?;
        let node = doc.node(0).ok_or(E::Tag)?;
        assert_eq!(node.choice(), Some(outer));
        assert_eq!(node.choice_leaf(), Some(leaf));
        if outer == 2 {
            let child = doc.child(node.index(), 0).ok_or(E::Tag)?;
            assert_eq!(child.choice(), Some(1));
            assert_eq!(child.choice_leaf(), Some(1));
        } else {
            assert!(doc.child(node.index(), 0).is_none());
        }
    }
    // Five tag probes, no additional work to calculate the leaf number.
    let mut budget = DecodeLimits { work: 5, ..LIMITS };
    let mut slots = [Slot::EMPTY];
    root.decode_exact::<8>(&[9, 0], budget, &mut slots, &mut [])?;
    budget.work = 4;
    assert_eq!(
        root.decode_exact::<8>(&[9, 0], budget, &mut slots, &mut [])
            .err(),
        Some(E::Work)
    );
    Ok(())
}

#[test]
fn set_order_compares_tag_class_then_number_not_pc_bit() -> Result<(), E> {
    let s = Schema::basic(Null);
    let seq = Schema::sequence(&[])?;
    let fields = [
        Field::required(s.implicit(TagClass::Private, 0)?),
        Field::required(s.implicit(C, 31)?),
        Field::required(seq),
        Field::required(s.implicit(TagClass::Application, 4)?),
        Field::required(s.implicit(C, 128)?),
        Field::required(seq.implicit(C, 0)?),
    ];
    let schema = Schema::set(&fields)?.implicit(C, 5)?;
    let seq = &[0x30, 0x80, 0, 0];
    let app = &[0x44, 0];
    let ctx = &[0xa0, 0x80, 0, 0];
    let small = &[0x9f, 31, 0];
    let large = &[0x9f, 0x81, 0, 0];
    let private = &[0xc0, 0];
    check(schema, &wrap(0xa5, &[seq, app, ctx, small, large, private]))?;
    for bad in [
        wrap(0xa5, &[app, seq, ctx, small, large, private]),
        wrap(0xa5, &[seq, app, small, large, ctx, private]),
        wrap(0xa5, &[seq, app, ctx, large, small, private]),
    ] {
        assert_eq!(check(schema, &bad), Err(E::Order));
    }
    Ok(())
}

#[test]
fn construction_rejects_overlaps_through_nested_choices() -> Result<(), E> {
    let n = Schema::basic(Null);
    let a = [n, Schema::basic(Boolean)];
    let b = [Schema::choice(&a)?, Schema::basic(Integer)];
    let nested = Schema::choice(&b)?;
    assert_eq!(Schema::choice(&[nested, n]).err(), Some(E::Schema));
    assert_eq!(Schema::choice(&[]).err(), Some(E::Schema));
    assert_eq!(nested.implicit(C, 1).err(), Some(E::Schema));
    assert_eq!(n.implicit(TagClass::Universal, 4).err(), Some(E::Schema));
    assert_eq!(n.explicit(TagClass::Universal, 8).err(), Some(E::Schema));
    let ambiguous = [
        Field::optional(nested),
        Field::optional(Schema::basic(OctetString)),
        Field::required(n),
    ];
    assert!(Schema::sequence(&ambiguous).is_err());
    assert!(Schema::set(&ambiguous).is_err());
    let implicit = n.implicit(C, 1)?;
    let explicit = n.explicit(C, 1)?;
    assert!(Schema::choice(&[implicit, explicit]).is_err());
    Ok(())
}

#[test]
fn untagged_depth_bound_is_checked_before_input() -> Result<(), E> {
    fn layer(s: Schema<'_>, left: usize) -> Result<(), E> {
        let options = [s];
        if let Some(next) = left.checked_sub(1) {
            layer(Schema::choice(&options)?, next)
        } else {
            check(s, &[5, 0])?;
            assert_eq!(Schema::choice(&options).err(), Some(E::Schema));
            Ok(())
        }
    }
    layer(Schema::basic(Null), MAX_CHOICE_DEPTH)
}

#[test]
fn default_comparison_follows_entire_chosen_value() -> Result<(), E> {
    let alternatives = [Schema::basic(Integer), Schema::basic(Boolean)];
    let choice = Schema::choice(&alternatives)?;
    let explicit = choice.explicit(C, 0)?;
    let default = wrap(0xa0, &[&[2, 1, 7]]);
    let mut store = [Slot::EMPTY; 2];
    let d = explicit.decode_exact::<8>(&default, LIMITS, &mut store, &mut [])?;
    let fields = [
        Field::defaulted(&d),
        Field::required(Schema::basic(Null).implicit(C, 1)?),
    ];
    let n = &[0x81, 0];
    assert_eq!(
        fields.first().and_then(|f| f.default_encoding()),
        Some(default.as_slice())
    );
    for (tag, s) in [
        (0x30, Schema::sequence(&fields)?),
        (0x31, Schema::set(&fields)?),
    ] {
        check(s, &wrap(tag, &[n]))?;
        check(s, &wrap(tag, &[&wrap(0xa0, &[&[2, 1, 6]]), n]))?;
        check(s, &wrap(tag, &[&wrap(0xa0, &[&[1, 1, 255]]), n]))?;
        assert_eq!(check(s, &wrap(tag, &[&default, n])), Err(E::DefaultPresent));
        assert_eq!(check(s, &wrap(tag, &[])), Err(E::Membership));
        assert!(check(s, &wrap(tag, &[&wrap(0xa0, &[]), n])).is_err());
        assert!(check(s, &wrap(tag, &[&wrap(0xa0, &[&[2, 1, 1, 2, 1, 2]]), n])).is_err());
    }
    Ok(())
}

#[test]
fn children_skip_subtrees_with_omissions_and_reused_slots() -> Result<(), E> {
    let integer = Schema::basic(Integer);
    let items = integer.sequence_of(0, 3)?;
    let groups = items.sequence_of(3, 3)?;
    let fields = [
        Field::required(groups),
        Field::optional(Schema::basic(Boolean)),
        Field::required(integer),
    ];
    let schema = Schema::sequence(&fields)?;
    let full = wrap(0x30, &[&[2, 1, 0, 2, 1, 1, 2, 1, 2]]);
    let empty = wrap(0x30, &[]);
    let last = wrap(0x30, &[&[2, 1, 3]]);
    let lists = wrap(0x30, &[&full, &empty, &last]);
    let wire = wrap(0x30, &[&lists, &[2, 1, 4]]);
    let mut slots = [Slot::EMPTY; 10];
    let doc = schema.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut [])?;
    assert_eq!(doc.node_count(), 10);
    for (parent, expected) in [
        (0, &[1, 9][..]),
        (1, &[2, 6, 7]),
        (2, &[3, 4, 5]),
        (6, &[]),
        (7, &[8]),
        (9, &[]),
        (10, &[]),
        (usize::MAX, &[]),
    ] {
        let children = doc.children(parent);
        assert_eq!(children.map(|n| n.index()).collect::<Vec<_>>(), expected);
        for node in doc.children(parent) {
            assert_eq!(node.parent(), Some(parent));
            let found = doc.child(parent, node.field()).ok_or(E::Tag)?;
            assert_eq!(found.index(), node.index());
            assert_eq!(found.encoded(), node.encoded());
        }
    }
    assert!(doc.child(0, 1).is_none());
    assert!(doc.child(0, usize::MAX).is_none());
    assert!(doc.child(usize::MAX, 0).is_none());
    // Ordinal two in the group is a sibling, not the grandchild at slot 4.
    assert_eq!(doc.child(1, 2).ok_or(E::Tag)?.encoded(), last);
    let smaller = items.decode_exact::<8>(&empty, LIMITS, &mut slots, &mut [])?;
    assert_eq!(smaller.node_count(), 1);
    assert!(smaller.children(0).next().is_none());
    assert!(smaller.child(0, 0).is_none());
    Ok(())
}

#[test]
fn set_of_uses_full_tlvs_and_preserves_duplicates() -> Result<(), E> {
    let s = Schema::basic(Integer);
    let list = s.sequence_of(1, 2)?;
    let bag = list.set_of(2, 3)?.implicit(C, 4)?;
    let a = wrap(0x30, &[&[2, 1, 1]]);
    let b = wrap(0x30, &[&[2, 1, 1, 2, 1, 2]]);
    let c = wrap(0x30, &[&[2, 1, 0xff]]);
    check(bag, &wrap(0xa4, &[&a, &b, &c]))?;
    check(bag, &wrap(0xa4, &[&b, &b]))?;
    assert_eq!(check(bag, &wrap(0xa4, &[&b, &a])), Err(E::Order));
    assert_eq!(check(bag, &wrap(0xa4, &[&a])), Err(E::Membership));
    assert_eq!(
        check(bag, &wrap(0xa4, &[&a, &a, &a, &a])),
        Err(E::Membership)
    );
    assert!(list.set_of(2, 1).is_err());
    Ok(())
}
