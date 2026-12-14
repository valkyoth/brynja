//! Derived independently from X.680 §§13, 25, 27, 29–31.
use super::common::*;
use brynja_encoding_asn1_schema::*;

const A: TypeId = TypeId(1);
const B: TypeId = TypeId(2);
const C: TypeId = TypeId(3);

fn prefixed(tag: Tag, mode: Option<Tagging>) -> Prefix {
    Prefix { tag, mode }
}

#[test]
fn written_tags_inhibit_automatic_assignment_for_the_whole_list() -> Result<(), Error> {
    let modules = [Module {
        tags: TagDefault::Automatic,
        ..HOME
    }];
    let tagged = prefixed(Tag::Application(u64::MAX), None);
    let list = [
        Component {
            prefix: Some(tagged),
            ..field("a", 1)
        },
        field("b", 1),
    ];
    let defs = [
        def(1, Kind::Builtin(Builtin::Boolean)),
        def(2, Kind::Set(&list)),
        def(
            3,
            Kind::Selection {
                choice: B,
                alternative: "b",
            },
        ),
    ];
    let mut slots = [Slot::EMPTY; 3];
    assert_eq!(
        Schema::check(&modules, &defs, &mut slots, LIMITS).err(),
        Some(Error::InvalidSelection(B))
    );
    let defs = [
        def(1, Kind::Builtin(Builtin::Boolean)),
        def(2, Kind::Set(&list)),
    ];
    let schema = Schema::check(&modules, &defs, &mut slots, LIMITS)?;
    let first = schema.component(B, 0).map(|(_, r)| r);
    assert_eq!(
        first,
        Some(Resolved {
            base: A,
            outer: Outer::Single(tagged.tag),
            tagging: Some(Tagging::Implicit)
        })
    );
    assert_eq!(schema.component(B, 1).map(|(_, r)| r), schema.resolve(A));
    assert_eq!(
        schema.resolve(B).map(|r| r.outer),
        Some(Outer::Single(Tag::Universal(17)))
    );
    Ok(())
}

#[test]
fn referenced_tags_do_not_inhibit_automatic_assignment() -> Result<(), Error> {
    let modules = [Module {
        tags: TagDefault::Automatic,
        ..HOME
    }];
    let tagged = prefixed(Tag::Private(88), Some(Tagging::Explicit));
    let choice = [field("val", 1)];
    let fields = [field("a", 1), field("b", 2), field("c", 3)];
    let defs = [
        def(1, Kind::Open),
        def(2, Kind::Tagged(tagged, A)),
        def(3, Kind::Choice(&choice)),
        def(4, Kind::Sequence(&fields)),
    ];
    let mut slots = [Slot::EMPTY; 4];
    let schema = Schema::check(&modules, &defs, &mut slots, LIMITS)?;
    for (pos, tag, mode) in [
        (0, 0, Tagging::Explicit),
        (1, 1, Tagging::Implicit),
        (2, 2, Tagging::Explicit),
    ] {
        assert_eq!(
            schema
                .component(TypeId(4), pos)
                .map(|(_, r)| (r.outer, r.tagging)),
            Some((Outer::Single(Tag::Context(tag)), Some(mode)))
        );
    }
    assert_eq!(
        schema.resolve(B).map(|r| r.outer),
        Some(Outer::Single(tagged.tag))
    );
    assert_eq!(schema.resolve(C).map(|r| r.outer), Some(Outer::Choice(C)));
    Ok(())
}

#[test]
fn prefix_mode_and_untagged_exceptions() -> Result<(), Error> {
    let list = [field("a", 3)];
    let targets = [
        (Kind::Builtin(Builtin::Integer), false),
        (Kind::Open, true),
        (Kind::Choice(&list), true),
        (Kind::FixedField(C), false),
        (
            Kind::EncodingPrefixed {
                instruction: "XER:ATTRIBUTE",
                ty: C,
            },
            false,
        ),
    ];
    let mut slots = [Slot::EMPTY; 3];
    for (target, variable) in targets {
        for tags in [
            TagDefault::Explicit,
            TagDefault::Implicit,
            TagDefault::Automatic,
        ] {
            let modules = [Module { tags, ..HOME }];
            for (mode, default) in [
                (
                    None,
                    if variable || tags == TagDefault::Explicit {
                        Tagging::Explicit
                    } else {
                        Tagging::Implicit
                    },
                ),
                (Some(Tagging::Explicit), Tagging::Explicit),
                (Some(Tagging::Implicit), Tagging::Implicit),
            ] {
                let tag = prefixed(Tag::Context(31), mode);
                let defs = [
                    def(1, target),
                    def(2, Kind::Tagged(tag, A)),
                    def(3, Kind::Builtin(Builtin::Null)),
                ];
                let result = Schema::check(&modules, &defs, &mut slots, LIMITS);
                if variable && default == Tagging::Implicit {
                    assert_eq!(result.err(), Some(Error::InvalidPrefix));
                } else {
                    assert_eq!(result?.resolve(B).and_then(|r| r.tagging), Some(default));
                }
            }
        }
    }
    for n in [0, 1, 15, 37, 255] {
        let tag = prefixed(Tag::Universal(n), Some(Tagging::Explicit));
        let defs = [def(1, Kind::Open), def(2, Kind::Tagged(tag, A))];
        assert_eq!(
            Schema::check(&[HOME], &defs, &mut slots, LIMITS).err(),
            Some(Error::InvalidPrefix)
        );
    }
    Ok(())
}

#[test]
fn nested_choice_checks_all_pairs_and_open_types() -> Result<(), Error> {
    let mut slots = [Slot::EMPTY; 9];
    let left = [field("a", 1), field("b", 2)];
    let outer = [field("left", 5), field("right", 6)];
    for (last, duplicate) in [(1, true), (2, true), (4, false), (9, true)] {
        let right = [field("c", 3), field("d", last)];
        let defs = [
            def(1, Kind::Builtin(Builtin::Integer)),
            def(2, Kind::Builtin(Builtin::OctetString)),
            def(3, Kind::Builtin(Builtin::BitString)),
            def(4, Kind::Builtin(Builtin::ObjectIdentifier)),
            def(5, Kind::Choice(&left)),
            def(6, Kind::Choice(&right)),
            def(7, Kind::Set(&outer)),
            def(
                8,
                Kind::Selection {
                    choice: TypeId(6),
                    alternative: "d",
                },
            ),
            def(9, Kind::Open),
        ];
        let result = Schema::check(&[HOME], &defs, &mut slots, LIMITS);
        if duplicate {
            let err = result.err();
            assert_eq!(
                err,
                Some(Error::AmbiguousTag(TypeId(if last == 9 { 6 } else { 7 })))
            );
        } else {
            assert_eq!(
                result?.resolve(TypeId(8)).map(|r| r.outer),
                Some(Outer::Single(Tag::Universal(6)))
            );
        }
    }
    let choice = [field("a", 1)];
    let defs = [
        def(1, Kind::Open),
        def(2, Kind::Choice(&choice)),
        def(
            3,
            Kind::Selection {
                choice: B,
                alternative: "b",
            },
        ),
    ];
    assert_eq!(
        Schema::check(&[HOME], &defs, &mut slots, LIMITS).err(),
        Some(Error::InvalidSelection(B))
    );
    Ok(())
}

#[test]
fn sequence_ambiguity_window_ends_at_first_required_component() {
    let mut slots = [Slot::EMPTY; 3];
    let mut check = |kind| {
        let defs = [
            def(1, Kind::Builtin(Builtin::Null)),
            def(2, Kind::Builtin(Builtin::Integer)),
            def(3, kind),
        ];
        Schema::check(&[HOME], &defs, &mut slots, LIMITS).err()
    };
    let required = [field("a", 1), field("b", 1)];
    let optional = [
        Component {
            omittable: true,
            ..field("a", 1)
        },
        field("b", 1),
    ];
    let ambiguous = [
        Component {
            omittable: true,
            ..field("a", 1)
        },
        Component {
            omittable: true,
            ..field("b", 2)
        },
        field("c", 1),
    ];
    let separate = [
        Component {
            omittable: true,
            ..field("a", 1)
        },
        field("b", 2),
        field("c", 1),
    ];
    assert_eq!(check(Kind::Sequence(&required)), None);
    assert_eq!(check(Kind::Set(&required)), Some(Error::AmbiguousTag(C)));
    assert_eq!(check(Kind::Choice(&required)), Some(Error::AmbiguousTag(C)));
    assert_eq!(check(Kind::Choice(&optional)), Some(Error::InvalidChoice));
    assert_eq!(check(Kind::Choice(&[])), Some(Error::InvalidChoice));
    assert_eq!(
        check(Kind::Sequence(&optional)),
        Some(Error::AmbiguousTag(C))
    );
    assert_eq!(
        check(Kind::Sequence(&ambiguous)),
        Some(Error::AmbiguousTag(C))
    );
    assert_eq!(check(Kind::Sequence(&separate)), None);
    assert_eq!(check(Kind::Sequence(&[])), None);
    assert_eq!(check(Kind::Set(&[])), None);
}

#[test]
fn deeply_nested_choices_use_caller_slots_and_fail_on_short_work() -> Result<(), Error> {
    // All untagged alternatives end at INTEGER. The last SET forces a
    // comparison of two such paths with a different tag at the last leaf.
    let lists: Vec<_> = (0..256).map(|id| [field("next", id)]).collect();
    let mut defs = vec![def(0, Kind::Builtin(Builtin::Integer))];
    for (id, list) in (1..=256).zip(&lists) {
        defs.push(def(id, Kind::Choice(list)));
    }
    let pair = [field("chain", 256), field("leaf", 257)];
    defs.push(def(257, Kind::Builtin(Builtin::Boolean)));
    defs.push(def(258, Kind::Set(&pair)));
    let mut slots = vec![Slot::EMPTY; defs.len()];
    let used = Schema::check(&[HOME], &defs, &mut slots, LIMITS)?.usage();
    let short = Limits {
        work: used.work.checked_sub(1).ok_or(Error::Work)?,
        ..used
    };
    assert_eq!(
        Schema::check(&[HOME], &defs, &mut slots, short).err(),
        Some(Error::Work)
    );
    assert_eq!(
        Schema::check(&[HOME], &defs, &mut slots, used)?.usage(),
        used
    );
    Ok(())
}
