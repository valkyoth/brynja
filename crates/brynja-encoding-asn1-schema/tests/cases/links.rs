//! Qualified imports, lexical rules, exact limits and workspace reuse.
use super::common::*;
use brynja_encoding_asn1_schema::*;

const ORIGIN: Module<'static> = Module {
    id: ModuleId(3),
    name: "Origin",
    tags: TagDefault::Automatic,
    imports: &[],
};
const LINKED: [Module<'static>; 2] = [
    ORIGIN,
    Module {
        imports: &[TypeId(52)],
        ..HOME
    },
];

fn external<'a>(name: Name<'a>, kind: Kind<'a>) -> Definition<'a> {
    Definition {
        module: ORIGIN.id,
        name,
        ..def(52, kind)
    }
}

#[test]
fn imported_choice_keeps_its_own_environment_and_stable_keys() -> Result<(), Error> {
    let list = [field("a", 19), field("b", 19)];
    let defs = [
        def(1, Kind::Alias(TypeId(52))),
        Definition {
            module: ORIGIN.id,
            ..def(19, Kind::Builtin(Builtin::Integer))
        },
        external(Name::Exported("T"), Kind::Choice(&list)),
        def(
            78,
            Kind::Selection {
                choice: TypeId(1),
                alternative: "b",
            },
        ),
    ];
    let mut storage = [Slot::EMPTY; 8];
    let linked = Schema::check(&LINKED, &defs, &mut storage, LIMITS)?;
    let expected = Resolved {
        base: TypeId(19),
        outer: Outer::Single(Tag::Context(1)),
        tagging: Some(Tagging::Implicit),
    };
    assert_eq!(linked.resolve(TypeId(1)), linked.resolve(TypeId(52)));
    assert_eq!(
        linked.component(TypeId(1), 1).map(|(_, r)| r),
        Some(expected)
    );
    assert_eq!(linked.resolve(TypeId(78)), Some(expected));
    assert!(linked.component(TypeId(1), usize::MAX).is_none());
    assert!(linked.resolve(TypeId(0)).is_none());
    assert!(linked.definition(TypeId(2)).is_none());
    assert!(linked.module(ModuleId(2)).is_none());
    let mut inserted = vec![def(0, Kind::Open)];
    inserted.extend(defs);
    let linked = Schema::check(&LINKED, &inserted, &mut storage, LIMITS)?;
    assert_eq!(linked.resolve(TypeId(78)), Some(expected));
    Ok(())
}

#[test]
fn exact_cost_and_one_short_failures_allow_immediate_reuse() -> Result<(), Error> {
    let list = [field("first", 52), field("second", 52)];
    let defs = [
        def(0, Kind::Sequence(&list)),
        external(Name::Exported("Value"), Kind::Builtin(Builtin::Null)),
    ];
    let mut storage = [Slot::EMPTY; 2];
    let actual = Schema::check(&LINKED, &defs, &mut storage, LIMITS)?.usage();
    let expected = Limits {
        modules: 2,
        types: 2,
        imports: 1,
        components: 2,
        text_bytes: 26,
        work: actual.work,
    };
    assert_eq!(actual, expected);
    let less = actual.work.checked_sub(1).ok_or(Error::Work)?;
    for (limits, error) in [
        (
            Limits {
                modules: 1,
                ..actual
            },
            Error::Modules,
        ),
        (Limits { types: 1, ..actual }, Error::Types),
        (
            Limits {
                imports: 0,
                ..actual
            },
            Error::Imports,
        ),
        (
            Limits {
                components: 1,
                ..actual
            },
            Error::Components,
        ),
        (
            Limits {
                text_bytes: 25,
                ..actual
            },
            Error::TextBytes,
        ),
        (
            Limits {
                work: less,
                ..actual
            },
            Error::Work,
        ),
    ] {
        assert_eq!(
            Schema::check(&LINKED, &defs, &mut storage, limits).err(),
            Some(error)
        );
        assert_eq!(
            Schema::check(&LINKED, &defs, &mut storage, actual)?.usage(),
            actual
        );
    }
    assert_eq!(
        Schema::check(&LINKED, &defs, &mut [Slot::EMPTY], actual).err(),
        Some(Error::Workspace)
    );
    let zero = Limits {
        modules: 0,
        types: 0,
        imports: 0,
        components: 0,
        text_bytes: 0,
        work: 0,
    };
    assert_eq!(Schema::check(&[], &[], &mut [], zero)?.usage(), zero);
    Ok(())
}

#[test]
fn every_import_and_local_reference_is_checked_even_if_unused() {
    let check = |modules: &[Module<'_>], defs: &[Definition<'_>]| {
        Schema::check(modules, defs, &mut [Slot::EMPTY; 4], LIMITS).err()
    };
    let imported = TypeId(52);
    let link = def(1, Kind::Alias(imported));
    let source = external(Name::Exported("Value"), Kind::Open);
    let defs = [link, source];
    assert_eq!(check(&LINKED, &[link]), Some(Error::MissingType(imported)));
    assert_eq!(check(&[ORIGIN, HOME], &defs), Some(Error::Import(imported)));
    assert_eq!(check(&[HOME], &defs), Some(Error::Import(imported)));
    assert_eq!(
        check(&[HOME], &[source]),
        Some(Error::MissingModule(ORIGIN.id))
    );
    assert_eq!(
        check(&LINKED, &[external(Name::Local("Value"), Kind::Open)]),
        Some(Error::Import(imported))
    );
    assert_eq!(
        check(&LINKED, &[external(Name::Anonymous, Kind::Open)]),
        Some(Error::Import(imported))
    );
    assert_eq!(
        check(
            &[Module {
                imports: &[TypeId(52)],
                ..ORIGIN
            }],
            &[source]
        ),
        Some(Error::Import(imported))
    );
    assert_eq!(check(&LINKED, &[source, link]), Some(Error::KeyOrder));
    assert_eq!(check(&LINKED, &[source, source]), Some(Error::KeyOrder));
    assert_eq!(check(&[HOME, ORIGIN], &defs), Some(Error::KeyOrder));
    assert_eq!(
        check(
            &[
                ORIGIN,
                Module {
                    imports: &[TypeId(52), TypeId(52)],
                    ..HOME
                }
            ],
            &defs
        ),
        Some(Error::KeyOrder)
    );
    for kind in [
        Kind::Alias(imported),
        Kind::FixedField(imported),
        Kind::EncodingPrefixed {
            instruction: "XER:ATTRIBUTE",
            ty: imported,
        },
        Kind::SequenceOf(Element {
            ty: imported,
            name: None,
        }),
        Kind::SetOf(Element {
            ty: imported,
            name: Some("item"),
        }),
        Kind::Selection {
            choice: imported,
            alternative: "item",
        },
        Kind::Tagged(
            Prefix {
                tag: Tag::Private(1),
                mode: None,
            },
            imported,
        ),
    ] {
        assert_eq!(
            check(&[HOME], &[def(1, kind)]),
            Some(Error::MissingType(imported))
        );
    }
    let missing = [Component {
        omittable: true,
        ..field("child", 52)
    }];
    assert_eq!(
        check(&[HOME], &[def(1, Kind::Sequence(&missing))]),
        Some(Error::MissingType(imported))
    );
}

#[test]
fn local_names_and_reference_grammar() {
    let check = |modules: &[Module<'_>], defs: &[Definition<'_>]| {
        Schema::check(modules, defs, &mut [Slot::EMPTY; 4], LIMITS).err()
    };
    let named = |id, name| Definition {
        name: Name::Local(name),
        ..def(id, Kind::Open)
    };
    for bad in [
        "", "lower", "-A", "Upper-", "A--B", "A.B", "A‑B", "UTCTime", "INTEGER", "END", "OID-IRI",
        "WITH",
    ] {
        assert_eq!(
            check(&[HOME], &[named(3, bad)]),
            Some(Error::InvalidName),
            "{bad}"
        );
        assert_eq!(
            check(&[Module { name: bad, ..HOME }], &[]),
            Some(Error::InvalidName)
        );
    }
    assert_eq!(
        check(&[HOME], &[named(3, "T-1"), named(4, "T-1")]),
        Some(Error::DuplicateName)
    );
    assert_eq!(check(&[HOME], &[named(3, "T-1"), named(4, "T-2")]), None);
    assert_eq!(
        check(
            &[
                ORIGIN,
                Module {
                    name: ORIGIN.name,
                    ..HOME
                }
            ],
            &[]
        ),
        Some(Error::DuplicateName)
    );
    assert_eq!(
        check(
            &[ORIGIN, HOME],
            &[named(3, "T"), external(Name::Local("T"), Kind::Open)]
        ),
        None
    );
    for bad in ["Upper", "x-", "a--b", "x_y", "0a", ""] {
        let list = [field(bad, 2)];
        assert_eq!(
            check(&[HOME], &[def(1, Kind::Set(&list)), named(2, "T")]),
            Some(Error::InvalidName)
        );
    }
    let list = [field("a", 2), field("a", 2)];
    assert_eq!(
        check(&[HOME], &[def(1, Kind::Sequence(&list)), named(2, "T")]),
        Some(Error::DuplicateName)
    );
    assert_eq!(
        check(
            &[HOME],
            &[
                def(
                    1,
                    Kind::EncodingPrefixed {
                        instruction: "  ",
                        ty: TypeId(2)
                    }
                ),
                named(2, "T")
            ]
        ),
        Some(Error::EmptyInstruction)
    );
}
