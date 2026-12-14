//! Compare the iterative linker with a small independent derivation search.
use super::common::*;
use brynja_encoding_asn1_schema::*;

#[derive(Clone, Copy, Debug)]
enum Rule {
    Terminal,
    Alias,
    Both,
    Either,
    Optional,
    Many,
    Required,
    EitherBase,
    Tagged,
}

const RULES: [Rule; 9] = [
    Rule::Terminal,
    Rule::Alias,
    Rule::Both,
    Rule::Either,
    Rule::Optional,
    Rule::Many,
    Rule::Required,
    Rule::EitherBase,
    Rule::Tagged,
];

// A finite derivation never needs the same nonterminal twice on one
// root-to-leaf branch. The oracle considers only three nonterminals.
fn derives([x, y, z]: [Option<Rule>; 3]) -> bool {
    let next = || derives([y, z, None]);
    let other = || derives([z, None, y]);
    match x {
        None => false,
        Some(Rule::Terminal | Rule::EitherBase | Rule::Optional | Rule::Many) => true,
        Some(Rule::Alias | Rule::Required | Rule::Tagged) => next(),
        Some(Rule::Both) => next() && other(),
        Some(Rule::Either) => next() || other(),
    }
}

struct Row<'a> {
    pair: [Component<'a>; 2],
    stop: [Component<'a>; 2],
    optional: [Component<'a>; 1],
    required: [Component<'a>; 1],
    next: TypeId,
}

impl Row<'_> {
    fn new(next: u32, other: u32) -> Self {
        let step = field("step", next);
        Self {
            pair: [step, field("other", other)],
            stop: [step, field("stop", 99)],
            optional: [Component {
                omittable: true,
                ..step
            }],
            required: [step],
            next: step.ty,
        }
    }

    fn kind(&self, rule: Rule) -> Kind<'_> {
        match rule {
            Rule::Terminal => Kind::Builtin(Builtin::Integer),
            Rule::Alias => Kind::Alias(self.next),
            Rule::Both => Kind::Set(&self.pair),
            Rule::Either => Kind::Choice(&self.pair),
            Rule::Optional => Kind::Sequence(&self.optional),
            Rule::Many => Kind::SequenceOf(Element {
                ty: self.next,
                name: None,
            }),
            Rule::Required => Kind::Sequence(&self.required),
            Rule::EitherBase => Kind::Choice(&self.stop),
            Rule::Tagged => Kind::Tagged(
                Prefix {
                    tag: Tag::Context(5),
                    mode: None,
                },
                self.next,
            ),
        }
    }
}

#[test]
fn all_729_three_node_grammars_agree_with_finite_derivations() {
    let modules = [Module {
        tags: TagDefault::Automatic,
        ..HOME
    }];
    let mut slots = [Slot::EMPTY; 4];
    let (a, b, c) = (Row::new(1, 2), Row::new(2, 0), Row::new(0, 1));
    for x in RULES {
        for y in RULES {
            for z in RULES {
                let defs = [
                    def(0, a.kind(x)),
                    def(1, b.kind(y)),
                    def(2, c.kind(z)),
                    def(99, Kind::Builtin(Builtin::Null)),
                ];
                let expected = [[x, y, z], [y, z, x], [z, x, y]]
                    .iter()
                    .all(|rules| derives(rules.map(Some)));
                let result = Schema::check(&modules, &defs, &mut slots, LIMITS);
                assert_eq!(
                    result.is_ok(),
                    expected,
                    "{x:?} {y:?} {z:?}: {:?}",
                    result.err()
                );
            }
        }
    }
}

#[test]
fn reference_cycles_and_required_cycles_are_distinct() {
    let mut slots = [Slot::EMPTY; 3];
    let mut check =
        |defs: &[Definition<'_>]| Schema::check(&[HOME], defs, &mut slots, LIMITS).err();
    let id = TypeId(1);
    assert_eq!(
        check(&[def(1, Kind::Alias(id))]),
        Some(Error::ReferenceCycle(id))
    );
    let tag = Prefix {
        tag: Tag::Private(1),
        mode: None,
    };
    assert!(matches!(
        check(&[
            def(1, Kind::Tagged(tag, TypeId(2))),
            def(2, Kind::FixedField(id))
        ]),
        Some(Error::ReferenceCycle(_))
    ));
    assert_eq!(
        check(&[def(1, Kind::Set(&[field("only", 1)]))]),
        Some(Error::Unproductive(id))
    );
    assert_eq!(
        check(&[def(
            1,
            Kind::SetOf(Element {
                ty: id,
                name: Some("item")
            })
        )]),
        None
    );
    let list = [field("again", 1), field("stop", 2)];
    assert_eq!(
        check(&[
            def(1, Kind::Choice(&list)),
            def(2, Kind::Builtin(Builtin::Null))
        ]),
        Some(Error::ChoiceCycle)
    );
    let safe = [
        Component {
            prefix: Some(tag),
            ..field("again", 1)
        },
        field("stop", 2),
    ];
    assert_eq!(
        check(&[
            def(1, Kind::Choice(&safe)),
            def(2, Kind::Builtin(Builtin::Null))
        ]),
        None
    );
}

#[test]
fn mutual_recursion_across_modules_has_a_finite_exit() -> Result<(), Error> {
    let other = Module {
        id: ModuleId(80),
        name: "Other",
        imports: &[TypeId(2)],
        ..HOME
    };
    let modules = [
        Module {
            imports: &[TypeId(1)],
            ..HOME
        },
        other,
    ];
    let list = [Component {
        omittable: true,
        ..field("tail", 2)
    }];
    let defs = [
        Definition {
            name: Name::Exported("Node"),
            module: other.id,
            ..def(1, Kind::Sequence(&list))
        },
        Definition {
            name: Name::Exported("Head"),
            ..def(2, Kind::Alias(TypeId(1)))
        },
    ];
    let mut slots = [Slot::EMPTY; 2];
    let schema = Schema::check(&modules, &defs, &mut slots, LIMITS)?;
    assert_eq!(
        schema.component(TypeId(2), 0).map(|(_, r)| r.base),
        Some(TypeId(1))
    );
    Ok(())
}
