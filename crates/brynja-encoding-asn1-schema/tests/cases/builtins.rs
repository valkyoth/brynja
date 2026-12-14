//! X.680 Tables 1 and 8, including types sharing the same outer tag.
use Builtin::*;
use brynja_encoding_asn1_schema::*;

#[test]
fn universal_assignments_and_distinct_identities() -> Result<(), Error> {
    let builtin = [
        (1, Boolean),
        (2, Integer),
        (3, BitString),
        (4, OctetString),
        (5, Null),
        (6, ObjectIdentifier),
        (7, ObjectDescriptor),
        (8, External),
        (8, InstanceOf),
        (9, Real),
        (10, Enumerated),
        (11, EmbeddedPdv),
        (12, Utf8String),
        (13, RelativeOid),
        (14, Time),
        (18, NumericString),
        (19, PrintableString),
        (20, TeletexString),
        (21, VideotexString),
        (22, Ia5String),
        (23, UtcTime),
        (24, GeneralizedTime),
        (25, GraphicString),
        (26, VisibleString),
        (27, GeneralString),
        (28, UniversalString),
        (29, CharacterString),
        (30, BmpString),
        (31, Date),
        (32, TimeOfDay),
        (33, DateTime),
        (34, Duration),
        (35, OidIri),
        (36, RelativeOidIri),
    ];
    let module = Module {
        id: ModuleId(0),
        name: "Types",
        tags: TagDefault::default(),
        imports: &[],
    };
    assert_eq!(module.tags, TagDefault::Explicit);
    let mut slots = [Slot::EMPTY; 1];
    let limits = Limits {
        modules: 1,
        types: 1,
        imports: 0,
        components: 0,
        text_bytes: 5,
        work: 32,
    };
    for (i, &(number, b)) in builtin.iter().enumerate() {
        assert!(builtin.iter().take(i).all(|&(_, other)| other != b));
        let id = TypeId(u32::MAX);
        let defs = [Definition {
            id,
            module: module.id,
            name: Name::Anonymous,
            kind: Kind::Builtin(b),
        }];
        let schema = Schema::check(core::slice::from_ref(&module), &defs, &mut slots, limits)?;
        assert_eq!(
            schema.resolve(id),
            Some(Resolved {
                base: id,
                outer: Outer::Single(Tag::Universal(number)),
                tagging: None,
            })
        );
        assert!(schema.component(id, 0).is_none());
    }
    assert!(Tag::Universal(36) < Tag::Application(0));
    assert!(Tag::Application(u64::MAX) < Tag::Context(0));
    assert!(Tag::Context(u64::MAX) < Tag::Private(0));
    Ok(())
}
