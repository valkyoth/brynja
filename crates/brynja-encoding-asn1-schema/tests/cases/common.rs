use brynja_encoding_asn1_schema::*;

pub const LIMITS: Limits = Limits {
    modules: 8,
    types: 4096,
    imports: 32,
    components: 4096,
    text_bytes: 4096,
    work: 5_000_000,
};

pub const HOME: Module<'static> = Module {
    id: ModuleId(10),
    name: "Home",
    tags: TagDefault::Explicit,
    imports: &[],
};

pub fn def(id: u32, kind: Kind<'_>) -> Definition<'_> {
    Definition {
        id: TypeId(id),
        module: HOME.id,
        name: Name::Anonymous,
        kind,
    }
}

pub fn field(name: &str, id: u32) -> Component<'_> {
    Component {
        name,
        ty: TypeId(id),
        prefix: None,
        omittable: false,
    }
}
