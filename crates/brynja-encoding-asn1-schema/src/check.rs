use crate::{
    Component, Definition, Error, Kind, Limits, Module, Name, Schema, Slot, Tables, TagDefault,
    TypeId, names, resolve, tags,
};

pub(super) struct Budget {
    remaining: Limits,
}

impl Budget {
    pub(super) fn charge(&mut self, units: usize) -> Result<(), Error> {
        let work = &mut self.remaining.work;
        *work = work.checked_sub(units).ok_or(Error::Work)?;
        Ok(())
    }

    fn text(&mut self, text: &str) -> Result<(), Error> {
        let bytes = &mut self.remaining.text_bytes;
        *bytes = bytes.checked_sub(text.len()).ok_or(Error::TextBytes)?;
        self.charge(text.len())
    }

    fn name(&mut self, name: &str, reference: bool) -> Result<(), Error> {
        self.text(name)?;
        names::validate(name, reference)
    }

    pub(super) fn same(&mut self, a: &str, b: &str) -> Result<bool, Error> {
        self.charge(a.len().min(b.len()))?;
        Ok(a == b)
    }

    fn unique(&mut self, name: &str, other: &str) -> Result<(), Error> {
        if self.same(name, other)? {
            return Err(Error::DuplicateName);
        }
        Ok(())
    }

    fn components(&mut self, count: usize) -> Result<(), Error> {
        let left = &mut self.remaining.components;
        *left = left.checked_sub(count).ok_or(Error::Components)?;
        self.charge(count)
    }
}

pub(super) fn validate<'a>(
    tables: Tables<'a>,
    slots: &'a mut [Slot],
    limits: Limits,
) -> Result<Schema<'a>, Error> {
    let modules = tables.modules.len();
    let types = tables.types.len();
    if modules > limits.modules {
        return Err(Error::Modules);
    }
    if types > limits.types {
        return Err(Error::Types);
    }
    let slots = slots.get_mut(..types).ok_or(Error::Workspace)?;
    let mut budget = Budget { remaining: limits };
    budget.charge(modules)?;
    budget.charge(types)?;
    if !tables.modules.is_sorted_by(|a, b| a.id < b.id)
        || !tables.types.is_sorted_by(|a, b| a.id < b.id)
    {
        return Err(Error::KeyOrder);
    }
    slots.fill(Slot::EMPTY);
    for (pos, module) in tables.modules.iter().enumerate() {
        budget.name(module.name, true)?;
        for prior in tables.modules.iter().take(pos) {
            budget.unique(module.name, prior.name)?;
        }
        imports(tables, module, &mut budget)?;
    }
    for (pos, (def, slot)) in tables.types.iter().zip(slots.iter_mut()).enumerate() {
        let module = tables.module(def.module)?;
        if let Some(name) = def.name.text() {
            budget.name(name, true)?;
            for other in tables.types.iter().take(pos) {
                budget.charge(1)?;
                if other.module == module.id
                    && let Some(previous) = other.name.text()
                {
                    budget.unique(name, previous)?;
                }
            }
        }
        slot.automatic = links(tables, module, def, &mut budget)?;
    }
    resolve::link(tables, slots, &mut budget)?;
    tags::check(tables, slots, &mut budget)?;
    let left = budget.remaining;
    let usage = Limits {
        modules,
        types,
        imports: limits.imports.abs_diff(left.imports),
        components: limits.components.abs_diff(left.components),
        text_bytes: limits.text_bytes.abs_diff(left.text_bytes),
        work: limits.work.abs_diff(left.work),
    };
    Ok(Schema {
        tables,
        slots,
        usage,
    })
}

fn imports(tables: Tables<'_>, module: &Module<'_>, budget: &mut Budget) -> Result<(), Error> {
    let count = module.imports.len();
    let left = &mut budget.remaining.imports;
    *left = left.checked_sub(count).ok_or(Error::Imports)?;
    budget.charge(count)?;
    if !module.imports.is_sorted_by(|a, b| a < b) {
        return Err(Error::KeyOrder);
    }
    for &id in module.imports {
        let target = tables.get(id)?;
        if target.module == module.id || !matches!(target.name, Name::Exported(_)) {
            return Err(Error::Import(id));
        }
    }
    Ok(())
}

fn links(
    tables: Tables<'_>,
    module: &Module<'_>,
    def: &Definition<'_>,
    budget: &mut Budget,
) -> Result<bool, Error> {
    let require = |id: TypeId| -> Result<(), Error> {
        if tables.get(id)?.module != module.id && module.imports.binary_search(&id).is_err() {
            return Err(Error::Import(id));
        }
        Ok(())
    };
    match def.kind {
        Kind::Builtin(_) | Kind::Open => (),
        Kind::Alias(id) | Kind::FixedField(id) | Kind::Tagged(_, id) => require(id)?,
        Kind::Selection {
            choice,
            alternative,
        } => {
            require(choice)?;
            budget.name(alternative, false)?;
        }
        Kind::EncodingPrefixed { instruction, ty } => {
            budget.text(instruction)?;
            if instruction.trim().is_empty() {
                return Err(Error::EmptyInstruction);
            }
            require(ty)?;
        }
        Kind::SequenceOf(element) | Kind::SetOf(element) => {
            budget.components(1)?;
            require(element.ty)?;
            if let Some(name) = element.name {
                budget.name(name, false)?;
            }
        }
        Kind::Sequence(list) | Kind::Set(list) | Kind::Choice(list) => {
            let choice = matches!(def.kind, Kind::Choice(_));
            if choice && list.is_empty() {
                return Err(Error::InvalidChoice);
            }
            budget.components(list.len())?;
            let mut automatic = module.tags == TagDefault::Automatic;
            for (pos, field) in list.iter().enumerate() {
                if choice && field.omittable {
                    return Err(Error::InvalidChoice);
                }
                require(field.ty)?;
                component_name(list, pos, field, budget)?;
                automatic &= field.prefix.is_none();
            }
            return Ok(automatic);
        }
    }
    Ok(false)
}

fn component_name(
    list: &[Component<'_>],
    pos: usize,
    field: &Component<'_>,
    budget: &mut Budget,
) -> Result<(), Error> {
    budget.name(field.name, false)?;
    for prior in list.iter().take(pos) {
        budget.unique(field.name, prior.name)?;
    }
    Ok(())
}
