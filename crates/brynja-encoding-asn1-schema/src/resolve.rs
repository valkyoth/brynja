use crate::{
    Component, Definition, Error, Kind, Outer, Prefix, Resolved, Slot, Tables, Tag, TagDefault,
    Tagging, TypeId, check::Budget,
};

fn prefix(mut shape: Resolved, written: Prefix, default: TagDefault) -> Result<Resolved, Error> {
    let single = matches!(shape.outer, Outer::Single(_));
    let mode = written
        .mode
        .unwrap_or(if default == TagDefault::Explicit || !single {
            Tagging::Explicit
        } else {
            Tagging::Implicit
        });
    if matches!(written.tag, Tag::Universal(_)) || (!single && mode == Tagging::Implicit) {
        return Err(Error::InvalidPrefix);
    }
    shape.outer = Outer::Single(written.tag);
    shape.tagging = Some(mode);
    Ok(shape)
}

pub(super) fn apply(
    shape: Resolved,
    field: &Component<'_>,
    pos: usize,
    default: TagDefault,
    automatic: bool,
) -> Result<Resolved, Error> {
    if automatic {
        let number = u64::try_from(pos).map_err(|_| Error::TagOverflow)?;
        prefix(
            shape,
            Prefix {
                tag: Tag::Context(number),
                mode: None,
            },
            default,
        )
    } else if let Some(tag) = field.prefix {
        prefix(shape, tag, default)
    } else {
        Ok(shape)
    }
}

pub(super) fn slot<'a>(
    tables: Tables<'_>,
    slots: &'a [Slot],
    id: TypeId,
) -> Result<&'a Slot, Error> {
    slots.get(tables.index(id)?).ok_or(Error::Workspace)
}

fn selection(
    tables: Tables<'_>,
    slots: &[Slot],
    choice: TypeId,
    alternative: &str,
    budget: &mut Budget,
) -> Result<Option<Resolved>, Error> {
    let Some(owner) = slot(tables, slots, choice)?.resolved else {
        return Ok(None);
    };
    let def = tables.get(owner.base)?;
    let Kind::Choice(fields) = def.kind else {
        return Err(Error::InvalidSelection(choice));
    };
    let automatic = slot(tables, slots, owner.base)?.automatic;
    for (pos, field) in fields.iter().enumerate() {
        if budget.same(field.name, alternative)? {
            let default = tables.module(def.module)?.tags;
            return slot(tables, slots, field.ty)?
                .resolved
                .map(|child| apply(child, field, pos, default, automatic))
                .transpose();
        }
    }
    Err(Error::InvalidSelection(choice))
}

fn resolve(
    tables: Tables<'_>,
    slots: &[Slot],
    def: &Definition<'_>,
    budget: &mut Budget,
) -> Result<Option<Resolved>, Error> {
    let outer = match def.kind {
        Kind::Builtin(b) => Outer::Single(b.tag()),
        Kind::Sequence(_) | Kind::SequenceOf(_) => Outer::Single(Tag::Universal(16)),
        Kind::Set(_) | Kind::SetOf(_) => Outer::Single(Tag::Universal(17)),
        Kind::Choice(_) => Outer::Choice(def.id),
        Kind::Open => Outer::Open,
        Kind::Alias(id) | Kind::FixedField(id) | Kind::EncodingPrefixed { ty: id, .. } => {
            return Ok(slot(tables, slots, id)?.resolved);
        }
        Kind::Tagged(tag, id) => {
            let default = tables.module(def.module)?.tags;
            return slot(tables, slots, id)?
                .resolved
                .map(|inner| prefix(inner, tag, default))
                .transpose();
        }
        Kind::Selection {
            choice,
            alternative,
        } => {
            return selection(tables, slots, choice, alternative, budget);
        }
    };
    Ok(Some(Resolved {
        base: def.id,
        outer,
        tagging: None,
    }))
}

fn finite(
    tables: Tables<'_>,
    slots: &[Slot],
    def: &Definition<'_>,
    budget: &mut Budget,
) -> Result<bool, Error> {
    let known = |id| slot(tables, slots, id).map(|s| s.productive);
    match def.kind {
        // Empty collections are finite before size constraints. An open
        // field admits a finite type; its eventual binding is a separate step.
        Kind::Builtin(_) | Kind::Open | Kind::SequenceOf(_) | Kind::SetOf(_) => Ok(true),
        Kind::Choice(fields) => {
            for field in fields {
                budget.charge(1)?;
                if known(field.ty)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Kind::Sequence(fields) | Kind::Set(fields) => {
            for field in fields {
                budget.charge(1)?;
                if !field.omittable && !known(field.ty)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => {
            let shape = slot(tables, slots, def.id)?
                .resolved
                .ok_or(Error::ReferenceCycle(def.id))?;
            known(shape.base)
        }
    }
}

// Compute two least fixed points. A productive branch of a CHOICE
// cannot legitimize an alias-only cycle elsewhere in the input.
pub(super) fn link(
    tables: Tables<'_>,
    slots: &mut [Slot],
    budget: &mut Budget,
) -> Result<(), Error> {
    loop {
        let mut changed = false;
        let mut unresolved = None;
        for (i, def) in tables.types.iter().enumerate() {
            budget.charge(1)?;
            if slots.get(i).ok_or(Error::Workspace)?.resolved.is_some() {
                continue;
            }
            if let Some(shape) = resolve(tables, slots, def, budget)? {
                slots.get_mut(i).ok_or(Error::Workspace)?.resolved = Some(shape);
                changed = true;
            } else {
                unresolved = Some(def.id);
            }
        }
        let Some(id) = unresolved else { break };
        if !changed {
            return Err(Error::ReferenceCycle(id));
        }
    }
    loop {
        let mut changed = false;
        let mut unresolved = None;
        for (i, def) in tables.types.iter().enumerate() {
            budget.charge(1)?;
            if slots.get(i).ok_or(Error::Workspace)?.productive {
                continue;
            }
            if finite(tables, slots, def, budget)? {
                slots.get_mut(i).ok_or(Error::Workspace)?.productive = true;
                changed = true;
            } else {
                unresolved = Some(def.id);
            }
        }
        let Some(id) = unresolved else { return Ok(()) };
        if !changed {
            return Err(Error::Unproductive(id));
        }
    }
}
