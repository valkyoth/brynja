use super::{Body, DecodeLimits, Error, Links, Schema, Slot};
use crate::{
    Tag,
    schema::{Field, associated},
};

#[derive(Clone, Copy)]
pub(super) struct Level<'s> {
    pub(super) schema: Schema<'s>,
    pub(super) index: usize,
    previous: Option<usize>,
    next_field: usize,
    count: usize,
    required: usize,
}

impl<'s> Level<'s> {
    pub(super) fn new(schema: Schema<'s>, index: usize) -> Self {
        Self {
            schema,
            index,
            previous: None,
            next_field: 0,
            count: 0,
            required: 0,
        }
    }

    fn fields(self) -> Option<(&'s [Field<'s>], bool)> {
        match self.schema.body {
            Body::Fields(fields, set) => Some((fields, set)),
            Body::Identified(_) => Some((associated::embedded_fields(), false)),
            _ => None,
        }
    }

    pub(super) fn next(
        &mut self,
        tag: Tag,
        slots: &[Slot],
        limits: &mut DecodeLimits,
    ) -> Result<(Schema<'s>, Links), Error> {
        let mut links = Links {
            parent: Some(self.index),
            prior: self.previous,
            field: self.count,
            choice: None,
        };
        self.previous = Some(slots.len());
        self.count = self.count.checked_add(1).ok_or(Error::Membership)?;
        let (schema, choice) = match self.schema.body {
            Body::Explicit(inner) if self.count == 1 => {
                inner.select(tag, limits)?.ok_or(Error::Tag)?
            }
            Body::Of(inner, _, max) if self.count <= max => {
                inner.select(tag, limits)?.ok_or(Error::Tag)?
            }
            _ => self.field(tag, &mut links, slots, limits)?,
        };
        links.choice = choice;
        Ok((schema, links))
    }

    fn field(
        &mut self,
        tag: Tag,
        links: &mut Links,
        slots: &[Slot],
        limits: &mut DecodeLimits,
    ) -> Result<(Schema<'s>, Option<usize>), Error> {
        let (fields, set) = self.fields().ok_or(Error::Membership)?;
        let pending = fields.get(self.next_field..).ok_or(Error::Membership)?;
        for (offset, field) in pending.iter().enumerate() {
            let Some(selected) = field.schema.select(tag, limits)? else {
                if !set && field.required_field() {
                    return Err(Error::Membership);
                }
                continue;
            };
            links.field = self
                .next_field
                .checked_add(offset)
                .ok_or(Error::Membership)?;
            if set {
                // A CHOICE has many identifiers but occupies just one field.
                // Follow direct siblings only, not the contents of subtrees.
                let mut cursor = links.prior;
                while let Some(i) = cursor {
                    limits.charge(1)?;
                    let prior = slots
                        .get(i)
                        .and_then(|s| s.0)
                        .ok_or(Error::Workspace)?
                        .links;
                    if prior.field == links.field {
                        return Err(Error::Membership);
                    }
                    cursor = prior.prior;
                }
            } else {
                self.next_field = links.field.checked_add(1).ok_or(Error::Membership)?;
            }
            if field.required_field() {
                self.required = self.required.checked_add(1).ok_or(Error::Membership)?;
            }
            return Ok(selected);
        }
        Err(Error::Membership)
    }

    pub(super) fn finish(
        self,
        slots: &[Slot],
        wire: &[u8],
        limits: &mut DecodeLimits,
    ) -> Result<(), Error> {
        let valid = match self.schema.body {
            Body::Explicit(_) => self.count == 1,
            Body::Of(_, min, max) => (min..=max).contains(&self.count),
            _ => {
                let (fields, _) = self.fields().ok_or(Error::Schema)?;
                limits.charge(fields.len())?;
                self.required == fields.iter().filter(|f| f.required_field()).count()
            }
        };
        if !valid {
            return Err(Error::Membership);
        }
        if let Body::Identified(id) = self.schema.body {
            // Fixed schema checked above: root, [0] wrapper, selected
            // alternative, then either that primitive itself or two children.
            let (choice, first, second) = id.expected();
            let index = self.index.checked_add(2).ok_or(Error::Workspace)?;
            let nodes = slots.get(index..).ok_or(Error::Workspace)?;
            let selected = nodes.first().and_then(|s| s.0).ok_or(Error::Membership)?;
            if selected.links.choice != Some(choice) {
                return Err(Error::Constraint);
            }
            let mut values = nodes.iter().skip(usize::from(second.is_some()));
            for expected in [first, second].into_iter().flatten() {
                let data = values
                    .next()
                    .and_then(|s| s.0?.payload)
                    .ok_or(Error::Membership)?;
                let bytes = data.bytes(wire, &[]).ok_or(Error::Membership)?;
                limits.charge(bytes.len().min(expected.len()))?;
                if bytes != expected {
                    return Err(Error::Constraint);
                }
            }
        }
        Ok(())
    }
}
