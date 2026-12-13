//! Per-constructed-value state. Child selection never trials a second
//! schema after the tag has matched.
use super::{Body, DecodeLimits, Error, Links, Schema, Slot};
use crate::{
    Tag,
    schema::{Bound, Field, Key, associated, choice::Selection},
};

#[derive(Clone, Copy)]
pub(super) struct Level<'s> {
    pub(super) schema: Schema<'s>,
    pub(super) index: usize,
    pub(super) default: Option<&'s [u8]>,
    last_key: Option<Key>,
    last_start: Option<usize>,
    next_field: usize,
    count: usize,
    required: usize,
}

impl<'s> Level<'s> {
    pub(super) fn new(schema: Schema<'s>, index: usize) -> Self {
        Self {
            schema,
            index,
            default: None,
            last_key: None,
            last_start: None,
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
        wire: &[u8],
        limits: &mut DecodeLimits,
    ) -> Result<(Self, Links), Error> {
        let mut links = Links {
            parent: Some(self.index),
            field: self.count,
            choice: None,
        };
        self.count = self.count.checked_add(1).ok_or(Error::Membership)?;
        let mut default = None;
        let (child, choice) = match self.schema.body {
            Body::Open(id, _) if self.count == 1 => {
                id.select(tag, limits)?.ok_or(Error::Membership)?
            }
            Body::Open(..) if self.count == 2 => match self.bound(slots, wire, limits)? {
                Bound::Required(s) | Bound::Optional(s) => {
                    s.select(tag, limits)?.ok_or(Error::Membership)?
                }
                Bound::Absent => return Err(Error::Membership),
            },
            Body::Explicit(inner) if self.count == 1 => {
                inner.select(tag, limits)?.ok_or(Error::Tag)?
            }
            Body::Of(inner, _, max, _) if self.count <= max => {
                inner.select(tag, limits)?.ok_or(Error::Tag)?
            }
            _ => {
                let (selected, field) = self.field(tag, &mut links, limits)?;
                default = field.default_encoding();
                selected
            }
        };
        links.choice = choice;
        let mut level = Self::new(child, slots.len());
        level.default = default;
        Ok((level, links))
    }

    fn bound(
        self,
        slots: &[Slot],
        wire: &[u8],
        limits: &mut DecodeLimits,
    ) -> Result<Bound<'s>, Error> {
        let Body::Open(_, entries) = self.schema.body else {
            return Err(Error::Schema);
        };
        // The first child is always a completed primitive. It cannot
        // contain other nodes or consume joined-string storage.
        let first = self.index.checked_add(1).ok_or(Error::Workspace)?;
        let id = slots
            .get(first)
            .and_then(|s| s.0?.payload?.bytes(wire, &[]))
            .ok_or(Error::Membership)?;
        for &(key, bound) in entries {
            limits.charge(1)?;
            if key.len() == id.len() {
                limits.charge(id.len())?;
                if key == id {
                    return Ok(bound);
                }
            }
        }
        Err(Error::Constraint)
    }

    fn field(
        &mut self,
        tag: Tag,
        links: &mut Links,
        limits: &mut DecodeLimits,
    ) -> Result<(Selection<'s>, Field<'s>), Error> {
        let (fields, set) = self.fields().ok_or(Error::Membership)?;
        for (i, &field) in fields.iter().enumerate().skip(self.next_field) {
            let Some(selected) = field.schema.select(tag, limits)? else {
                if !set && field.required_field() {
                    return Err(Error::Membership);
                }
                continue;
            };
            links.field = i;
            if set {
                // A field has exactly one key even when several CHOICE tags
                // could match it. Strict order excludes duplicates too.
                let key = field.schema.order_key()?;
                if self.last_key.is_some_and(|prev| prev >= key) {
                    return Err(Error::Order);
                }
                self.last_key = Some(key);
            } else {
                self.next_field = i.checked_add(1).ok_or(Error::Membership)?;
            }
            if field.required_field() {
                self.required = self.required.checked_add(1).ok_or(Error::Membership)?;
            }
            return Ok((selected, field));
        }
        Err(Error::Membership)
    }

    pub(super) fn completed_child(
        &mut self,
        wire: &[u8],
        range: core::ops::Range<usize>,
        limits: &mut DecodeLimits,
    ) -> Result<(), Error> {
        if !matches!(self.schema.body, Body::Of(_, _, _, true)) {
            return Ok(());
        }
        if let Some(first) = self.last_start.replace(range.start) {
            // Complete sibling TLVs are adjacent, even when either is constructed.
            let a = wire.get(first..range.start).ok_or(Error::Workspace)?;
            let b = wire.get(range).ok_or(Error::Workspace)?;
            let n = a.len().max(b.len());
            limits.charge(n)?;
            fn padded(bytes: &[u8], n: usize) -> impl Iterator<Item = u8> + '_ {
                bytes.iter().copied().chain(core::iter::repeat(0)).take(n)
            }
            if padded(a, n).cmp(padded(b, n)).is_gt() {
                return Err(Error::Order);
            }
        }
        Ok(())
    }

    pub(super) fn finish(
        self,
        slots: &[Slot],
        wire: &[u8],
        limits: &mut DecodeLimits,
    ) -> Result<(), Error> {
        let valid = match self.schema.body {
            Body::Open(..) => match self.count {
                1 => !matches!(self.bound(slots, wire, limits)?, Bound::Required(_)),
                2 => true,
                _ => false,
            },
            Body::Explicit(_) => self.count == 1,
            Body::Of(_, min, max, _) => (min..=max).contains(&self.count),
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
            if selected.links.choice.map(|c| c.outer) != Some(choice) {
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
