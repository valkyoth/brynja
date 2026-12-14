//! Plan sizes before emitting. Recheck one-to-one field boundaries after
//! validating the complete, sorted and default-elided encoding.
use super::{
    Body, Child, DecodeError, DecodeLimits, Document, Error, LENGTH, List, Schema, Source, order,
};
use crate::{
    BasicType, CerError, CerLimit,
    writer::{Prefix, check_size, scalar::Layout},
};

pub(in crate::schema) struct Plan<'s, 'a> {
    shape: Shape<'s, 'a>,
    limits: DecodeLimits,
    len: usize,
}

enum Shape<'s, 'a> {
    Value(Layout, &'a [u8]),
    Selected(&'a [u8]),
    Children(Prefix, Schema<'s>, List<'a>),
}

fn child_default<'s>(schema: Schema<'s>, child: Child<'_>) -> Result<Option<&'s [u8]>, Error> {
    match (schema.body, child.field) {
        (Body::Fields(fields, _), Some(i)) => Ok(fields
            .get(i)
            .ok_or(DecodeError::Membership)?
            .default_encoding()),
        (Body::Open(..) | Body::Identified(_), Some(0 | 1))
        | (Body::Of(..) | Body::Explicit(_), None) => Ok(None),
        _ => Err(DecodeError::Membership.into()),
    }
}

fn omitted(default: Option<&[u8]>, child: Child<'_>) -> bool {
    default.is_some_and(|expected| super::super::same_bytes(expected, child.bytes))
}

impl<'s, 'a> Plan<'s, 'a> {
    pub(in crate::schema) fn new<const STACK: usize>(
        schema: Schema<'s>,
        input: Source<'a>,
        mut limits: DecodeLimits,
    ) -> Result<Self, Error> {
        if limits.framing.depth > STACK {
            return Err(CerError::StackTooSmall.into());
        }
        let (shape, len) = match (schema.tag, input) {
            (None, Source::Selected(bytes)) => {
                check_size(bytes.len(), 1, limits.framing)?;
                (Shape::Selected(bytes), bytes.len())
            }
            (Some(tag), Source::Value(bytes, count)) => {
                let (kind, _) = schema.scalar().ok_or(DecodeError::Tag)?;
                let (data, unused) = match (kind, count) {
                    (BasicType::BitString, None) => {
                        let (&n, data) = bytes.split_first().ok_or(DecodeError::Contents)?;
                        (data, n)
                    }
                    (BasicType::BitString, Some(n)) => (bytes, n),
                    (_, None) => (bytes, 0),
                    (_, Some(_)) => return Err(DecodeError::Tag.into()),
                };
                let layout = Layout::new(tag, kind, data.len(), unused, limits)?;
                let len = layout.len();
                (Shape::Value(layout, data), len)
            }
            (Some((class, number)), Source::Children(list)) if schema.scalar().is_none() => {
                if limits.framing.depth == 0 {
                    return Err(CerError::Limit(CerLimit::Depth).into());
                }
                let prefix = Prefix::new(class, number, true, 0)?;
                let mut len = prefix.bytes()?.len().checked_add(2).ok_or(LENGTH)?;
                let mut nodes = 1usize;
                limits.charge(list.len())?;
                for i in 0..list.len() {
                    let child = list.get(i)?;
                    let default = child_default(schema, child)?;
                    if let Some(expected) = default {
                        limits.charge(child.bytes.len().min(expected.len()))?;
                    }
                    if !omitted(default, child) {
                        len = len.checked_add(child.bytes.len()).ok_or(LENGTH)?;
                        nodes = nodes.checked_add(1).ok_or(LENGTH)?;
                    }
                }
                check_size(len, nodes, limits.framing)?;
                (Shape::Children(prefix, schema, list), len)
            }
            _ => return Err(DecodeError::Tag.into()),
        };
        Ok(Self { shape, limits, len })
    }

    pub(in crate::schema) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn stage<'w>(
        self,
        wire: &mut [u8],
        indices: &'w mut [usize],
    ) -> Result<Checked<'s, 'a, 'w>, Error> {
        let mut tail = wire;
        let checked = self.emit(indices, |bytes| {
            let (dst, rest) = core::mem::take(&mut tail)
                .split_at_mut_checked(bytes.len())
                .ok_or(LENGTH)?;
            dst.copy_from_slice(bytes);
            tail = rest;
            Ok(())
        })?;
        if !tail.is_empty() {
            return Err(LENGTH);
        }
        Ok(checked)
    }

    pub(in crate::schema) fn emit<'w>(
        mut self,
        indices: &'w mut [usize],
        mut put: impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<Checked<'s, 'a, 'w>, Error> {
        let mut children = None;
        match self.shape {
            Shape::Selected(bytes) => put(bytes)?,
            Shape::Value(mut layout, data) => {
                layout.begin(&mut put)?;
                layout.feed(data, &mut put)?;
                layout.finish(&mut put)?;
            }
            Shape::Children(prefix, schema, list) => {
                let sorted = list.len() > 1
                    && matches!(schema.body, Body::Fields(_, true) | Body::Of(_, _, _, true));
                let order = if sorted {
                    let slots = indices.get_mut(..list.len()).ok_or(Error::Workspace)?;
                    order::sort(schema, list, slots, &mut self.limits)?;
                    Some(&*slots)
                } else {
                    None
                };
                let group = Group {
                    schema,
                    list,
                    order,
                };
                put(prefix.bytes()?)?;
                group.visit(|child| put(child.bytes))?;
                put(&[0, 0])?;
                children = Some(group);
            }
        }
        Ok(Checked {
            children,
            limits: self.limits,
        })
    }
}

struct Group<'s, 'a, 'w> {
    schema: Schema<'s>,
    list: List<'a>,
    order: Option<&'w [usize]>,
}

impl Group<'_, '_, '_> {
    fn visit(&self, mut each: impl FnMut(Child<'_>) -> Result<(), Error>) -> Result<(), Error> {
        let mut previous = None;
        for i in 0..self.list.len() {
            let index = match self.order {
                Some(order) => *order.get(i).ok_or(LENGTH)?,
                None => i,
            };
            let child = self.list.get(index)?;
            if let Some(field) = child.field {
                // Check even components suppressed by DEFAULT. A SET has
                // distinct keys, so repeated field indices are adjacent.
                if previous.is_some_and(|p| p == field || (self.order.is_none() && p > field)) {
                    return Err(DecodeError::Membership.into());
                }
                previous = Some(field);
            }
            if !omitted(child_default(self.schema, child)?, child) {
                each(child)?;
            }
        }
        Ok(())
    }
}

pub(in crate::schema) struct Checked<'s, 'a, 'w> {
    children: Option<Group<'s, 'a, 'w>>,
    pub(in crate::schema) limits: DecodeLimits,
}

impl Checked<'_, '_, '_> {
    pub(in crate::schema) fn children(self, doc: &Document<'_, '_, '_>) -> Result<(), Error> {
        if let Some(group) = self.children {
            let mut nodes = doc.children(0);
            group.visit(|child| {
                let node = nodes.next().ok_or(DecodeError::Membership)?;
                if child.field.is_some_and(|i| node.field() != i)
                    || child.bytes.len() != node.encoded().len()
                {
                    return Err(DecodeError::Membership.into());
                }
                Ok(())
            })?;
            if nodes.next().is_some() {
                return Err(DecodeError::Membership.into());
            }
        }
        Ok(())
    }
}
