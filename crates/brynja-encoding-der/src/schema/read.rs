use super::{Body, Error, Limits, Schema, key};
use crate::{BasicValue, DerElement, DerEvent, Reader, Tag};

/// One caller-owned index slot per wire element, including constructed nodes.
/// Reuse after failure is permitted; only a successful document exposes nodes.
#[derive(Clone, Copy)]
pub struct Slot<'a>(Option<Node<'a>>);
impl Slot<'_> {
    /// Empty storage, suitable for array initialization.
    pub const EMPTY: Self = Self(None);
}

/// One schema-checked element in preorder. No regenerated encoding is substituted.
#[derive(Clone, Copy)]
pub struct Node<'a> {
    element: DerElement<'a>,
    parent: Option<usize>,
    prior: Option<usize>,
    field: usize,
    choice: Option<usize>,
    value: Option<BasicValue<'a>>,
}
impl<'a> Node<'a> {
    /// Original TLV, including any implicit identifier.
    pub const fn element(self) -> DerElement<'a> {
        self.element
    }
    /// Index of the enclosing constructed node, or None at the root.
    pub const fn parent(self) -> Option<usize> {
        self.parent
    }
    /// Field declaration index, collection ordinal, or zero for root/wrapper child.
    pub const fn field(self) -> usize {
        self.field
    }
    /// Selected alternative index for a CHOICE.
    pub const fn choice(self) -> Option<usize> {
        self.choice
    }
    /// Validated underlying primitive (before implicit tagging), if present.
    pub const fn value(self) -> Option<BasicValue<'a>> {
        self.value
    }
}

/// Borrowed validation result. Index slots and the original encoding remain
/// immutable for its lifetime. Absent fields do not synthesize nodes.
pub struct Document<'s, 'a, 'w> {
    pub(super) schema: Schema<'s>,
    wire: &'a [u8],
    slots: &'w [Slot<'a>],
}
impl<'a> Document<'_, 'a, '_> {
    /// Original, complete bytes, not a reconstruction from parsed fields.
    pub const fn encoded(&self) -> &'a [u8] {
        self.wire
    }
    /// Number of encoded elements, including the root.
    pub const fn node_count(&self) -> usize {
        self.slots.len()
    }
    /// Access one element by preorder index. The root is index zero.
    pub fn node(&self, index: usize) -> Option<Node<'a>> {
        self.slots.get(index)?.0
    }
    /// Commit only to an exact-size destination. Failure leaves it unchanged.
    pub fn write_exact(&self, dst: &mut [u8]) -> Result<(), Error> {
        if self.wire.len() != dst.len() {
            return Err(Error::Write(crate::DerWriteError::DestinationLength));
        }
        dst.copy_from_slice(self.wire);
        Ok(())
    }
}

impl<'s> Schema<'s> {
    // Match class and number before checking form. A form mismatch must
    // never turn a present field into an absent OPTIONAL component.
    pub(super) fn select(
        self,
        tag: Tag,
        limits: &mut Limits,
    ) -> Result<Option<(Self, Option<usize>)>, Error> {
        for (i, s) in self.alternatives().iter().enumerate() {
            limits.charge(1)?;
            let expected = s.tag.ok_or(Error::Schema)?;
            if key(expected) == key(tag) {
                if expected != tag {
                    return Err(Error::Tag);
                }
                return Ok(Some((*s, self.tag.is_none().then_some(i))));
            }
        }
        Ok(None)
    }
    // Both trusted constants and wire values use the same validation rules.
    // Only the wire traversal debits the document's work budget.
    pub(super) fn primitive_value<'a>(
        self,
        bytes: &'a [u8],
        max: usize,
        mut charge: impl FnMut(usize) -> Result<(), Error>,
    ) -> Result<BasicValue<'a>, Error> {
        charge(bytes.len())?;
        if self.exact.is_some_and(|expected| bytes != expected) {
            return Err(Error::Constraint);
        }
        Ok(match self.body {
            Body::Basic(kind) => kind.from_contents(bytes, max)?,
            Body::Enumerated(allowed) => {
                let value = crate::BasicType::Enumerated.from_contents(bytes, max)?;
                for &candidate in allowed {
                    charge(1)?;
                    if bytes.len() == candidate.len() {
                        charge(bytes.len())?;
                        if bytes == candidate {
                            return Ok(value);
                        }
                    }
                }
                return Err(Error::Constraint);
            }
            Body::NamedBits(bound) => {
                let value = crate::BasicType::BitString.from_contents(bytes, max)?;
                let (&unused, data) = bytes.split_first().ok_or(Error::Constraint)?;
                if data
                    .last()
                    .is_some_and(|last| last.trailing_zeros() != u32::from(unused))
                    || data
                        .len()
                        .checked_mul(8)
                        .and_then(|n| n.checked_sub(usize::from(unused)))
                        .is_none_or(|n| n > bound)
                {
                    return Err(Error::Constraint);
                }
                value
            }
            Body::General(profile) => profile.from_contents(bytes, max)?,
            Body::Videotex(profile) => {
                if let Some(allowance) = profile.replay_allowance(bytes) {
                    charge(allowance)?;
                }
                profile.from_contents(bytes, max)?
            }
            _ => return Err(Error::Tag),
        })
    }

    /// Combined size in bytes of the reader and schema level array for
    /// this target and depth. Not a bound on total stack use. This excludes
    /// compiler temporaries, call frames, primitive codecs and caller buffers.
    pub const fn traversal_storage<const STACK: usize>() -> usize {
        core::mem::size_of::<Reader<'_, STACK>>()
            .saturating_add(core::mem::size_of::<[Option<Level<'_>>; STACK]>())
    }

    /// Check exactly one complete TLV. One reader, node array and work
    /// allowance cover the entire value; no recursive call or heap is needed.
    pub fn decode_exact<'a, 'w, const STACK: usize>(
        self,
        wire: &'a [u8],
        limits: Limits,
        slots: &'w mut [Slot<'a>],
    ) -> Result<Document<'s, 'a, 'w>, Error> {
        self.walk::<STACK>(wire, limits, slots, |_| Ok(()))
    }

    pub(super) fn walk<'a, 'w, const STACK: usize>(
        self,
        wire: &'a [u8],
        mut limits: Limits,
        slots: &'w mut [Slot<'a>],
        admit_primitive: impl Fn(Self) -> Result<(), Error>,
    ) -> Result<Document<'s, 'a, 'w>, Error> {
        let mut reader = Reader::<STACK>::new(wire, limits.der)?;
        let mut levels = [None::<Level<'s>>; STACK];
        while let Some(event) = reader.next_event()? {
            let item = match event {
                DerEvent::Primitive(item) | DerEvent::ConstructedStart(item) => item,
                DerEvent::ConstructedEnd { depth } => {
                    let level = levels
                        .get_mut(depth)
                        .and_then(Option::take)
                        .ok_or(Error::Membership)?;
                    level.finish(&mut limits)?;
                    continue;
                }
            };
            let index = reader.nodes().checked_sub(1).ok_or(Error::Membership)?;
            let (prior_slots, remaining) =
                slots.split_at_mut_checked(index).ok_or(Error::Workspace)?;
            let out = remaining.first_mut().ok_or(Error::Workspace)?;
            let mut node = Node {
                element: item,
                parent: None,
                prior: None,
                field: 0,
                choice: None,
                value: None,
            };
            let selected = if let Some(d) = item.depth().checked_sub(1) {
                let level = levels
                    .get_mut(d)
                    .and_then(Option::as_mut)
                    .ok_or(Error::Membership)?;
                level.next(&mut node, prior_slots, &mut limits)?
            } else {
                if index != 0 || item.encoded().len() != wire.len() {
                    return Err(Error::Membership);
                }
                self.select(item.tag(), &mut limits)?.ok_or(Error::Tag)?
            };
            let (schema, choice) = selected;
            node.choice = choice;
            if item.tag().is_constructed() {
                *levels.get_mut(item.depth()).ok_or(Error::Workspace)? = Some(Level {
                    schema,
                    index,
                    previous: None,
                    next_field: 0,
                    count: 0,
                    required: 0,
                });
            } else {
                admit_primitive(schema)?;
                node.value = Some(schema.primitive_value(
                    item.contents(),
                    limits.der.value_bytes(),
                    |n| limits.charge(n),
                )?);
            }
            out.0 = Some(node);
        }
        if reader.nodes() == 0 {
            return Err(Error::Membership);
        }
        Ok(Document {
            schema: self,
            wire,
            slots: slots.get(..reader.nodes()).ok_or(Error::Workspace)?,
        })
    }
}

#[derive(Clone, Copy)]
struct Level<'s> {
    schema: Schema<'s>,
    index: usize,
    previous: Option<usize>,
    next_field: usize,
    count: usize,
    required: usize,
}
impl<'s> Level<'s> {
    fn next(
        &mut self,
        node: &mut Node<'_>,
        slots: &[Slot<'_>],
        limits: &mut Limits,
    ) -> Result<(Schema<'s>, Option<usize>), Error> {
        node.parent = Some(self.index);
        node.prior = self.previous;
        node.field = self.count;
        self.count = self.count.checked_add(1).ok_or(Error::Membership)?;
        self.previous = Some(slots.len());
        let item = node.element;
        let tag = item.tag();
        let prior = node.prior.and_then(|i| slots.get(i)?.0);
        match self.schema.body {
            Body::Explicit(inner) if self.count == 1 => {
                inner.select(tag, limits)?.ok_or(Error::Tag)
            }
            Body::Of(inner, _, max, set) if self.count <= max => {
                if let (true, Some(last)) = (set, prior)
                    && super::compare(last.element.encoded(), item.encoded(), limits)?.is_gt()
                {
                    return Err(Error::Ordering);
                }
                inner.select(tag, limits)?.ok_or(Error::Tag)
            }
            Body::Fields(fields, set) => {
                if set && prior.is_some_and(|last| key(last.element.tag()) >= key(tag)) {
                    return Err(Error::Ordering);
                }
                let pending = fields.get(self.next_field..).ok_or(Error::Membership)?;
                for (offset, field) in pending.iter().enumerate() {
                    let Some(selected) = field.schema.select(tag, limits)? else {
                        if !set && field.required_field() {
                            return Err(Error::Membership);
                        }
                        continue;
                    };
                    node.field = self
                        .next_field
                        .checked_add(offset)
                        .ok_or(Error::Membership)?;
                    if !set {
                        self.next_field = node.field.checked_add(1).ok_or(Error::Membership)?;
                    } else if field.schema.tag.is_none() {
                        // Two different tags can denote the same CHOICE field.
                        let mut cursor = prior;
                        while let Some(last) = cursor {
                            limits.charge(1)?;
                            if last.field == node.field {
                                return Err(Error::Membership);
                            }
                            cursor = last.prior.and_then(|i| slots.get(i)?.0);
                        }
                    }
                    if field.is_default(item.encoded(), limits)? {
                        return Err(Error::DefaultPresent);
                    }
                    if field.required_field() {
                        self.required = self.required.checked_add(1).ok_or(Error::Membership)?
                    }
                    return Ok(selected);
                }
                Err(Error::Membership)
            }
            _ => Err(Error::Membership),
        }
    }

    fn finish(self, limits: &mut Limits) -> Result<(), Error> {
        let valid = match self.schema.body {
            Body::Explicit(_) => self.count == 1,
            Body::Of(_, min, max, _) => (min..=max).contains(&self.count),
            Body::Fields(fields, _) => {
                limits.charge(fields.len())?;
                fields.iter().filter(|f| f.required_field()).count() == self.required
            }
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(Error::Membership)
        }
    }
}
