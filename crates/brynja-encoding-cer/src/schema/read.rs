//! The only way to expose records is to finish the complete document.
use super::{Body, DecodeLimits, Error, Schema, choice::Choice};
use crate::{BasicType, BasicValue, CerError, CerEvent, CerFrame, CerHeader, CerLimit, Reader};

mod level;
mod string;
use level::Level;
use string::Segments;

/// One slot per logical element in preorder, including explicit wrappers.
/// Fragment headers and terminators use no slots. No partial read access.
#[derive(Clone, Copy)]
pub struct Slot(Option<Record>);

impl Slot {
    /// Empty slot, suitable for array initialization.
    pub const EMPTY: Self = Self(None);
}

#[derive(Clone, Copy)]
struct Links {
    parent: Option<usize>,
    field: usize,
    choice: Option<Choice>,
}

#[derive(Clone, Copy)]
struct Payload {
    start: usize,
    end: usize,
    joined: bool,
    kind: BasicType,
    unused: u8,
    agreement: bool,
}

impl Payload {
    fn bytes<'a>(self, wire: &'a [u8], scratch: &'a [u8]) -> Option<&'a [u8]> {
        (if self.joined { scratch } else { wire }).get(self.start..self.end)
    }
}

#[derive(Clone, Copy)]
struct Record {
    frame: Option<CerFrame>,
    links: Links,
    payload: Option<Payload>,
    // Exclusive preorder bound; set when the whole value has passed.
    subtree_end: usize,
}

/// A fully checked logical element. Repeated and SET children retain
/// their original order. String segments are visible in the encoded bytes.
#[derive(Clone, Copy)]
pub struct Node<'a> {
    index: usize,
    frame: CerFrame,
    encoded: &'a [u8],
    links: Links,
    value: Option<BasicValue<'a>>,
}

impl<'a> Node<'a> {
    /// Preorder index to pass to [Document::children] or [Document::node].
    pub const fn index(self) -> usize {
        self.index
    }
    /// Original absolute ranges and received identifier.
    pub const fn frame(self) -> CerFrame {
        self.frame
    }
    /// Exact received encoding, including any end-of-contents.
    pub const fn encoded(self) -> &'a [u8] {
        self.encoded
    }
    /// Preorder index of the parent, or None for the root.
    pub const fn parent(self) -> Option<usize> {
        self.links.parent
    }
    /// Declaration index, collection ordinal, or zero at the root or inside a wrapper.
    pub const fn field(self) -> usize {
        self.links.field
    }
    /// Outermost CHOICE alternative only. For nested alternatives use
    /// [Self::choice_leaf] to distinguish leaves under the same branch.
    pub const fn choice(self) -> Option<usize> {
        match self.links.choice {
            Some(c) => Some(c.outer),
            None => None,
        }
    }
    /// Zero-based leaf in declaration order across consecutive untagged
    /// CHOICEs. For `{{x, y}, z}` the leaves are 0, 1, 2, whereas
    /// [Self::choice] returns 0, 0, 1. An explicit wrapper counts as one
    /// leaf; its child has its own selection. None outside a CHOICE.
    pub const fn choice_leaf(self) -> Option<usize> {
        match self.links.choice {
            Some(c) => Some(c.leaf),
            None => None,
        }
    }
    /// Logical basic value, including any joined string. None for structures.
    pub const fn value(self) -> Option<BasicValue<'a>> {
        self.value
    }
}

/// Borrowed result of a complete successful decode. No generated defaults,
/// sorted copies or replacement encodings are inserted.
pub struct Document<'s, 'a, 'w> {
    pub(super) schema: Schema<'s>,
    wire: &'a [u8],
    scratch: &'a [u8],
    slots: &'w [Slot],
}

impl<'a> Document<'_, 'a, '_> {
    /// Exact received document.
    pub const fn encoded(&self) -> &'a [u8] {
        self.wire
    }
    /// Number of semantic nodes. The root is node zero.
    pub const fn node_count(&self) -> usize {
        self.slots.len()
    }
    /// Amount of caller scratch containing joined payloads.
    pub const fn assembled_bytes(&self) -> usize {
        self.scratch.len()
    }

    /// Constant-time index lookup in preorder (not a timing guarantee).
    pub fn node(&self, index: usize) -> Option<Node<'a>> {
        let record = self.slots.get(index)?.0?;
        let frame = record.frame?;
        let encoded = self.wire.get(frame.encoded())?;
        let value = match record.payload {
            None => None,
            Some(p) => Some(BasicValue {
                kind: p.kind,
                encoded,
                unused: p.unused,
                agreement: p.agreement,
                payload: p.bytes(self.wire, self.scratch)?,
            }),
        };
        Some(Node {
            index,
            frame,
            encoded,
            links: record.links,
            value,
        })
    }

    /// Find a field or ordinal among the immediate children only. Absent
    /// fields (including omitted defaults) return None. Flat consecutive
    /// ordinals have a direct lookup. Worst case linear in sibling count;
    /// use [Self::children] for a whole collection.
    pub fn child(&self, parent: usize, field: usize) -> Option<Node<'a>> {
        // A flat OF collection has no intervening descendants. Verify both
        // links: optional fields, SET ordering and nesting can change offsets.
        if let Some(i) = parent.checked_add(1).and_then(|i| i.checked_add(field))
            && let Some(r) = self.slots.get(i).and_then(|s| s.0.as_ref())
            && r.links.parent == Some(parent)
            && r.links.field == field
        {
            return self.node(i);
        }
        self.children(parent).find(|node| node.field() == field)
    }

    /// Immediate children in received order, or none for a leaf or unknown
    /// index. Each step skips the child's entire subtree in constant work.
    /// Walking every sibling list once is linear in the document's nodes.
    /// Like [Self::child], this runs outside the decode budget.
    pub fn children(&self, parent: usize) -> impl Iterator<Item = Node<'a>> + '_ {
        let end = self
            .slots
            .get(parent)
            .and_then(|s| s.0.as_ref())
            .map_or(0, |r| r.subtree_end);
        let mut next = parent.checked_add(1);
        core::iter::from_fn(move || {
            let i = next.take().filter(|&i| i < end)?;
            next = Some(self.slots.get(i)?.0.as_ref()?.subtree_end);
            self.node(i)
        })
    }
}

struct Machine<'s, 'a, 'w, const STACK: usize> {
    root: Schema<'s>,
    limits: DecodeLimits,
    reader: Reader<STACK>,
    levels: [Option<Level<'s>>; STACK],
    segments: Option<Segments>,
    scratch: &'a mut [u8],
    used: usize,
    slots: &'w mut [Slot],
    count: usize,
}

impl<'s, 'a, 'w, const STACK: usize> Machine<'s, 'a, 'w, STACK> {
    fn new(
        root: Schema<'s>,
        limits: DecodeLimits,
        slots: &'w mut [Slot],
        scratch: &'a mut [u8],
    ) -> Result<Self, Error> {
        Ok(Self {
            root,
            limits,
            reader: Reader::new(limits.framing)?,
            levels: [None; STACK],
            segments: None,
            scratch,
            used: 0,
            slots,
            count: 0,
        })
    }

    fn advance(&mut self, wire: &[u8]) -> Result<(), Error> {
        let mut tail = wire.get(self.reader.position()..).ok_or(Error::Workspace)?;
        while let Some(event) = self.reader.next_event(&mut tail)? {
            match event {
                CerEvent::Start(header) => {
                    if self.segments.is_some() {
                        return Err(Error::Fragment);
                    }
                    let level = self.begin(header, wire)?;
                    if let Some((kind, _)) = level.schema.scalar() {
                        self.segments = Some(Segments::new(kind));
                    }
                    *self
                        .levels
                        .get_mut(header.depth())
                        .ok_or(Error::Workspace)? = Some(level);
                }
                CerEvent::Primitive(frame) => {
                    if let Some(segments) = self.segments.as_mut() {
                        segments.push(frame, wire, &self.limits)?;
                    } else {
                        let level = self.begin(frame.header(), wire)?;
                        self.complete(level, frame, wire)?;
                    }
                }
                CerEvent::End(frame) => {
                    let level = self
                        .levels
                        .get_mut(frame.header().depth())
                        .and_then(Option::take)
                        .ok_or(Error::Membership)?;
                    self.complete(level, frame, wire)?;
                }
            }
        }
        Ok(())
    }

    fn begin(&mut self, header: CerHeader, wire: &[u8]) -> Result<Level<'s>, Error> {
        let (prior, next) = self
            .slots
            .split_at_mut_checked(self.count)
            .ok_or(Error::Workspace)?;
        let slot = next.first_mut().ok_or(Error::Workspace)?;
        let (level, links) = if let Some(i) = header.depth().checked_sub(1) {
            self.levels
                .get_mut(i)
                .and_then(Option::as_mut)
                .ok_or(Error::Membership)?
                .next(header.tag(), prior, wire, &mut self.limits)?
        } else {
            let (schema, choice) = self
                .root
                .select(header.tag(), &mut self.limits)?
                .ok_or(Error::Tag)?;
            (
                Level::new(schema, 0),
                Links {
                    parent: None,
                    field: 0,
                    choice,
                },
            )
        };
        slot.0 = Some(Record {
            frame: None,
            links,
            payload: None,
            subtree_end: 0,
        });
        self.count = self.count.checked_add(1).ok_or(Error::Workspace)?;
        Ok(level)
    }

    fn complete(&mut self, level: Level<'s>, frame: CerFrame, wire: &[u8]) -> Result<(), Error> {
        let payload = if level.schema.scalar().is_some() {
            Some(self.value(level.schema, frame, wire)?)
        } else {
            let slots = self.slots.get(..self.count).ok_or(Error::Workspace)?;
            level.finish(slots, wire, &mut self.limits)?;
            None
        };
        let record = self
            .slots
            .get_mut(level.index)
            .and_then(|s| s.0.as_mut())
            .ok_or(Error::Workspace)?;
        if let Some(default) = level.default {
            let actual = wire.get(frame.encoded()).ok_or(Error::Workspace)?;
            self.limits.charge(actual.len().min(default.len()))?;
            if actual == default {
                return Err(Error::DefaultPresent);
            }
        }
        if let Some(i) = frame.header().depth().checked_sub(1) {
            self.levels
                .get_mut(i)
                .and_then(Option::as_mut)
                .ok_or(Error::Membership)?
                .completed_child(wire, frame.encoded(), &mut self.limits)?;
        }
        record.frame = Some(frame);
        record.payload = payload;
        record.subtree_end = self.count;
        Ok(())
    }

    fn value(
        &mut self,
        schema: Schema<'s>,
        frame: CerFrame,
        wire: &[u8],
    ) -> Result<Payload, Error> {
        let (kind, profile) = schema.scalar().ok_or(Error::Tag)?;
        let (start, end, unused, joined) = if let Some(segments) = self.segments.take() {
            let start = self.used;
            let (end, unused) =
                segments.join(frame, wire, self.scratch, start, &mut self.limits)?;
            self.used = end;
            (start, end, unused, true)
        } else {
            let contents = frame.contents();
            let end = contents.end;
            let (unused, data) = string::split(kind, wire.get(contents).ok_or(Error::Workspace)?)?;
            (
                end.checked_sub(data.len()).ok_or(Error::Workspace)?,
                end,
                unused,
                false,
            )
        };
        let payload = Payload {
            start,
            end,
            kind,
            joined,
            unused,
            agreement: profile.custom(),
        };
        let data = payload.bytes(wire, self.scratch).ok_or(Error::Workspace)?;
        if data.len() > self.limits.value_bytes {
            return Err(Error::ValueLimit);
        }
        kind.validate(data, profile, &mut self.limits)?;
        schema.check_constraints(data, unused, &mut self.limits)?;
        Ok(payload)
    }

    fn finish(self, wire: &'a [u8]) -> Result<Document<'s, 'a, 'w>, Error> {
        self.reader.finish()?;
        let slots = self.slots.get(..self.count).ok_or(Error::Workspace)?;
        if slots.first().and_then(|s| s.0?.frame).is_none() {
            return Err(Error::Membership);
        }
        Ok(Document {
            schema: self.root,
            wire,
            slots,
            scratch: self.scratch.get(..self.used).ok_or(Error::Workspace)?,
        })
    }
}

impl<'s> Schema<'s> {
    /// Check exactly one complete document in an immutable input slice.
    /// Slots and scratch may be reused after failure but must not be
    /// interpreted as a partial decode.
    /// Public data only: slots and scratch are not cleared, even on failure.
    /// Do not use this API for unencrypted private keys.
    #[doc(alias = "private key")]
    pub fn decode_exact<'a, 'w, const STACK: usize>(
        self,
        wire: &'a [u8],
        limits: DecodeLimits,
        slots: &'w mut [Slot],
        scratch: &'a mut [u8],
    ) -> Result<Document<'s, 'a, 'w>, Error> {
        if wire.len() > limits.framing.input_bytes {
            return Err(CerError::Limit(CerLimit::InputBytes).into());
        }
        let mut machine = Machine::<STACK>::new(self, limits, slots, scratch)?;
        machine.advance(wire)?;
        machine.finish(wire)
    }

    /// Start a chunked document. Retain the original bytes in `retained`;
    /// `scratch` holds joined payloads separately. Each feed copies the
    /// supplied bytes once in addition to the usual framing and typed work.
    /// Public data only: retained input, scratch and slots are not cleared
    /// on completion, failure or drop. Keep private-key material out of them.
    #[doc(alias = "private key")]
    pub fn decoder<'a, 'w, const STACK: usize>(
        self,
        limits: DecodeLimits,
        slots: &'w mut [Slot],
        scratch: &'a mut [u8],
        retained: &'a mut [u8],
    ) -> Result<Decoder<'s, 'a, 'w, STACK>, Error> {
        Ok(Decoder {
            machine: Machine::new(self, limits, slots, scratch)?,
            retained,
            error: None,
        })
    }

    /// Fixed traversal storage before the caller buffers, call frames,
    /// compiler temporaries and optional character-profile session.
    /// On small stacks start with at most eight levels, or fewer if the
    /// schema permits. On x86-64 that is 2,296 bytes at 8 levels versus
    /// 14,840 at 64. Lowering the runtime depth alone saves no storage.
    /// Check the size on your target and measure peak stack use separately.
    ///
    /// ```
    /// use brynja_encoding_cer::schema::Schema;
    /// const _: () = assert!(Schema::traversal_storage::<8>() <= 4096);
    /// ```
    #[must_use]
    pub const fn traversal_storage<const STACK: usize>() -> usize {
        core::mem::size_of::<Decoder<'static, 'static, 'static, STACK>>()
    }
}

/// Incremental typed reader. Feed every chunk, then consume the decoder
/// with [`Self::finish`]. Empty feeds are permitted; failures are terminal.
/// No node or value can be observed through this type.
pub struct Decoder<'s, 'a, 'w, const STACK: usize> {
    machine: Machine<'s, 'a, 'w, STACK>,
    retained: &'a mut [u8],
    error: Option<Error>,
}

impl<'s, 'a, 'w, const STACK: usize> Decoder<'s, 'a, 'w, STACK> {
    /// Append a chunk of the same document. Success does not establish
    /// completion: more input after the root is an error.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), Error> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let result = self.append(chunk);
        if let Err(error) = result {
            self.error = Some(error);
        }
        result
    }

    fn append(&mut self, chunk: &[u8]) -> Result<(), Error> {
        let start = self.machine.reader.position();
        let end = start
            .checked_add(chunk.len())
            .ok_or(CerError::Limit(CerLimit::Length))?;
        if end > self.machine.limits.framing.input_bytes {
            return Err(CerError::Limit(CerLimit::InputBytes).into());
        }
        let wire = self.retained.get_mut(..end).ok_or(Error::Workspace)?;
        wire.get_mut(start..)
            .ok_or(Error::Workspace)?
            .copy_from_slice(chunk);
        self.machine.advance(wire)
    }

    /// Signal end of input. The resulting document borrows the exact prefix
    /// received and only the scratch and slots used by this document.
    pub fn finish(self) -> Result<Document<'s, 'a, 'w>, Error> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let end = self.machine.reader.position();
        self.machine
            .finish(self.retained.get(..end).ok_or(Error::Workspace)?)
    }
}
