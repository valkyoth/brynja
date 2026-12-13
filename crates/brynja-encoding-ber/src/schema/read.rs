//! The only way to expose records is to finish the complete document.
use super::{Body, DecodeLimits, Error, Schema};
use crate::{BasicType, BasicValue, BerError, BerEvent, BerFrame, BerHeader, BerLimit, Reader};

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
    prior: Option<usize>,
    field: usize,
    choice: Option<usize>,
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
    opaque: bool,
    frame: Option<BerFrame>,
    links: Links,
    payload: Option<Payload>,
}

/// A fully checked logical element. Repeated and unordered children retain
/// their original order. String segments are visible in the encoded bytes.
#[derive(Clone, Copy)]
pub struct Node<'a> {
    opaque: bool,
    frame: BerFrame,
    encoded: &'a [u8],
    links: Links,
    value: Option<BasicValue<'a>>,
}

impl<'a> Node<'a> {
    /// True for a framing-only node. Contents have not been type-checked.
    pub const fn is_opaque(self) -> bool {
        self.opaque
    }

    /// Original absolute ranges and received identifier.
    pub const fn frame(self) -> BerFrame {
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
    /// Unknown extensions use indices after all declared fields, in receipt order.
    pub const fn field(self) -> usize {
        self.links.field
    }
    /// Alternative selected by a CHOICE, if any.
    pub const fn choice(self) -> Option<usize> {
        self.links.choice
    }
    /// Logical basic value, including any joined string. None for structures and opaque nodes.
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
            opaque: record.opaque,
            frame,
            encoded,
            links: record.links,
            value,
        })
    }

    /// One linear scan per lookup, outside the decode budget. Returns
    /// None for absent fields, including omitted defaults. Use [Self::children]
    /// rather than repeating this lookup for every field or item ordinal.
    pub fn child(&self, parent: usize, field: usize) -> Option<Node<'a>> {
        self.children(parent).find(|node| node.field() == field)
    }

    /// Immediate children of a preorder index in received order, or none
    /// for a leaf or unknown index. One scan over the document, outside
    /// the decode budget. Use [Self::node] in preorder to visit every level.
    pub fn children(&self, parent: usize) -> impl Iterator<Item = Node<'a>> + '_ {
        self.slots.iter().enumerate().filter_map(move |(i, slot)| {
            (slot.0?.links.parent == Some(parent)).then(|| self.node(i))?
        })
    }
}

struct Machine<'s, 'a, 'w, const STACK: usize> {
    #[cfg(feature = "secret-output")]
    binary_only: bool,
    root: Schema<'s>,
    limits: DecodeLimits,
    reader: Reader<STACK>,
    levels: [Option<Level<'s>>; STACK],
    segments: Option<Segments>,
    opaque_depth: Option<usize>,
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
            #[cfg(feature = "secret-output")]
            binary_only: false,
            root,
            limits,
            reader: Reader::new(limits.framing)?,
            levels: [None; STACK],
            segments: None,
            opaque_depth: None,
            scratch,
            used: 0,
            slots,
            count: 0,
        })
    }

    fn advance(&mut self, wire: &[u8]) -> Result<(), Error> {
        let mut tail = wire.get(self.reader.position()..).ok_or(Error::Workspace)?;
        while let Some(event) = self.reader.next_event(&mut tail)? {
            if let Some(depth) = self.opaque_depth {
                // Reader still validates every nested frame and charges its
                // node, octets and depth. Do not select any nested schema.
                if let BerEvent::End(frame) = event
                    && frame.header().depth() == depth
                {
                    let level = self.pop(frame)?;
                    self.opaque_depth = None;
                    self.opaque(level.index, frame)?;
                }
                continue;
            }
            if let Some(segments) = self.segments.as_mut() {
                if let BerEvent::End(frame) = event
                    && frame.header().depth() == segments.depth
                {
                    let level = self.pop(frame)?;
                    let joined = self.segments.take().ok_or(Error::Fragment)?;
                    self.used = joined.end;
                    self.value(level, frame, Some(joined), wire)?;
                } else {
                    segments.push(event, wire, self.scratch, &mut self.limits)?;
                }
                continue;
            }

            match event {
                BerEvent::Primitive(frame) => {
                    let level = self.begin(frame.header(), wire)?;
                    if matches!(level.schema.body, Body::Opaque) {
                        self.opaque(level.index, frame)?;
                    } else {
                        self.value(level, frame, None, wire)?;
                    }
                }
                BerEvent::Start(header) => {
                    let level = self.begin(header, wire)?;
                    if matches!(level.schema.body, Body::Opaque) {
                        self.opaque_depth = Some(header.depth());
                    } else if let Some((kind, _)) = level.schema.scalar() {
                        self.segments = Some(Segments::new(kind, header.depth(), self.used));
                    }
                    *self
                        .levels
                        .get_mut(header.depth())
                        .ok_or(Error::Workspace)? = Some(level);
                }
                BerEvent::End(frame) => {
                    let level = self.pop(frame)?;
                    let slots = self.slots.get(..self.count).ok_or(Error::Workspace)?;
                    level.finish(slots, wire, &mut self.limits)?;
                    self.record(level.index)?.frame = Some(frame);
                }
            }
        }
        Ok(())
    }

    fn pop(&mut self, frame: BerFrame) -> Result<Level<'s>, Error> {
        self.levels
            .get_mut(frame.header().depth())
            .and_then(Option::take)
            .ok_or(Error::Membership)
    }

    fn record(&mut self, index: usize) -> Result<&mut Record, Error> {
        self.slots
            .get_mut(index)
            .and_then(|s| s.0.as_mut())
            .ok_or(Error::Workspace)
    }

    fn opaque(&mut self, index: usize, frame: BerFrame) -> Result<(), Error> {
        if frame.contents().len() > self.limits.value_bytes {
            return Err(Error::ValueLimit);
        }
        self.record(index)?.frame = Some(frame);
        Ok(())
    }

    fn begin(&mut self, header: BerHeader, wire: &[u8]) -> Result<Level<'s>, Error> {
        let (prior, next) = self
            .slots
            .split_at_mut_checked(self.count)
            .ok_or(Error::Workspace)?;
        let slot = next.first_mut().ok_or(Error::Workspace)?;
        let (schema, links) = if let Some(i) = header.depth().checked_sub(1) {
            let parent = self
                .levels
                .get_mut(i)
                .and_then(Option::as_mut)
                .ok_or(Error::Membership)?;
            parent.next(header.tag(), prior, wire, &mut self.limits)?
        } else {
            let (schema, choice) = self
                .root
                .select(header.tag(), &mut self.limits)?
                .ok_or(Error::Tag)?;
            (
                schema,
                Links {
                    parent: None,
                    prior: None,
                    field: 0,
                    choice,
                },
            )
        };
        #[cfg(feature = "secret-output")]
        if self.binary_only {
            super::secret::admit(schema)?;
        }
        slot.0 = Some(Record {
            opaque: matches!(schema.body, Body::Opaque),
            frame: None,
            links,
            payload: None,
        });
        let index = self.count;
        self.count = self.count.checked_add(1).ok_or(Error::Workspace)?;
        Ok(Level::new(schema, index))
    }

    fn value(
        &mut self,
        level: Level<'s>,
        frame: BerFrame,
        segments: Option<Segments>,
        wire: &[u8],
    ) -> Result<(), Error> {
        let (kind, profile) = level.schema.scalar().ok_or(Error::Tag)?;
        let (start, end, unused, joined) = if let Some(s) = segments {
            (s.start, s.end, s.unused, true)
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
        let (joined, spare) = self
            .scratch
            .split_at_mut_checked(self.used)
            .ok_or(Error::Workspace)?;
        let data = payload.bytes(wire, joined).ok_or(Error::Workspace)?;
        kind.validate(data, profile, &mut self.limits, spare)?;
        level.schema.check_constraints(
            data,
            unused,
            &mut self.limits,
            #[cfg(feature = "secret-output")]
            self.binary_only,
        )?;
        let record = self.record(level.index)?;
        record.frame = Some(frame);
        record.payload = Some(payload);
        Ok(())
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
    // Never return this document outside the guarded output implementation.
    #[cfg(feature = "secret-output")]
    pub(super) fn check_binary<'a, 'w, const STACK: usize>(
        self,
        wire: &'a [u8],
        limits: DecodeLimits,
        slots: &'w mut [Slot],
        scratch: &'a mut [u8],
    ) -> Result<Document<'s, 'a, 'w>, Error> {
        let mut machine = Machine::<STACK>::new(self, limits, slots, scratch)?;
        machine.binary_only = true;
        machine.advance(wire)?;
        machine.finish(wire)
    }

    /// Check exactly one complete document in an immutable input slice.
    /// Slots and scratch may be reused after failure but must not be
    /// interpreted as a partial decode.
    /// Public data only: slots and scratch are not cleared, even on failure.
    /// Do not use this API for unencrypted private keys.
    pub fn decode_exact<'a, 'w, const STACK: usize>(
        self,
        wire: &'a [u8],
        limits: DecodeLimits,
        slots: &'w mut [Slot],
        scratch: &'a mut [u8],
    ) -> Result<Document<'s, 'a, 'w>, Error> {
        if wire.len() > limits.framing.input_bytes {
            return Err(BerError::Limit(BerLimit::InputBytes).into());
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
            .ok_or(BerError::Limit(BerLimit::Length))?;
        if end > self.machine.limits.framing.input_bytes {
            return Err(BerError::Limit(BerLimit::InputBytes).into());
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
