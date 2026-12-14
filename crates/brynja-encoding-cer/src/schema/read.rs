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

mod document;
pub use document::{Document, Node};

struct Machine<'s, 'a, 'w, const STACK: usize, const GUARDED: bool = false> {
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

impl<'s, 'a, 'w, const STACK: usize, const GUARDED: bool> Machine<'s, 'a, 'w, STACK, GUARDED> {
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
        #[cfg(feature = "secret-output")]
        if GUARDED {
            super::secret::admit(level.schema)?;
        }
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
            if super::same_bytes(actual, default) {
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
        #[cfg(feature = "secret-output")]
        if GUARDED && (schema.exact.is_some() || matches!(schema.body, Body::Enumeration(_))) {
            super::secret::constraints(schema, data, &mut self.limits)?;
            return Ok(payload);
        }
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
    // Validate exactly one streamed child, then debit its actual costs.
    // The parent has already reserved its own node, depth and terminator.
    pub(super) fn check_member<const STACK: usize>(
        self,
        wire: &[u8],
        remaining: &mut DecodeLimits,
        slots: &mut [Slot],
        scratch: &mut [u8],
    ) -> Result<(), Error> {
        let mut machine = Machine::<STACK>::new(self, *remaining, slots, scratch)?;
        machine.advance(wire)?;
        let nodes = machine.reader.nodes();
        let work = machine.reader.work();
        let typed = machine.limits.work;
        machine.finish(wire)?;
        let budget = &mut remaining.framing;
        budget.nodes = budget.nodes.checked_sub(nodes).ok_or(Error::Work)?;
        budget.work = budget.work.checked_sub(work).ok_or(Error::Work)?;
        budget.input_bytes = budget
            .input_bytes
            .checked_sub(wire.len())
            .ok_or(Error::Work)?;
        remaining.work = typed;
        Ok(())
    }

    #[cfg(feature = "secret-output")]
    pub(super) fn check_binary<'a, 'w, const STACK: usize>(
        self,
        wire: &'a [u8],
        limits: DecodeLimits,
        slots: &'w mut [Slot],
        scratch: &'a mut [u8],
    ) -> Result<Document<'s, 'a, 'w>, Error> {
        let mut machine = Machine::<STACK, true>::new(self, limits, slots, scratch)?;
        machine.advance(wire)?;
        machine.finish(wire)
    }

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
