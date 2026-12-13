//! An iterative push-down reader with no recursion, rescanning or retained input.
use crate::{
    BerError, BerEvent, BerFrame, BerHeader, BerLength, BerLimit, BerLimits, Tag,
    header::{Header, Step},
};

#[derive(Clone, Copy)]
struct Open {
    header: BerHeader,
    // The nearest definite end (including this node), even behind indefinite
    // children. Never search for an ancestor or for a sentinel in payload.
    boundary: Option<usize>,
}

#[derive(Clone, Copy)]
enum Phase {
    Identifier,
    Header { start: usize, state: Header },
    Primitive { header: BerHeader, end: usize },
    Terminator { start: usize },
}

/// Incremental framing of exactly one BER root. STACK is the maximum number
/// of simultaneously open constructed frames; the caller sets a runtime
/// ceiling no larger than STACK. A primitive root needs no stack slots.
/// Storage grows with `STACK`, not the runtime limit. Check
/// `core::mem::size_of::<Reader<STACK>>()` for your target and leave room
/// for callers and any compiler temporaries. This is not a stack high-water bound.
///
/// The reader does not retain borrowed chunks. Retain the original bytes if
/// you need them. Call [`Self::finish`] to check for truncation and accept
/// the document. Errors are terminal and cannot reset work or node counts.
pub struct Reader<const STACK: usize> {
    limits: BerLimits,
    stack: [Option<Open>; STACK],
    depth: usize,
    phase: Phase,
    position: usize,
    nodes: usize,
    work: usize,
    root: Option<BerFrame>,
    error: Option<BerError>,
}

impl<const STACK: usize> Reader<STACK> {
    /// Start a reader with fresh, explicit per-document ceilings.
    pub fn new(limits: BerLimits) -> Result<Self, BerError> {
        if limits.depth > STACK {
            return Err(BerError::StackTooSmall);
        }
        Ok(Self {
            limits,
            stack: [None; STACK],
            depth: 0,
            phase: Phase::Identifier,
            position: 0,
            nodes: 0,
            work: 0,
            root: None,
            error: None,
        })
    }

    /// Octets consumed so far, across all chunks.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Elements begun, including any partially received identifier. EOC is not a node.
    #[must_use]
    pub const fn nodes(&self) -> usize {
        self.nodes
    }

    /// Total charged work: bytes plus nodes.
    #[must_use]
    pub const fn work(&self) -> usize {
        self.work
    }

    /// Consume an entire successive chunk, ignoring individual events. Empty
    /// chunks are allowed. A successful feed does **not** imply a complete root.
    pub fn feed(&mut self, mut chunk: &[u8]) -> Result<(), BerError> {
        while self.next_event(&mut chunk)?.is_some() {}
        Ok(())
    }

    /// Consume through the next event, advancing the supplied slice. Loop until
    /// `Ok(None)` even for an empty slice: a definite end needs no more bytes.
    /// Then supply the next fragment, or call [`Self::finish`] at end of input.
    /// An error can consume a prefix. It is sticky, including at finish.
    /// Do not discard any unconsumed suffix or act on provisional events.
    pub fn next_event(&mut self, chunk: &mut &[u8]) -> Result<Option<BerEvent>, BerError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let result = self.advance(chunk);
        if let Err(error) = result {
            self.error = Some(error);
        }
        result
    }

    /// Signal the end of the stream and return the single complete root.
    /// As with any pull reader, this only covers bytes actually supplied and
    /// consumed. Use [`Self::feed`] or [`crate::decode_exact`] for whole slices.
    pub fn finish(mut self) -> Result<BerFrame, BerError> {
        self.feed(&[])?;
        self.root.ok_or(BerError::Incomplete)
    }

    fn top(&self) -> Result<Option<Open>, BerError> {
        let Some(slot) = self.depth.checked_sub(1) else {
            return Ok(None);
        };
        self.stack
            .get(slot)
            .copied()
            .flatten()
            .map(Some)
            .ok_or(BerError::Boundary)
    }

    // Check an entire declared payload before entering or skipping any of it.
    // Header bytes and terminators use the same check, one byte at a time.
    fn admit(&self, len: usize, boundary: Option<usize>) -> Result<usize, BerError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(BerError::Limit(BerLimit::Length))?;
        if boundary.is_some_and(|cap| end > cap) {
            return Err(BerError::Boundary);
        }
        if end > self.limits.input_bytes {
            return Err(BerError::Limit(BerLimit::InputBytes));
        }
        if self
            .work
            .checked_add(len)
            .is_none_or(|n| n > self.limits.work)
        {
            return Err(BerError::Limit(BerLimit::Work));
        }
        Ok(end)
    }

    fn consume(
        &mut self,
        chunk: &mut &[u8],
        len: usize,
        boundary: Option<usize>,
    ) -> Result<(), BerError> {
        let end = self.admit(len, boundary)?;
        let tail = chunk.get(len..).ok_or(BerError::Incomplete)?;
        self.work = self
            .work
            .checked_add(len)
            .ok_or(BerError::Limit(BerLimit::Work))?;
        self.position = end;
        *chunk = tail;
        Ok(())
    }

    fn begin(&mut self, state: Header) -> Result<(), BerError> {
        if state.constructed() && self.depth >= self.limits.depth {
            return Err(BerError::Limit(BerLimit::Depth));
        }
        if self.nodes >= self.limits.nodes {
            return Err(BerError::Limit(BerLimit::Nodes));
        }
        // Both the node and its first octet must fit before consuming either.
        if self
            .work
            .checked_add(2)
            .is_none_or(|n| n > self.limits.work)
        {
            return Err(BerError::Limit(BerLimit::Work));
        }
        self.nodes = self
            .nodes
            .checked_add(1)
            .ok_or(BerError::Limit(BerLimit::Nodes))?;
        self.work = self
            .work
            .checked_add(1)
            .ok_or(BerError::Limit(BerLimit::Work))?;
        self.phase = Phase::Header {
            start: self.position,
            state,
        };
        Ok(())
    }

    fn enter(
        &mut self,
        start: usize,
        tag: Tag,
        length: BerLength,
        boundary: Option<usize>,
    ) -> Result<Option<BerEvent>, BerError> {
        let header = BerHeader {
            tag,
            length,
            start,
            depth: self.depth,
            body: self.position,
        };
        let boundary = match length {
            BerLength::Definite(len) => {
                let end = self.admit(len, boundary)?;
                if !tag.constructed {
                    self.phase = Phase::Primitive { header, end };
                    return Ok(None);
                }
                Some(end)
            }
            BerLength::Indefinite => {
                // Even an empty indefinite value needs a complete terminator.
                self.admit(2, boundary)?;
                boundary
            }
        };
        let slot = self
            .stack
            .get_mut(self.depth)
            .ok_or(BerError::StackTooSmall)?;
        *slot = Some(Open { header, boundary });
        self.depth = self
            .depth
            .checked_add(1)
            .ok_or(BerError::Limit(BerLimit::Depth))?;
        self.phase = Phase::Identifier;
        Ok(Some(BerEvent::Start(header)))
    }

    fn complete(&mut self, header: BerHeader, contents_end: usize) -> BerEvent {
        let frame = BerFrame {
            header,
            contents_end,
            end: self.position,
        };
        self.phase = Phase::Identifier;
        if self.depth == 0 {
            self.root = Some(frame);
        }
        if header.tag.constructed {
            BerEvent::End(frame)
        } else {
            BerEvent::Primitive(frame)
        }
    }

    fn close(&mut self, contents_end: usize) -> Result<BerEvent, BerError> {
        self.depth = self.depth.checked_sub(1).ok_or(BerError::EndOfContents)?;
        let open = self
            .stack
            .get_mut(self.depth)
            .and_then(Option::take)
            .ok_or(BerError::Boundary)?;
        Ok(self.complete(open.header, contents_end))
    }

    fn advance(&mut self, chunk: &mut &[u8]) -> Result<Option<BerEvent>, BerError> {
        loop {
            if self.root.is_some() {
                return if chunk.is_empty() {
                    Ok(None)
                } else {
                    Err(BerError::TrailingData)
                };
            }
            let top = self.top()?;
            let boundary = top.and_then(|open| open.boundary);
            let indefinite = top.is_some_and(|open| open.header.length == BerLength::Indefinite);
            if let Phase::Primitive { header, end } = self.phase {
                // Do not scan primitive contents, even when they contain 00 00.
                let remaining = end.checked_sub(self.position).ok_or(BerError::Boundary)?;
                self.consume(chunk, remaining.min(chunk.len()), boundary)?;
                if self.position != end {
                    return Ok(None);
                }
                return Ok(Some(self.complete(header, end)));
            }
            if boundary == Some(self.position) {
                if indefinite || !matches!(self.phase, Phase::Identifier) {
                    return Err(BerError::Boundary);
                }
                return self.close(self.position).map(Some);
            }
            if chunk.is_empty() {
                return Ok(None);
            }
            self.admit(1, boundary)?;
            let byte = chunk.first().copied().ok_or(BerError::Incomplete)?;
            match self.phase {
                Phase::Identifier => {
                    if byte == 0 {
                        if !indefinite {
                            return Err(BerError::EndOfContents);
                        }
                        self.phase = Phase::Terminator {
                            start: self.position,
                        };
                    } else {
                        self.begin(Header::begin(byte)?)?;
                    }
                    self.consume(chunk, 1, boundary)?;
                }
                Phase::Terminator { start } => {
                    if byte != 0 {
                        return Err(BerError::EndOfContents);
                    }
                    self.consume(chunk, 1, boundary)?;
                    return self.close(start).map(Some);
                }
                Phase::Header { start, state } => {
                    self.consume(chunk, 1, boundary)?;
                    match state.extend(byte)? {
                        Step::More(state) => self.phase = Phase::Header { start, state },
                        Step::Done(tag, length) => {
                            if let Some(event) = self.enter(start, tag, length, boundary)? {
                                return Ok(Some(event));
                            }
                        }
                    }
                }
                Phase::Primitive { .. } => return Err(BerError::Boundary),
            }
        }
    }
}
