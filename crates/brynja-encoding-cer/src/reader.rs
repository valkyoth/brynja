//! No definite parent boundaries or unbounded recursion: every constructed
//! value ends at its own EOC. Primitive bodies are skipped by length.
use crate::{
    CerError as Error, CerEvent, CerFrame, CerHeader, CerLimit as Limit, CerLimits, Tag, TagClass,
};
use brynja_encoding_asn1::{TagError, high_tag_digit, identifier_parts};

#[derive(Clone, Copy)]
enum State {
    Identifier,
    High(Tag),
    Length(Tag),
    Long(Tag, u8, usize),
    Data(CerHeader, usize),
    Eoc,
}

/// Incremental framing of exactly one CER object. No input is stored.
/// Events are provisional and **not** schema or contents validation.
/// Every failure is terminal. Use [crate::schema::Schema::decoder] when
/// reading a specific type from chunks.
/// The inline header array is sized by `STACK`, not the runtime depth.
/// Check `core::mem::size_of::<Reader<8>>()` for a framing-only reader or
/// [crate::schema::Schema::traversal_storage] for a typed decoder.
pub struct Reader<const STACK: usize> {
    limits: CerLimits,
    pos: usize,
    nodes: usize,
    work: usize,
    start: usize,
    depth: usize,
    open: [Option<CerHeader>; STACK],
    state: State,
    root: Option<CerFrame>,
    error: Option<Error>,
}

impl<const STACK: usize> Reader<STACK> {
    /// Set all limits once. STACK bounds the number of open constructed values.
    pub fn new(limits: CerLimits) -> Result<Self, Error> {
        if limits.depth > STACK {
            return Err(Error::StackTooSmall);
        }
        Ok(Self {
            limits,
            pos: 0,
            nodes: 0,
            work: 0,
            start: 0,
            depth: 0,
            open: [None; STACK],
            state: State::Identifier,
            root: None,
            error: None,
        })
    }

    /// Absolute number of octets consumed.
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Number of elements begun, excluding terminators.
    pub const fn nodes(&self) -> usize {
        self.nodes
    }

    /// Work spent on framing so far.
    pub const fn work(&self) -> usize {
        self.work
    }

    /// Consume an entire chunk, discarding provisional events.
    pub fn feed(&mut self, mut chunk: &[u8]) -> Result<(), Error> {
        while self.next_event(&mut chunk)?.is_some() {}
        Ok(())
    }

    /// Consume through the next event, or return None if the chunk is
    /// exhausted. A subsequent chunk continues the same state and budgets.
    pub fn next_event(&mut self, chunk: &mut &[u8]) -> Result<Option<CerEvent>, Error> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let result = self.advance(chunk);
        if let Err(e) = result {
            self.error = Some(e);
        }
        result
    }

    /// Declare the end of the stream and obtain the complete root frame.
    pub fn finish(self) -> Result<CerFrame, Error> {
        if let Some(e) = self.error {
            return Err(e);
        }
        self.root.ok_or(Error::Incomplete)
    }

    fn reserve(&self, n: usize) -> Result<(usize, usize), Error> {
        let pos = self.pos.checked_add(n).ok_or(Error::Limit(Limit::Length))?;
        if pos > self.limits.input_bytes {
            return Err(Error::Limit(Limit::InputBytes));
        }
        let work = self
            .work
            .checked_add(n)
            .filter(|&w| w <= self.limits.work)
            .ok_or(Error::Limit(Limit::Work))?;
        Ok((pos, work))
    }

    fn begin(&mut self, byte: u8) -> Result<(), Error> {
        self.start = self.pos.checked_sub(1).ok_or(Error::Limit(Limit::Length))?;
        let (class, constructed, low) = identifier_parts(byte);
        if class == TagClass::Universal && low == 0 {
            if byte != 0 || self.depth == 0 {
                return Err(Error::EndOfContents);
            }
            self.state = State::Eoc;
            return Ok(());
        }
        if constructed && self.depth >= self.limits.depth {
            return Err(Error::Limit(Limit::Depth));
        }
        self.nodes = self
            .nodes
            .checked_add(1)
            .filter(|&n| n <= self.limits.nodes)
            .ok_or(Error::Limit(Limit::Nodes))?;
        self.work = self
            .work
            .checked_add(1)
            .filter(|&w| w <= self.limits.work)
            .ok_or(Error::Limit(Limit::Work))?;
        let tag = Tag {
            class,
            constructed,
            number: if low == 31 { 0 } else { u64::from(low) },
        };
        self.state = if low == 31 {
            State::High(tag)
        } else {
            State::Length(tag)
        };
        Ok(())
    }

    fn finish_frame(&mut self, header: CerHeader, contents_end: usize) -> CerEvent {
        let frame = CerFrame {
            header,
            contents_end,
            end: self.pos,
        };
        self.state = State::Identifier;
        if self.depth == 0 {
            self.root = Some(frame);
        }
        if header.tag.constructed {
            CerEvent::End(frame)
        } else {
            CerEvent::Primitive(frame)
        }
    }

    fn enter(&mut self, tag: Tag, length: Option<usize>) -> Result<Option<CerEvent>, Error> {
        let header = CerHeader {
            tag,
            length,
            depth: self.depth,
            start: self.start,
            body: self.pos,
        };
        match length {
            None => {
                *self.open.get_mut(self.depth).ok_or(Error::StackTooSmall)? = Some(header);
                self.depth = self
                    .depth
                    .checked_add(1)
                    .ok_or(Error::Limit(Limit::Depth))?;
                self.state = State::Identifier;
                Ok(Some(CerEvent::Start(header)))
            }
            Some(0) => Ok(Some(self.finish_frame(header, self.pos))),
            Some(n) => {
                // Refuse an impossible declared length before awaiting more chunks.
                let (end, _) = self.reserve(n)?;
                self.state = State::Data(header, end);
                Ok(None)
            }
        }
    }

    fn length(&mut self, tag: Tag, byte: u8) -> Result<Option<CerEvent>, Error> {
        match byte {
            0xff => Err(Error::ReservedLength),
            0x80 if tag.constructed => self.enter(tag, None),
            0x80 => Err(Error::IndefinitePrimitive),
            _ if tag.constructed => Err(Error::DefiniteConstructed),
            0..=127 => self.enter(tag, Some(usize::from(byte))),
            _ => {
                let digits = byte & 0x7f;
                if usize::from(digits) > core::mem::size_of::<usize>() {
                    return Err(Error::Limit(Limit::Length));
                }
                self.state = State::Long(tag, digits, 0);
                Ok(None)
            }
        }
    }

    fn advance(&mut self, chunk: &mut &[u8]) -> Result<Option<CerEvent>, Error> {
        while let Some((&byte, rest)) = chunk.split_first() {
            if self.root.is_some() {
                return Err(Error::TrailingData);
            }
            if let State::Data(header, end) = self.state {
                let take = end
                    .checked_sub(self.pos)
                    .ok_or(Error::Limit(Limit::Length))?
                    .min(chunk.len());
                (self.pos, self.work) = self.reserve(take)?;
                *chunk = chunk.get(take..).ok_or(Error::Incomplete)?;
                if self.pos == end {
                    return Ok(Some(self.finish_frame(header, end)));
                }
                continue;
            }
            (self.pos, self.work) = self.reserve(1)?;
            *chunk = rest;
            match self.state {
                State::Identifier => self.begin(byte)?,
                State::High(mut tag) => {
                    tag.number = high_tag_digit(tag.number, byte).map_err(|e| match e {
                        TagError::Overflow => Error::Limit(Limit::TagNumber),
                        _ => Error::NonMinimalTag,
                    })?;
                    self.state = if byte & 0x80 == 0 {
                        State::Length(tag)
                    } else {
                        State::High(tag)
                    };
                }
                State::Length(tag) => {
                    if let Some(event) = self.length(tag, byte)? {
                        return Ok(Some(event));
                    }
                }
                State::Long(tag, digits, value) => {
                    if value == 0 && byte == 0 {
                        return Err(Error::NonMinimalLength);
                    }
                    let n = value
                        .checked_mul(256)
                        .and_then(|v| v.checked_add(usize::from(byte)))
                        .ok_or(Error::Limit(Limit::Length))?;
                    if digits == 1 {
                        if n < 128 {
                            return Err(Error::NonMinimalLength);
                        }
                        self.enter(tag, Some(n))?;
                    } else {
                        self.state = State::Long(
                            tag,
                            digits.checked_sub(1).ok_or(Error::ReservedLength)?,
                            n,
                        );
                    }
                }
                State::Eoc => {
                    if byte != 0 {
                        return Err(Error::EndOfContents);
                    }
                    self.depth = self.depth.checked_sub(1).ok_or(Error::EndOfContents)?;
                    let header = self
                        .open
                        .get_mut(self.depth)
                        .and_then(Option::take)
                        .ok_or(Error::EndOfContents)?;
                    return Ok(Some(self.finish_frame(header, self.start)));
                }
                State::Data(..) => return Err(Error::Incomplete),
            }
        }
        Ok(None)
    }
}
