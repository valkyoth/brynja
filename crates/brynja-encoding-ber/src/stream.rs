//! Incremental BER output for **public data**.
//!
//! [`StreamWriter::new`] checks framing without retaining the document. Use
//! [`Schema::encoder`] to check the selected type and schema as well. The
//! latter retains the wire in caller storage for the same reasons as the
//! incremental decoder. Both support unknown-length constructed elements.
//!
//! Output is provisional until [`StreamWriter::finish`]. An error, drop or
//! unwind cannot retract bytes sent to a sink. Discard the entire message
//! on any failure, including when a prefix happens to be a valid frame.
//! Start a new message with a new writer. No sink callback receives a
//! secret owner; use the separate guarded API for secret-bearing output.
//!
//! ```
//! use brynja_encoding_ber::{BerLength, BerLimits, TagClass, schema::Segment};
//! use brynja_encoding_ber::stream::StreamWriter;
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let limits = BerLimits { input_bytes: 64, nodes: 8, depth: 2, work: 72 };
//! let mut out = Vec::new();
//! let mut sink = |bytes: &[u8]| { out.extend_from_slice(bytes); bytes.len() };
//! let mut writer = StreamWriter::<2>::new(&mut sink, limits)?;
//! writer.begin(TagClass::Universal, 4, BerLength::Indefinite)?;
//! for part in [b"ab".as_slice(), b"c"] {
//!     writer.chunk(Segment::Octets(part))?;
//! }
//! writer.end()?;
//! assert_eq!(writer.finish()?, 11);
//! assert_eq!(out, b"\x24\x80\x04\x02ab\x04\x01c\0\0");
//! # Ok(()) }
//! # example().unwrap();
//! ```
use crate::{
    BerError, BerLength, BerLimits, DecodeLimits, EncodeError, LengthForm, Reader, TagClass,
    schema::{Decoder, Schema, Segment, Slot},
    writer::{LENGTH, Prefix},
};

/// Public destination. Accept a prefix of each nonempty slice and return
/// its length. Short writes are retried with the remaining suffix. Return
/// zero to signal failure. Keep any application-specific error in the sink.
/// The writer cannot detect a sink that lies about the accepted count.
pub trait Sink {
    /// Return the number of octets accepted from the beginning of `bytes`.
    fn write(&mut self, bytes: &[u8]) -> usize;
}

impl<F: FnMut(&[u8]) -> usize> Sink for F {
    fn write(&mut self, bytes: &[u8]) -> usize {
        self(bytes)
    }
}

/// A terminal public stream failure. A nonzero count means partial output;
/// it never certifies that a document was completed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamError {
    /// Number of octets acknowledged by successful sink calls.
    pub written: usize,
    /// Why the operation stopped.
    pub reason: EncodeError,
}

impl core::fmt::Display for StreamError {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            out,
            "{} after {} acknowledged bytes",
            self.reason, self.written
        )
    }
}

impl core::error::Error for StreamError {}

// Only the built-in framing or typed reader can decide whether to commit.
// Neither codec can be replaced through a caller-supplied implementation.
mod validation {
    use super::{Decoder, EncodeError, Reader};

    pub trait Check {
        fn feed(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
        fn complete(self) -> Result<(), EncodeError>;
    }

    impl<const STACK: usize> Check for Reader<STACK> {
        fn feed(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
            Ok(Reader::feed(self, bytes)?)
        }
        fn complete(self) -> Result<(), EncodeError> {
            self.finish()?;
            Ok(())
        }
    }

    impl<const STACK: usize> Check for Decoder<'_, '_, '_, STACK> {
        fn feed(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
            Ok(Decoder::feed(self, bytes)?)
        }
        fn complete(self) -> Result<(), EncodeError> {
            self.finish()?;
            Ok(())
        }
    }
}

/// A single public message. The framing route uses O(STACK) storage, not
/// O(message bytes). `STACK` must cover the requested maximum depth.
/// A typed writer additionally uses the decoder's caller-supplied buffers.
/// Closing a definite value is explicit, even at length zero.
#[must_use = "finish the entire stream or discard any output"]
pub struct StreamWriter<'out, const STACK: usize, V = Reader<STACK>> {
    sink: &'out mut dyn Sink,
    check: Option<V>,
    limits: BerLimits,
    written: usize,
    depth: usize,
    // Absolute ends only for definite constructs; None means EOC required.
    ends: [Option<usize>; STACK],
    primitive_end: Option<usize>,
    live: bool,
}

impl<'out, const STACK: usize> StreamWriter<'out, STACK> {
    /// Start a framing-only writer. Identifier class and number do not
    /// imply any type checks. No full-message scratch is needed.
    pub fn new(sink: &'out mut dyn Sink, limits: BerLimits) -> Result<Self, EncodeError> {
        Ok(Self::start(sink, limits, Reader::new(limits)?))
    }
}

/// Public typed stream. See [`Schema::encoder`] for construction.
pub type Encoder<'out, 's, 'a, 'w, const STACK: usize> =
    StreamWriter<'out, STACK, Decoder<'s, 'a, 'w, STACK>>;

impl<'s> Schema<'s> {
    /// Check one public output stream under this schema, using the same
    /// storage and limits as [`Self::decoder`]. The retained wire, slots and
    /// scratch are provisional, not cleared and may change on error. Only
    /// a successful [`StreamWriter::finish`] authorizes use of the output.
    pub fn encoder<'out, 'a, 'w, const STACK: usize>(
        self,
        sink: &'out mut dyn Sink,
        limits: DecodeLimits,
        slots: &'w mut [Slot],
        scratch: &'a mut [u8],
        retained: &'a mut [u8],
    ) -> Result<Encoder<'out, 's, 'a, 'w, STACK>, EncodeError> {
        let validator = self.decoder(limits, slots, scratch, retained)?;
        Ok(StreamWriter::start(sink, limits.framing, validator))
    }
}

impl<'out, const STACK: usize, V: validation::Check> StreamWriter<'out, STACK, V> {
    fn start(sink: &'out mut dyn Sink, limits: BerLimits, validator: V) -> Self {
        Self {
            sink,
            check: Some(validator),
            limits,
            written: 0,
            depth: 0,
            ends: [None; STACK],
            primitive_end: None,
            live: true,
        }
    }

    /// Acknowledged public output only. No completeness guarantee.
    pub const fn written(&self) -> usize {
        self.written
    }

    fn failure(&self, reason: EncodeError) -> StreamError {
        StreamError {
            written: self.written,
            reason,
        }
    }

    // Retire before touching validation or calling the sink. Recoverable
    // unwinding therefore cannot leave a partially advanced writer usable.
    fn operation(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<(), EncodeError>,
    ) -> Result<(), StreamError> {
        if !self.live {
            return Err(self.failure(EncodeError::State));
        }
        self.live = false;
        f(self).map_err(|error| self.failure(error))?;
        self.live = true;
        Ok(())
    }

    fn send(&mut self, mut bytes: &[u8]) -> Result<(), EncodeError> {
        self.check.as_mut().ok_or(EncodeError::State)?.feed(bytes)?;
        while !bytes.is_empty() {
            let count = self.sink.write(bytes);
            if count == 0 {
                return Err(EncodeError::Sink);
            }
            bytes = bytes.get(count..).ok_or(EncodeError::Sink)?;
            self.written = self.written.checked_add(count).ok_or(LENGTH)?;
        }
        Ok(())
    }

    fn before_element(&self) -> Result<(), EncodeError> {
        if self.primitive_end.is_some() {
            return Err(EncodeError::State);
        }
        // The validator closes a definite parent automatically. Do not
        // silently write a sibling until the caller closes it as well.
        if let Some(i) = self.depth.checked_sub(1) {
            if self
                .ends
                .get(i)
                .ok_or(EncodeError::State)?
                .is_some_and(|end| self.written >= end)
            {
                return Err(BerError::Boundary.into());
            }
        } else if self.written != 0 {
            return Err(BerError::TrailingData.into());
        }
        Ok(())
    }

    /// Begin a constructed value. The definite length counts encoded children,
    /// including their terminators. An indefinite value closes with 00 00.
    pub fn begin(
        &mut self,
        class: TagClass,
        number: u64,
        length: BerLength,
    ) -> Result<(), StreamError> {
        self.operation(|writer| {
            writer.before_element()?;
            let (n, form) = match length {
                BerLength::Definite(n) => (n, LengthForm::Definite),
                BerLength::Indefinite => (0, LengthForm::Indefinite),
            };
            let header = Prefix::new(class, number, true, n, form)?;
            writer.send(header.bytes()?)?;
            let end = match length {
                BerLength::Definite(n) => Some(writer.written.checked_add(n).ok_or(LENGTH)?),
                BerLength::Indefinite => None,
            };
            *writer
                .ends
                .get_mut(writer.depth)
                .ok_or(EncodeError::State)? = end;
            writer.depth = writer.depth.checked_add(1).ok_or(LENGTH)?;
            Ok(())
        })
    }

    fn open_primitive(
        &mut self,
        class: TagClass,
        number: u64,
        len: usize,
    ) -> Result<(), EncodeError> {
        self.before_element()?;
        let header = Prefix::new(class, number, false, len, LengthForm::Definite)?;
        self.send(header.bytes()?)?;
        self.primitive_end = Some(self.written.checked_add(len).ok_or(LENGTH)?);
        Ok(())
    }

    /// Begin a known-length primitive. Follow with zero or more
    /// [`Self::data`] calls and one [`Self::end`].
    pub fn begin_primitive(
        &mut self,
        class: TagClass,
        number: u64,
        len: usize,
    ) -> Result<(), StreamError> {
        self.operation(|writer| writer.open_primitive(class, number, len))
    }

    /// Emit part of the current primitive, without any fragment header.
    pub fn data(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        self.operation(|writer| {
            let end = writer.primitive_end.ok_or(EncodeError::State)?;
            if writer
                .written
                .checked_add(bytes.len())
                .is_none_or(|n| n > end)
            {
                return Err(EncodeError::ContentsLength);
            }
            writer.send(bytes)
        })
    }

    /// Emit a complete primitive, with the shortest definite length.
    pub fn primitive(
        &mut self,
        class: TagClass,
        number: u64,
        bytes: &[u8],
    ) -> Result<(), StreamError> {
        self.operation(|writer| {
            writer.open_primitive(class, number, bytes.len())?;
            writer.send(bytes)?;
            writer.close()
        })
    }

    fn complete_child(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        crate::decode_exact::<STACK>(bytes, self.limits)?;
        self.send(bytes)
    }

    /// Emit one complete public TLV. The frame must be self-contained;
    /// its own lengths and nested end markers are preserved.
    pub fn element(&mut self, encoded: &[u8]) -> Result<(), StreamError> {
        self.operation(|writer| {
            writer.before_element()?;
            writer.complete_child(encoded)
        })
    }

    /// Emit one string component inside a constructed value. Octets use
    /// universal tag 4, bits use tag 3. Use a typed encoder to enforce
    /// the relationship to the enclosing string and its aggregate contents.
    pub fn chunk(&mut self, part: Segment<'_>) -> Result<(), StreamError> {
        self.operation(|writer| {
            writer.before_element()?;
            if writer.depth == 0 {
                return Err(EncodeError::State);
            }
            match part {
                Segment::Encoded(bytes) => writer.complete_child(bytes),
                _ => part.emit(&mut |bytes| writer.send(bytes)),
            }
        })
    }

    fn close(&mut self) -> Result<(), EncodeError> {
        let end = if let Some(end) = self.primitive_end.take() {
            Some(end)
        } else {
            self.depth = self.depth.checked_sub(1).ok_or(EncodeError::State)?;
            *self.ends.get(self.depth).ok_or(EncodeError::State)?
        };
        match end {
            Some(end) if end != self.written => Err(EncodeError::ContentsLength),
            Some(_) => Ok(()),
            None => self.send(&[0, 0]),
        }
    }

    /// Close the current primitive or constructed value. Never pads an
    /// incomplete body or silently closes ancestors.
    pub fn end(&mut self) -> Result<(), StreamError> {
        self.operation(Self::close)
    }

    /// Signal end of message exactly once and return the committed size.
    /// No implicit close. Even on success subsequent calls fail.
    pub fn finish(&mut self) -> Result<usize, StreamError> {
        if !self.live {
            return Err(self.failure(EncodeError::State));
        }
        self.live = false;
        if self.depth != 0 || self.primitive_end.is_some() {
            return Err(self.failure(BerError::Incomplete.into()));
        }
        self.check
            .take()
            .ok_or_else(|| self.failure(EncodeError::State))?
            .complete()
            .map_err(|error| self.failure(error))?;
        Ok(self.written)
    }
}
