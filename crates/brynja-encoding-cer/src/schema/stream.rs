//! Bounded streaming for **public** values.
//!
//! Use [Schema::encoder] for a known payload length. Chunk boundaries do
//! not affect the encoding. Plain OCTET STRING and BIT STRING need no
//! retained payload; other types validate in caller storage before the
//! first sink call. For compound values that need reordering, prepare
//! once, then use [Document::write_to].
//!
//! Sink writes are provisional. An error, cancellation or panic cannot
//! undo accepted bytes: discard the entire message. Partial counts reflect
//! only acknowledged bytes. A failed or completed writer cannot be reused.
//!
//! ```
//! use brynja_encoding_cer::{BasicType, CerLimits, DecodeLimits, schema::Schema};
//! let limits = DecodeLimits {
//!     framing: CerLimits { input_bytes: 1011, nodes: 3, depth: 1, work: 1014 },
//!     value_bytes: 1001, work: 1001,
//! };
//! let mut out = Vec::new();
//! let mut sink = |bytes: &[u8]| { out.extend_from_slice(bytes); bytes.len() };
//! let mut writer = Schema::basic(BasicType::OctetString)
//!     .encoder(&mut sink, 1001, 0, limits, &mut [])?;
//! writer.feed(&[7; 500])?;
//! writer.feed(&[8; 501])?;
//! assert_eq!(writer.finish()?, 1011);
//! assert_eq!(&out[..6], &[0x24, 0x80, 4, 0x82, 3, 0xe8]);
//! assert!(out.ends_with(&[4, 1, 8, 0, 0]));
//! # Ok::<(), brynja_encoding_cer::stream::StreamError>(())
//! ```
use super::{Body, Document, Schema};
mod sequence;
use crate::{
    BasicType, BasicValue, DecodeError, DecodeLimits, EncodeError,
    writer::{
        LENGTH,
        scalar::{FULL, Layout},
    },
};
pub use sequence::SequenceWriter;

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

struct Output<'out> {
    sink: &'out mut dyn Sink,
    written: usize,
}

impl Output<'_> {
    fn send(&mut self, mut bytes: &[u8]) -> Result<(), EncodeError> {
        while !bytes.is_empty() {
            let prefix = bytes.get(..FULL).unwrap_or(bytes);
            let accepted = self.sink.write(prefix);
            if accepted == 0 || accepted > prefix.len() {
                return Err(EncodeError::Sink);
            }
            self.written = self.written.checked_add(accepted).ok_or(LENGTH)?;
            bytes = bytes.get(accepted..).ok_or(EncodeError::Sink)?;
        }
        Ok(())
    }

    fn error(&self, reason: impl Into<EncodeError>) -> StreamError {
        StreamError {
            written: self.written,
            reason: reason.into(),
        }
    }
}

fn send(wire: &[u8], sink: &mut dyn Sink) -> Result<usize, StreamError> {
    let mut out = Output { sink, written: 0 };
    out.send(wire).map_err(|e| out.error(e))?;
    Ok(out.written)
}

impl Document<'_, '_, '_> {
    /// Stream a complete, validated document in bounded slices. Use
    /// [Schema::prepare] to stage and order aggregated values first.
    /// No sorting, mutation, or extra copy of the message occurs here.
    pub fn write_to(&self, sink: &mut dyn Sink) -> Result<usize, StreamError> {
        send(self.encoded(), sink)
    }
}

impl BasicValue<'_> {
    /// Stream an already checked value, including any implicit tag.
    pub fn write_to(&self, sink: &mut dyn Sink) -> Result<usize, StreamError> {
        send(self.encoded(), sink)
    }
}

/// Known-length public scalar output. Use [Schema::encoder] to start.
/// Drops do not close unfinished values. No full-size wire buffer is required.
#[must_use = "finish the writer or discard the entire message"]
pub struct Encoder<'s, 'a> {
    out: Output<'a>,
    layout: Option<Layout>,
    schema: Schema<'s>,
    unused: u8,
    limits: DecodeLimits,
    retained: Option<&'a mut [u8]>,
    used: usize,
}

impl<'s> Schema<'s> {
    /// Start one public scalar (including implicit tags). Supply the logical
    /// payload length, excluding any BIT STRING count. Use zero unused bits
    /// except for BIT STRING.
    ///
    /// Plain OCTET STRING and BIT STRING write their header immediately
    /// and need no scratch. Other types, including named bits, retain the
    /// payload in `scratch`. [Encoder::finish] validates these values before
    /// writing even the header. Caller storage is not cleared.
    /// No framing stack is required; the depth ceiling still applies.
    pub fn encoder<'a>(
        self,
        sink: &'a mut dyn Sink,
        payload_len: usize,
        unused: u8,
        mut limits: DecodeLimits,
        scratch: &'a mut [u8],
    ) -> Result<Encoder<'s, 'a>, StreamError> {
        let mut out = Output { sink, written: 0 };
        let (kind, _) = self.scalar().ok_or_else(|| out.error(DecodeError::Tag))?;
        let tag = self.tag.ok_or_else(|| out.error(DecodeError::Tag))?;
        let layout =
            Layout::new(tag, kind, payload_len, unused, limits).map_err(|e| out.error(e))?;
        let retained = match self.body {
            Body::Basic(BasicType::BitString | BasicType::OctetString, _) => {
                limits.charge(payload_len).map_err(|e| out.error(e))?;
                None
            }
            _ => Some(
                scratch
                    .get_mut(..payload_len)
                    .ok_or_else(|| out.error(EncodeError::Workspace))?,
            ),
        };
        if retained.is_none() {
            layout
                .begin(&mut |b| out.send(b))
                .map_err(|e| out.error(e))?;
        }
        Ok(Encoder {
            out,
            layout: Some(layout),
            schema: self,
            unused,
            limits,
            retained,
            used: 0,
        })
    }
}

impl Encoder<'_, '_> {
    /// Number of octets acknowledged by the sink, including headers.
    #[must_use]
    pub const fn written(&self) -> usize {
        self.out.written
    }

    /// Append any number of payload octets. On error or unwind this
    /// writer retires, even after a short write.
    pub fn feed(&mut self, data: &[u8]) -> Result<(), StreamError> {
        // Remove the only active state before invoking any callback.
        let mut layout = self
            .layout
            .take()
            .ok_or_else(|| self.out.error(EncodeError::State))?;
        let end = self
            .used
            .checked_add(data.len())
            .ok_or_else(|| self.out.error(LENGTH))?;
        if let Some(retained) = self.retained.as_mut() {
            retained
                .get_mut(self.used..end)
                .ok_or_else(|| self.out.error(EncodeError::ContentsLength))?
                .copy_from_slice(data);
        } else {
            layout
                .feed(data, &mut |s| self.out.send(s))
                .map_err(|e| self.out.error(e))?;
        }
        self.used = end;
        self.layout = Some(layout);
        Ok(())
    }

    /// Complete validation and write any terminator. Only success commits
    /// the provisional output. A second call always fails.
    pub fn finish(&mut self) -> Result<usize, StreamError> {
        let mut layout = self
            .layout
            .take()
            .ok_or_else(|| self.out.error(EncodeError::State))?;
        if let Some(data) = self.retained.as_deref() {
            if self.used != data.len() {
                return Err(self.out.error(EncodeError::ContentsLength));
            }
            let (kind, profile) = self
                .schema
                .scalar()
                .ok_or_else(|| self.out.error(DecodeError::Tag))?;
            kind.validate(data, profile, &mut self.limits)
                .map_err(|e| self.out.error(e))?;
            self.schema
                .check_constraints(data, self.unused, &mut self.limits)
                .map_err(|e| self.out.error(e))?;
            layout
                .begin(&mut |s| self.out.send(s))
                .map_err(|e| self.out.error(e))?;
            layout
                .feed(data, &mut |s| self.out.send(s))
                .map_err(|e| self.out.error(e))?;
        }
        let total = layout.len();
        layout
            .finish(&mut |s| self.out.send(s))
            .map_err(|e| self.out.error(e))?;
        if self.out.written != total {
            return Err(self.out.error(LENGTH));
        }
        Ok(self.out.written)
    }
}
