//! Ordered aggregates can discharge each child before receiving the next.
use super::{
    Body, DecodeError as D, DecodeLimits, EncodeError as E, LENGTH, Output, Schema, Sink,
    StreamError,
};
use crate::{
    CerError, CerLimit,
    schema::{Child, Field, Slot, same_bytes},
    writer::{Prefix, check_size},
};

/// Incremental SEQUENCE, SEQUENCE OF or explicit wrapper. Each pushed
/// child must be one complete TLV. The caller can reuse its storage after
/// the push. Output is provisional until [Self::finish] succeeds.
#[must_use = "finish the sequence or discard the prefix"]
pub struct SequenceWriter<'s, 'a, const STACK: usize> {
    out: Output<'a>,
    schema: Schema<'s>,
    slots: &'a mut [Slot],
    scratch: &'a mut [u8],
    remaining: DecodeLimits,
    next: usize,
    live: bool,
}

impl<'s> Schema<'s> {
    /// Stream ordered children without retaining the parent. Slots and
    /// scratch only need to fit one member at a time. Framing and typed
    /// work budgets apply across all members. Reserve the closing marker
    /// before the first write. For SET, SET OF, dynamic tables and bound
    /// identifications, use [Schema::prepare] and [super::Document::write_to].
    pub fn sequence_writer<'a, const STACK: usize>(
        self,
        sink: &'a mut dyn Sink,
        mut limits: DecodeLimits,
        slots: &'a mut [Slot],
        scratch: &'a mut [u8],
    ) -> Result<SequenceWriter<'s, 'a, STACK>, StreamError> {
        let mut out = Output { sink, written: 0 };
        let prefix = self
            .reserve::<STACK>(&mut limits)
            .map_err(|e| out.error(e))?;
        out.send(prefix.bytes().map_err(|e| out.error(e))?)
            .map_err(|e| out.error(e))?;
        Ok(SequenceWriter {
            out,
            schema: self,
            slots,
            scratch,
            remaining: limits,
            next: 0,
            live: true,
        })
    }

    fn reserve<const STACK: usize>(self, limits: &mut DecodeLimits) -> Result<Prefix, E> {
        match self.body {
            Body::Fields(fields, false) => limits.charge(fields.len())?,
            Body::Of(_, _, _, false) | Body::Explicit(_) => (),
            _ => return Err(D::Schema.into()),
        }
        let (class, number) = self.tag.ok_or(D::Schema)?;
        let head = Prefix::new(class, number, true, 0)?;
        let n = head.bytes()?.len().checked_add(2).ok_or(LENGTH)?;
        let f = &mut limits.framing;
        if f.depth > STACK {
            return Err(CerError::StackTooSmall.into());
        }
        check_size(n, 1, *f)?;
        f.depth = f
            .depth
            .checked_sub(1)
            .ok_or(CerError::Limit(CerLimit::Depth))?;
        f.nodes = f.nodes.checked_sub(1).ok_or(LENGTH)?;
        f.input_bytes = f.input_bytes.checked_sub(n).ok_or(LENGTH)?;
        f.work = f
            .work
            .checked_sub(n)
            .and_then(|v| v.checked_sub(1))
            .ok_or(LENGTH)?;
        Ok(head)
    }
}

fn skipped(fields: &[Field<'_>], start: usize, end: usize) -> Result<(), E> {
    if fields
        .get(start..end)
        .ok_or(D::Membership)?
        .iter()
        .any(|f| f.required_field())
    {
        return Err(D::Membership.into());
    }
    Ok(())
}

impl<const STACK: usize> SequenceWriter<'_, '_, STACK> {
    /// Acknowledged public octets, including headers.
    #[must_use]
    pub const fn written(&self) -> usize {
        self.out.written
    }

    /// Check a child and any skipped fields before calling the sink.
    /// An exact DEFAULT advances the field position but writes nothing.
    /// Failure or unwind retires the writer.
    pub fn push(&mut self, child: Child<'_>) -> Result<(), StreamError> {
        if !core::mem::take(&mut self.live) {
            return Err(self.out.error(E::State));
        }
        self.member(child).map_err(|e| self.out.error(e))?;
        self.live = true;
        Ok(())
    }

    fn member(&mut self, child: Child<'_>) -> Result<(), E> {
        self.remaining.charge(1)?;
        let schema = match (self.schema.body, child.field) {
            (Body::Fields(fields, false), Some(index)) => {
                let field = fields.get(index).ok_or(D::Membership)?;
                skipped(fields, self.next, index)?;
                self.next = index.checked_add(1).ok_or(LENGTH)?;
                if let Some(default) = field.default_encoding() {
                    self.remaining
                        .charge(child.bytes.len().min(default.len()))?;
                    if same_bytes(default, child.bytes) {
                        return Ok(());
                    }
                }
                field.schema
            }
            (Body::Of(inner, _, max, false), None) if self.next < max => {
                self.next = self.next.checked_add(1).ok_or(LENGTH)?;
                *inner
            }
            (Body::Explicit(inner), None) if self.next == 0 => {
                self.next = 1;
                *inner
            }
            _ => return Err(D::Membership.into()),
        };
        schema.check_member::<STACK>(child.bytes, &mut self.remaining, self.slots, self.scratch)?;
        self.out.send(child.bytes)
    }

    /// Check remaining required fields or collection bounds, then emit the
    /// end-of-contents. A second call fails without contacting the sink.
    pub fn finish(&mut self) -> Result<usize, StreamError> {
        if !core::mem::take(&mut self.live) {
            return Err(self.out.error(E::State));
        }
        match self.schema.body {
            Body::Fields(fields, false) => {
                skipped(fields, self.next, fields.len()).map_err(|e| self.out.error(e))?
            }
            Body::Of(_, min, max, false) if (min..=max).contains(&self.next) => (),
            Body::Explicit(_) if self.next == 1 => (),
            _ => return Err(self.out.error(D::Membership)),
        }
        self.out.send(&[0, 0]).map_err(|e| self.out.error(e))?;
        Ok(self.out.written)
    }
}
