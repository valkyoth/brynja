//! Fragment state belongs to the outermost logical string only.
use super::{BasicType, DecodeLimits, Error};
use crate::{BerEvent, TagClass};

pub(super) fn split(kind: BasicType, bytes: &[u8]) -> Result<(u8, &[u8]), Error> {
    if kind != BasicType::BitString {
        return Ok((0, bytes));
    }
    let (&unused, payload) = bytes.split_first().ok_or(Error::Contents)?;
    if unused > 7 || (unused != 0 && payload.is_empty()) {
        return Err(Error::Contents);
    }
    // X.690 §8.6 does not impose DER's zero-padding rule.
    Ok((unused, payload))
}

pub(super) struct Segments {
    pub(super) depth: usize,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) unused: u8,
    kind: BasicType,
}

impl Segments {
    pub(super) fn new(kind: BasicType, depth: usize, start: usize) -> Self {
        Self {
            depth,
            start,
            end: start,
            unused: 0,
            kind,
        }
    }

    pub(super) fn push(
        &mut self,
        event: BerEvent,
        wire: &[u8],
        scratch: &mut [u8],
        limits: &mut DecodeLimits,
    ) -> Result<(), Error> {
        let tag = match event {
            BerEvent::Start(header) => header.tag(),
            BerEvent::Primitive(frame) => frame.header().tag(),
            BerEvent::End(_) => return Ok(()),
        };
        // Any following segment, even an empty constructed one at an
        // ancestor level, makes a partially filled earlier byte illegal.
        if self.unused != 0
            || tag.class() != TagClass::Universal
            || Some(tag.number()) != self.kind.fragment()
        {
            return Err(Error::Fragment);
        }
        if let BerEvent::Primitive(frame) = event {
            let bytes = wire.get(frame.contents()).ok_or(Error::Fragment)?;
            let (unused, data) = split(self.kind, bytes)?;
            let next = self.end.checked_add(data.len()).ok_or(Error::ValueLimit)?;
            if next
                .checked_sub(self.start)
                .is_none_or(|n| n > limits.value_bytes)
            {
                return Err(Error::ValueLimit);
            }
            limits.charge(data.len())?;
            scratch
                .get_mut(self.end..next)
                .ok_or(Error::Workspace)?
                .copy_from_slice(data);
            self.end = next;
            self.unused = unused;
        }
        Ok(())
    }
}
