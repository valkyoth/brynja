//! X.690 §§8.6–7, 8.23.3, 9.2, 11.2. No concatenation until
//! every fragment's tag, form, size and padding have been checked.
use super::{BasicType, DecodeLimits, Error};
use crate::{CerFrame, TagClass};

const FULL: usize = 1000;
// A nonfinal segment uses 03 or 04 followed by 82 03 e8.
const FULL_TLV: usize = 1004;

/// Count octets are part of the 1000-octet test, not the payload.
pub(super) fn split(kind: BasicType, contents: &[u8]) -> Result<(u8, &[u8]), Error> {
    if kind.fragment().is_some() && contents.len() > FULL {
        return Err(Error::Fragment);
    }
    if kind != BasicType::BitString {
        return Ok((0, contents));
    }
    let (&count, data) = contents.split_first().ok_or(Error::Contents)?;
    if count > 7
        || (count != 0
            && data
                .last()
                .is_none_or(|b| b.trailing_zeros() < u32::from(count)))
    {
        return Err(Error::Contents);
    }
    Ok((count, data))
}

pub(super) struct Segments {
    kind: BasicType,
    last: Option<CerFrame>,
    unused: u8,
    size: usize,
}

impl Segments {
    pub(super) fn new(kind: BasicType) -> Self {
        Self {
            kind,
            last: None,
            unused: 0,
            size: 0,
        }
    }

    pub(super) fn push(
        &mut self,
        frame: CerFrame,
        wire: &[u8],
        limits: &DecodeLimits,
    ) -> Result<(), Error> {
        let tag = frame.header().tag();
        if tag.class() != TagClass::Universal
            || Some(tag.number()) != self.kind.fragment()
            || self.unused != 0
            || self.last.is_some_and(|prev| prev.contents().len() != FULL)
        {
            return Err(Error::Fragment);
        }
        let bytes = wire.get(frame.contents()).ok_or(Error::Workspace)?;
        let (unused, data) = split(self.kind, bytes)?;
        if data.is_empty() {
            return Err(Error::Fragment);
        }
        self.size = self
            .size
            .checked_add(data.len())
            .filter(|&n| n <= limits.value_bytes)
            .ok_or(Error::ValueLimit)?;
        self.unused = unused;
        self.last = Some(frame);
        Ok(())
    }

    pub(super) fn join(
        self,
        outer: CerFrame,
        wire: &[u8],
        scratch: &mut [u8],
        start: usize,
        limits: &mut DecodeLimits,
    ) -> Result<(usize, u8), Error> {
        let last = self.last.ok_or(Error::Fragment)?;
        let count = usize::from(self.kind == BasicType::BitString);
        if self.size.checked_add(count).ok_or(Error::ValueLimit)? <= FULL {
            return Err(Error::Fragment);
        }
        let prefix = wire
            .get(outer.contents().start..last.encoded().start)
            .ok_or(Error::Fragment)?;
        let (chunks, rest) = prefix.as_chunks::<FULL_TLV>();
        if !rest.is_empty() || chunks.is_empty() {
            return Err(Error::Fragment);
        }
        let end = start.checked_add(self.size).ok_or(Error::Workspace)?;
        let mut dest = scratch.get_mut(start..end).ok_or(Error::Workspace)?;
        limits.charge(self.size)?;
        // For each verified full chunk skip its fixed header and, if
        // applicable, count octet. The last header can be shorter.
        for chunk in chunks {
            let payload = chunk
                .get(4..)
                .and_then(|b| b.get(count..))
                .ok_or(Error::Fragment)?;
            let (now, tail) = dest
                .split_at_mut_checked(payload.len())
                .ok_or(Error::Workspace)?;
            now.copy_from_slice(payload);
            dest = tail;
        }
        let tail = wire
            .get(last.contents())
            .and_then(|b| b.get(count..))
            .ok_or(Error::Fragment)?;
        if tail.len() != dest.len() {
            return Err(Error::Workspace);
        }
        dest.copy_from_slice(tail);
        Ok((end, self.unused))
    }
}
