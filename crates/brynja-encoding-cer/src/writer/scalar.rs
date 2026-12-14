//! One segmentation schedule for both complete values and arbitrary feeds.
use super::{CerError, CerLimit, DecodeError, EncodeError as Error, LENGTH, Prefix, check_size};
use crate::{BasicType, DecodeLimits, TagClass};

pub(crate) const FULL: usize = 1000;

pub(crate) fn padding(unused: u8, last: Option<u8>) -> Result<(), DecodeError> {
    if unused > 7 || (unused != 0 && last.is_none_or(|b| b.trailing_zeros() < u32::from(unused))) {
        return Err(DecodeError::Contents);
    }
    Ok(())
}

pub(crate) struct Layout {
    head: Prefix,
    segment: Option<u64>,
    count: Option<u8>,
    remaining: usize,
    sent: usize,
    len: usize,
}

impl Layout {
    pub(crate) fn new(
        tag: (TagClass, u64),
        kind: BasicType,
        data: usize,
        unused: u8,
        limits: DecodeLimits,
    ) -> Result<Self, Error> {
        if data > limits.value_bytes {
            return Err(DecodeError::ValueLimit.into());
        }
        let count = (kind == BasicType::BitString).then_some(unused);
        if count.is_none() && unused != 0 {
            return Err(DecodeError::Contents.into());
        }
        padding(unused, (data != 0).then_some(0))?;
        let extra = usize::from(count.is_some());
        let contents = data.checked_add(extra).ok_or(LENGTH)?;
        let segment = kind.fragment().filter(|_| contents > FULL);
        let head = Prefix::new(tag.0, tag.1, segment.is_some(), contents)?;
        let (body, nodes) = if let Some(number) = segment {
            if limits.framing.depth == 0 {
                return Err(CerError::Limit(CerLimit::Depth).into());
            }
            // Leave a nonempty final payload even for exact multiples.
            let step = FULL.checked_sub(extra).ok_or(LENGTH)?;
            let full = data
                .checked_sub(1)
                .and_then(|n| n.checked_div(step))
                .ok_or(LENGTH)?;
            let last = contents
                .checked_sub(full.checked_mul(step).ok_or(LENGTH)?)
                .ok_or(LENGTH)?;
            let last_head = Prefix::new(TagClass::Universal, number, false, last)?;
            let body = full
                .checked_mul(1004)
                .and_then(|n| n.checked_add(last_head.bytes().ok()?.len()))
                .and_then(|n| n.checked_add(last))
                .and_then(|n| n.checked_add(2))
                .ok_or(LENGTH)?;
            (body, full.checked_add(2).ok_or(LENGTH)?)
        } else {
            (contents, 1)
        };
        let len = head.bytes()?.len().checked_add(body).ok_or(LENGTH)?;
        check_size(len, nodes, limits.framing)?;
        Ok(Self {
            head,
            segment,
            count,
            remaining: data,
            sent: 0,
            len,
        })
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn begin(
        &self,
        put: &mut impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        put(self.head.bytes()?)?;
        if self.segment.is_none()
            && let Some(n) = self.count
        {
            put(&[n])?;
        }
        Ok(())
    }

    pub(crate) fn feed(
        &mut self,
        mut bytes: &[u8],
        put: &mut impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if bytes.len() > self.remaining {
            return Err(Error::ContentsLength);
        }
        if bytes.len() == self.remaining
            && !bytes.is_empty()
            && let Some(n) = self.count
        {
            padding(n, bytes.last().copied())?;
        }
        while !bytes.is_empty() {
            let room = if let Some(number) = self.segment {
                let extra = usize::from(self.count.is_some());
                let step = FULL.checked_sub(extra).ok_or(LENGTH)?;
                let used = self.sent.checked_rem(step).ok_or(LENGTH)?;
                if used == 0 {
                    let size = self.remaining.min(step).checked_add(extra).ok_or(LENGTH)?;
                    put(Prefix::new(TagClass::Universal, number, false, size)?.bytes()?)?;
                    if let Some(n) = self.count {
                        put(&[if self.remaining <= step { n } else { 0 }])?;
                    }
                }
                step.checked_sub(used).ok_or(LENGTH)?
            } else {
                self.remaining
            };
            let (now, rest) = bytes
                .split_at_checked(room.min(bytes.len()))
                .ok_or(LENGTH)?;
            put(now)?;
            self.remaining = self.remaining.checked_sub(now.len()).ok_or(LENGTH)?;
            self.sent = self.sent.checked_add(now.len()).ok_or(LENGTH)?;
            bytes = rest;
        }
        Ok(())
    }

    pub(crate) fn finish(
        self,
        put: &mut impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.remaining != 0 {
            return Err(Error::ContentsLength);
        }
        if self.segment.is_some() {
            put(&[0, 0])?;
        }
        Ok(())
    }
}
