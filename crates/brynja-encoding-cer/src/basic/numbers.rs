use super::{BasicType, BasicValue, Error};

/// BIT STRING payload and bit boundary. Only zero low padding is accepted.
#[derive(Clone, Copy)]
pub struct Bits<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) unused: u8,
}

impl<'a> Bits<'a> {
    /// Original data octets. The zero low [`Self::unused`] bits in the last octet are padding.
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
    /// Number of low-order padding bits in the last byte, from zero to seven.
    pub const fn unused(self) -> u8 {
        self.unused
    }
    /// Number of meaningful bits; a byte length may fit when a bit length does not.
    pub fn len_bits(self) -> Result<usize, Error> {
        let Some((_, full)) = self.bytes.split_last() else {
            return Ok(0);
        };
        // The last partial byte may fit even if rounding it up would not.
        let tail = 8usize
            .checked_sub(usize::from(self.unused))
            .ok_or(Error::Range)?;
        full.len()
            .checked_mul(8)
            .and_then(|n| n.checked_add(tail))
            .ok_or(Error::Range)
    }
    /// Zero-based bit, most significant first. Never returns a padding bit.
    pub fn get(self, index: usize) -> Option<bool> {
        let n = index / 8;
        let byte = *self.bytes.get(n)?;
        if n.checked_add(1)? == self.bytes.len()
            && index % 8 >= 8usize.checked_sub(usize::from(self.unused))?
        {
            return None;
        }
        Some(byte & (0x80 >> (index % 8)) != 0)
    }
}

/// Numeric OID projection. Does not limit the validated wire representation.
/// An arc wider than u64 returns a range error and terminates the iterator.
pub struct OidArcs<'a> {
    rest: &'a [u8],
    packed: bool,
    second: Option<Result<u64, Error>>,
}

impl Iterator for OidArcs<'_> {
    type Item = Result<u64, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(result) = self.second.take() {
            return Some(result);
        }
        if self.rest.is_empty() {
            return None;
        }
        // The combined first pair can require 65 bits even if the second
        // arc fits u64. Separate the root before narrowing the second arc.
        let mut n = 0u128;
        for (i, &byte) in self.rest.iter().enumerate() {
            n = n
                .saturating_mul(128)
                .saturating_add(u128::from(byte & 0x7f));
            if byte & 0x80 != 0 {
                continue;
            }
            self.rest = self.rest.get(i.checked_add(1)?..)?;
            let root = self.packed.then(|| (n / 40).min(2));
            self.packed = false;
            if let Some(first) = root {
                n = n.checked_sub(first.checked_mul(40)?)?;
            }
            let arc = u64::try_from(n).map_err(|_| Error::Range);
            if arc.is_err() {
                self.rest = &[];
            }
            if let Some(first) = root {
                self.second = Some(arc);
                return Some(u64::try_from(first).map_err(|_| Error::Range));
            }
            return Some(arc);
        }
        self.rest = &[];
        Some(Err(Error::Contents))
    }
}

impl core::iter::FusedIterator for OidArcs<'_> {}

impl<'a> BasicValue<'a> {
    /// Project the original BIT STRING, or None for other types.
    pub fn bits(self) -> Option<Bits<'a>> {
        (self.kind == BasicType::BitString).then_some(Bits {
            bytes: self.payload,
            unused: self.unused,
        })
    }
    /// Iterate absolute or relative OID arcs. Only absolute OIDs have a packed first pair.
    pub fn arcs(self) -> Option<OidArcs<'a>> {
        matches!(
            self.kind,
            BasicType::ObjectIdentifier | BasicType::RelativeOid
        )
        .then_some(OidArcs {
            rest: self.payload,
            packed: self.kind == BasicType::ObjectIdentifier,
            second: None,
        })
    }
    /// Narrow INTEGER or ENUMERATED with sign extension. Contents of any width
    /// are available via [`Self::payload`], independently of this conversion.
    pub fn integer(self) -> Result<i128, Error> {
        if !matches!(self.kind, BasicType::Integer | BasicType::Enumerated) {
            return Err(Error::Tag);
        }
        let sign = self.payload.first().ok_or(Error::Contents)? & 0x80;
        let mut bytes = [if sign == 0 { 0 } else { 0xff }; 16];
        let start = bytes
            .len()
            .checked_sub(self.payload.len())
            .ok_or(Error::Range)?;
        bytes
            .get_mut(start..)
            .ok_or(Error::Range)?
            .copy_from_slice(self.payload);
        Ok(i128::from_be_bytes(bytes))
    }
}
