//! Partial headers hold decoded digits, never an input buffer. X.690 §8.1.2–3.
use crate::{BerError, BerLength, BerLimit, Tag, TagClass};
use brynja_encoding_asn1::{TagError, high_tag_digit, identifier_parts};

#[derive(Clone, Copy)]
pub(super) enum Header {
    High(Tag),
    Length(Tag),
    Long {
        tag: Tag,
        remaining: u8,
        value: usize,
    },
}

pub(super) enum Step {
    More(Header),
    Done(Tag, BerLength),
}

impl Header {
    // The caller handles the special 00 00 terminator separately.
    pub(super) fn begin(byte: u8) -> Result<Self, BerError> {
        let (class, constructed, low) = identifier_parts(byte);
        if class == TagClass::Universal && low == 0 {
            return Err(BerError::EndOfContents);
        }
        let mut tag = Tag {
            class,
            constructed,
            number: 0,
        };
        if low == 31 {
            Ok(Self::High(tag))
        } else {
            tag.number = u64::from(low);
            Ok(Self::Length(tag))
        }
    }

    pub(super) fn constructed(self) -> bool {
        match self {
            Self::High(tag) | Self::Length(tag) | Self::Long { tag, .. } => tag.constructed,
        }
    }

    pub(super) fn extend(self, byte: u8) -> Result<Step, BerError> {
        use Step::{Done, More};
        Ok(match self {
            Self::High(mut tag) => {
                tag.number = high_tag_digit(tag.number, byte).map_err(|error| match error {
                    TagError::NonMinimal => BerError::NonMinimalTag,
                    TagError::Overflow => BerError::Limit(BerLimit::TagNumber),
                })?;
                More(if byte & 0x80 == 0 {
                    Self::Length(tag)
                } else {
                    Self::High(tag)
                })
            }
            Self::Length(tag) => match byte {
                0..=127 => Done(tag, BerLength::Definite(usize::from(byte))),
                0x80 if tag.constructed => Done(tag, BerLength::Indefinite),
                0x80 => return Err(BerError::IndefinitePrimitive),
                0xff => return Err(BerError::ReservedLength),
                _ => More(Self::Long {
                    tag,
                    remaining: byte & 0x7f,
                    value: 0,
                }),
            },
            Self::Long {
                tag,
                remaining,
                value,
            } => {
                // All 126 length digits are legal, including leading zeroes.
                // Bound the represented number, not the width of its spelling.
                let value = value
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(usize::from(byte)))
                    .ok_or(BerError::Limit(BerLimit::Length))?;
                match remaining.checked_sub(1) {
                    Some(0) => Done(tag, BerLength::Definite(value)),
                    Some(remaining) => More(Self::Long {
                        tag,
                        remaining,
                        value,
                    }),
                    None => return Err(BerError::ReservedLength),
                }
            }
        })
    }
}
