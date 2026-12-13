//! A layout always borrows its original inputs. Recheck the staged aggregate
//! for semantic membership before releasing any public or guarded result.
use super::{DecodeError, DecodeLimits, Error, Input, LENGTH, LengthForm, Schema, Segment};
use crate::{
    BerError, BerFramePlan, BerLimits, TagClass,
    writer::{Prefix, check_size},
};

pub(in crate::schema) struct Plan<'a, const STACK: usize> {
    frame: Option<BerFramePlan<STACK>>,
    input: Input<'a>,
    limits: BerLimits,
    len: usize,
}

impl<'a, const STACK: usize> Plan<'a, STACK> {
    pub(in crate::schema) fn new(
        schema: Schema<'_>,
        input: Input<'a>,
        limits: DecodeLimits,
    ) -> Result<Self, Error> {
        let limits = limits.framing;
        if limits.depth > STACK {
            return Err(BerError::StackTooSmall.into());
        }
        let Some((class, number)) = schema.tag else {
            let Input::Selected(bytes) = input else {
                return Err(DecodeError::Tag.into());
            };
            check_size(bytes.len(), 1, limits)?;
            return Ok(Self {
                frame: None,
                input,
                limits,
                len: bytes.len(),
            });
        };
        let (constructed, form, size, nodes) = match input {
            Input::Primitive(bytes) if schema.scalar().is_some() => {
                (false, LengthForm::Definite, bytes.len(), 1)
            }
            Input::Children(form, items) if schema.scalar().is_none() => {
                let nodes = items.len().checked_add(1).ok_or(LENGTH)?;
                check_size(0, nodes, limits)?;
                let size = items.iter().try_fold(0usize, |n, child| {
                    n.checked_add(child.bytes.len()).ok_or(LENGTH)
                })?;
                (true, form, size, nodes)
            }
            Input::Segments(form, parts) => {
                let fragment = schema
                    .scalar()
                    .and_then(|(kind, _)| kind.fragment())
                    .ok_or(DecodeError::Tag)?;
                let nodes = parts.len().checked_add(1).ok_or(LENGTH)?;
                check_size(0, nodes, limits)?;
                let mut size = 0usize;
                for &part in parts {
                    let len = match part {
                        Segment::Encoded(bytes) => bytes.len(),
                        _ => {
                            let (tag, len) = part.header()?;
                            if tag != fragment {
                                return Err(DecodeError::Fragment.into());
                            }
                            let head = Prefix::new(
                                TagClass::Universal,
                                tag,
                                false,
                                len,
                                LengthForm::Definite,
                            )?;
                            head.bytes()?.len().checked_add(len).ok_or(LENGTH)?
                        }
                    };
                    size = size.checked_add(len).ok_or(LENGTH)?;
                }
                (true, form, size, nodes)
            }
            _ => return Err(DecodeError::Tag.into()),
        };
        let frame = BerFramePlan::measure(class, number, constructed, size, form, limits)?;
        let len = frame.encoded_len();
        check_size(len, nodes, limits)?;
        Ok(Self {
            frame: Some(frame),
            input,
            limits,
            len,
        })
    }

    pub(in crate::schema) const fn len(&self) -> usize {
        self.len
    }

    pub(in crate::schema) fn emit(
        self,
        mut put: impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if let Some(frame) = &self.frame {
            put(frame.prefix()?)?;
        }
        match self.input {
            Input::Selected(bytes) | Input::Primitive(bytes) => put(bytes)?,
            Input::Children(_, children) => {
                for child in children {
                    put(child.bytes)?;
                }
            }
            Input::Segments(_, parts) => {
                for &part in parts {
                    if let Segment::Encoded(bytes) = part {
                        // Fragments have no document slots. Check each supplied
                        // boundary here, then check the joined value as usual.
                        crate::decode_exact::<STACK>(bytes, self.limits)?;
                        put(bytes)?;
                    } else {
                        part.emit(&mut put)?;
                    }
                }
            }
        }
        if let Some(frame) = &self.frame {
            put(frame.suffix())?;
        }
        Ok(())
    }
}

impl Segment<'_> {
    fn header(self) -> Result<(u64, usize), Error> {
        match self {
            Self::Octets(data) => Ok((4, data.len())),
            Self::Bits { data, unused } => {
                if unused > 7 || (data.is_empty() && unused != 0) {
                    return Err(DecodeError::Contents.into());
                }
                Ok((3, data.len().checked_add(1).ok_or(LENGTH)?))
            }
            Self::Encoded(_) => Err(DecodeError::Fragment.into()),
        }
    }

    pub(crate) fn emit(
        self,
        put: &mut impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let (tag, len) = self.header()?;
        let prefix = Prefix::new(TagClass::Universal, tag, false, len, LengthForm::Definite)?;
        put(prefix.bytes()?)?;
        match self {
            Self::Octets(bytes) => put(bytes),
            Self::Bits { data, unused } => {
                put(&[unused])?;
                put(data)
            }
            Self::Encoded(_) => Err(DecodeError::Fragment.into()),
        }
    }
}
