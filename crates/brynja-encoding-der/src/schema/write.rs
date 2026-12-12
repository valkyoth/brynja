use super::{Body, Document, Error, Limits, Schema, Slot, key};
use crate::{DerEvent, DerFramePlan, Reader, Tag};

/// One complete child TLV. The writer validates its field and type before
/// releasing any output. The array of children is mutable sorting workspace.
#[derive(Clone, Copy)]
pub struct Child<'a> {
    index: usize,
    bytes: &'a [u8],
    tag: Option<Tag>,
    omit: bool,
}
impl<'a> Child<'a> {
    /// Component by declaration index in a SEQUENCE or SET.
    pub const fn field(index: usize, encoded: &'a [u8]) -> Self {
        Self {
            index,
            bytes: encoded,
            tag: None,
            omit: false,
        }
    }
    /// Item in SEQUENCE OF, SET OF or the single child of an explicit tag.
    pub const fn item(encoded: &'a [u8]) -> Self {
        Self::field(0, encoded)
    }
    fn inspect<const STACK: usize>(&mut self, limits: &mut Limits) -> Result<Tag, Error> {
        self.omit = false;
        limits.charge(self.bytes.len())?;
        let mut reader = Reader::<STACK>::new(self.bytes, limits.der)?;
        let Some(DerEvent::Primitive(item) | DerEvent::ConstructedStart(item)) =
            reader.next_event()?
        else {
            return Err(Error::Membership);
        };
        if item.encoded().len() != self.bytes.len() {
            return Err(Error::Membership);
        }
        self.tag = Some(item.tag());
        Ok(item.tag())
    }
}

/// Public, bottom-up inputs. Raw primitive contents are checked by the
/// selected codec. Constructed components are complete DER child encodings.
pub enum Input<'a, 'b> {
    /// Contents only, without the identifier and length.
    Primitive(&'a [u8]),
    /// Mutable descriptor scratch. May be reordered even on failure.
    Children(&'b mut [Child<'a>]),
    /// Complete encoding of a declared alternative of an untagged CHOICE.
    Choice(&'a [u8]),
}

impl<'s> Schema<'s> {
    /// Stage a canonical value and validate it with the same reader as
    /// received input. Staging and index slots are public scratch and may
    /// change on error. Use [Document::write_exact] for the final commit.
    pub fn prepare<'a, 'w, const STACK: usize>(
        self,
        input: Input<'_, '_>,
        mut limits: Limits,
        stage: &'a mut [u8],
        slots: &'w mut [Slot<'a>],
    ) -> Result<Document<'s, 'a, 'w>, Error> {
        let stage_len = stage.len();
        let mut tail = &mut *stage;
        let len = self.emit::<STACK>(input, &mut limits, stage_len, |bytes| {
            append(&mut tail, bytes)
        })?;
        if stage_len.checked_sub(tail.len()) != Some(len) {
            return Err(Error::Workspace);
        }
        self.decode_exact::<STACK>(stage.get(..len).ok_or(Error::Workspace)?, limits, slots)
    }

    // Both destinations use the same order, omission, sizing and work rules.
    // The secret sink is exclusively owned until the validation walk succeeds.
    pub(super) fn emit<const STACK: usize>(
        self,
        mut input: Input<'_, '_>,
        limits: &mut Limits,
        capacity: usize,
        mut write: impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        let Some(tag) = self.tag else {
            let Input::Choice(wire) = input else {
                return Err(Error::Tag);
            };
            if wire.len() > limits.der.input_bytes() {
                return Err(crate::DerError::InputLimit.into());
            }
            limits.charge(wire.len())?;
            if wire.len() > capacity {
                return Err(Error::Workspace);
            }
            write(wire)?;
            return Ok(wire.len());
        };
        let len = match input {
            Input::Primitive(bytes) if !tag.is_constructed() => bytes.len(),
            Input::Children(ref mut children) if tag.is_constructed() => {
                self.arrange::<STACK>(children, limits)?
            }
            _ => return Err(Error::Tag),
        };
        let plan = DerFramePlan::<STACK>::measure(
            tag.class(),
            tag.number(),
            tag.is_constructed(),
            len,
            limits.der,
        )?;
        limits.charge(plan.encoded_len())?;
        if plan.encoded_len() > capacity {
            return Err(Error::Workspace);
        }
        write(plan.prefix()?)?;
        match input {
            Input::Primitive(bytes) => write(bytes)?,
            Input::Children(items) => {
                for item in items.iter().filter(|item| !item.omit) {
                    write(item.bytes)?
                }
            }
            _ => return Err(Error::Tag),
        }
        Ok(plan.encoded_len())
    }

    fn arrange<const STACK: usize>(
        self,
        items: &mut [Child<'_>],
        limits: &mut Limits,
    ) -> Result<usize, Error> {
        if items.len() > limits.der.children() {
            return Err(crate::DerError::ChildLimit.into());
        }
        let mut total = 0usize;
        let mut required = 0usize;
        for i in 0..items.len() {
            let (before, tail) = items.split_at_mut_checked(i).ok_or(Error::Workspace)?;
            let child = tail.first_mut().ok_or(Error::Workspace)?;
            let tag = child.inspect::<STACK>(limits)?;
            match self.body {
                Body::Fields(fields, _) => {
                    let field = fields.get(child.index).ok_or(Error::Membership)?;
                    if field.schema.select(tag, limits)?.is_none() {
                        return Err(Error::Tag);
                    }
                    limits.charge(before.len())?;
                    if before.iter().any(|other| other.index == child.index) {
                        return Err(Error::Membership);
                    }
                    if field.required_field() {
                        required = required.checked_add(1).ok_or(Error::Membership)?;
                    }
                    child.omit = field.is_default(child.bytes, limits)?;
                }
                Body::Of(..) | Body::Explicit(_) if child.index == 0 => (),
                _ => return Err(Error::Membership),
            }
            if !child.omit {
                total = total.checked_add(child.bytes.len()).ok_or(Error::Work)?
            }
        }
        // Check the caller's indices before encoding loses them. In a
        // SEQUENCE a later field can have the same tag as a required one.
        if let Body::Fields(fields, _) = self.body {
            limits.charge(fields.len())?;
            if required != fields.iter().filter(|f| f.required_field()).count() {
                return Err(Error::Membership);
            }
        }
        if matches!(self.body, Body::Fields(..) | Body::Of(_, _, _, true)) {
            for i in 1..items.len() {
                let mut j = i;
                while let Some(left) = j.checked_sub(1) {
                    limits.charge(1)?;
                    let (before, tail) = items.split_at_mut_checked(j).ok_or(Error::Workspace)?;
                    let a = before.last_mut().ok_or(Error::Workspace)?;
                    let b = tail.first_mut().ok_or(Error::Workspace)?;
                    let swap = match self.body {
                        Body::Fields(_, true) => a.tag.map(key) > b.tag.map(key),
                        Body::Fields(_, false) => a.index > b.index,
                        _ => super::compare(a.bytes, b.bytes, limits)?.is_gt(),
                    };
                    if !swap {
                        break;
                    }
                    core::mem::swap(a, b);
                    j = left;
                }
            }
        }
        Ok(total)
    }
}
fn append(out: &mut &mut [u8], bytes: &[u8]) -> Result<(), Error> {
    let (dst, rest) = core::mem::take(out)
        .split_at_mut_checked(bytes.len())
        .ok_or(Error::Workspace)?;
    dst.copy_from_slice(bytes);
    *out = rest;
    Ok(())
}
