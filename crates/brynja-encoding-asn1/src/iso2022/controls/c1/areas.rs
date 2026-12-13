//! A character is counted only when the outer decoder has completed it.
//! Filing, annotation and indexing are independent attributes: each kind
//! has its own end marker, not a length, a recursive sublanguage or a stack.
use super::super::c0;
use super::{Adjacent, GraphicContext, INVALID, Pending, RegisteredError, Set};

const NON_SORTING: u16 = 1;
const ANNOTATION: u16 = 2;
const ITEM: u16 = 4;
const INTERPOLATION: u16 = 8;
const SECONDARY: u16 = 16;
const KEYWORD: u16 = 32;
const PERMUTATION: u16 = 64;
const SELECTED: u16 = 128;
const GUARDED: u16 = 256;
const INSTRUCTION: u16 = 512;

fn attribute(set: Set, octet: u8) -> Option<(u16, bool)> {
    let mask = match (set, octet) {
        (Set::Ir40 | Set::Ir67 | Set::Ir124, 0x88..=0x89) => NON_SORTING,
        (Set::Ir40 | Set::Ir67 | Set::Ir124, 0x91..=0x92) => ANNOTATION,
        (Set::Ir40, 0x93..=0x94) => ITEM,
        (Set::Ir67 | Set::Ir124, 0x95..=0x96) => INTERPOLATION,
        (Set::Ir67 | Set::Ir124, 0x97..=0x98) => SECONDARY,
        (Set::Ir40 | Set::Ir67 | Set::Ir124, 0x9c..=0x9d) => KEYWORD,
        (Set::Ir40 | Set::Ir67 | Set::Ir124, 0x9e..=0x9f) => PERMUTATION,
        (Set::Ir77, 0x86..=0x87) => SELECTED,
        (Set::Ir77, 0x96..=0x97) => GUARDED,
        _ => return None,
    };
    Some((
        mask,
        match set {
            Set::Ir77 => matches!(octet, 0x86 | 0x96),
            _ => matches!(octet, 0x88 | 0x91 | 0x93 | 0x95 | 0x97 | 0x9c | 0x9e),
        },
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    Free,
    Graphic,
    Nonblank,
    Blank,
}

pub(in super::super) struct Area {
    open: u16,
    text: u16,
    cyclic: bool,
    next: Next,
}

impl Area {
    pub(in super::super) const OUTSIDE: Self = Self {
        open: 0,
        text: 0,
        cyclic: false,
        next: Next::Free,
    };

    pub(in super::super) fn active(&self) -> bool {
        self.open != 0 || self.next != Next::Free
    }

    fn observe(&mut self, previous: Adjacent) -> Result<(), RegisteredError> {
        if previous.is_graphic() {
            self.text |= self.open;
            self.next = match (self.next, previous) {
                (Next::Blank, Adjacent::SPACE) => Next::Nonblank,
                (Next::Blank, _) | (Next::Nonblank, Adjacent::SPACE) => return Err(INVALID),
                _ => Next::Free,
            };
        }
        Ok(())
    }

    pub(in super::super) fn may_finish(&mut self, last: Adjacent) -> bool {
        self.observe(last).is_ok()
            && self.next == Next::Free
            && (self.open == 0 || (self.open == PERMUTATION && self.cyclic && self.text != 0))
    }

    fn mark(&mut self, mask: u16, opening: bool, cyclic: bool) -> Result<(), RegisteredError> {
        if opening {
            // IR 40 explicitly excludes keyword and permutation information
            // from an item specification. No second open of the same kind.
            let conflict = match mask {
                ITEM => KEYWORD | PERMUTATION,
                KEYWORD | PERMUTATION => ITEM,
                _ => 0,
            };
            if self.open & (mask | conflict) != 0 {
                return Err(INVALID);
            }
            self.open |= mask;
            if mask == PERMUTATION {
                self.cyclic = cyclic;
            }
        } else {
            if self.text & mask == 0 {
                return Err(INVALID); // unmatched or empty
            }
            self.open &= !mask;
            self.text &= !mask;
        }
        Ok(())
    }

    // True consumes one delimiter. False delegates one complete step to
    // the outer decoder, which checks the real chart, shifts and accents.
    pub(in super::super) fn delimiter<G: super::Graphics>(
        &mut self,
        (set, primary): (Set, c0::Set),
        octet: u8,
        rest: &[u8],
        pending: Pending,
        invocation: GraphicContext<G>,
        previous: Adjacent,
    ) -> Result<bool, RegisteredError> {
        if pending == Pending::NONE {
            self.observe(previous)?;
        }
        if self.active()
            && (invocation.starts(primary, octet, rest)
                || (set.c1_shift(octet)
                    && (!G::IMMEDIATE || matches!(invocation, GraphicContext::AfterReset(_)))))
        {
            return Ok(false);
        }
        if self.next != Next::Free {
            return Err(INVALID);
        }
        if self.open == INSTRUCTION {
            if octet != 0x0b || pending != Pending::NONE {
                return Err(INVALID);
            }
            self.mark(INSTRUCTION, false, false)?;
            return Ok(true);
        }
        if let Some((mask, opening)) = attribute(set, octet) {
            if pending != Pending::NONE {
                return Err(RegisteredError::UnsupportedRepertoire);
            }
            self.mark(mask, opening, set != Set::Ir40 && previous.is_graphic())?;
            return Ok(true);
        }
        let join = match (set, octet) {
            // IR 40 CUS separates the two strings by SPACE. OSC separates
            // syllables. INC identifies one following non-standard character,
            // not an escape from the actual registered repertoire.
            (Set::Ir40, 0x87) => Some(Next::Blank),
            (Set::Ir40, 0x8d) => Some(Next::Nonblank),
            (Set::Ir40, 0x99) | (Set::Ir67 | Set::Ir124, 0x87) => Some(Next::Graphic),
            _ => None,
        };
        if let Some(next) = join {
            if pending != Pending::NONE
                || (octet != 0x99
                    && (!previous.is_graphic()
                        || (set == Set::Ir40 && previous == Adjacent::SPACE)))
            {
                return Err(INVALID);
            }
            self.next = next;
            return Ok(true);
        }
        // ISO 6429 §6.6: selection and protection can overlap.
        // Validate C1 functions normally; a command payload supplies
        // no graphic to any open area, even if it includes printable bytes.
        if self.open & (SELECTED | GUARDED) != 0 && (0x80..=0x9f).contains(&octet) {
            return Ok(false);
        }
        if self.open != 0 {
            // Partial-line shifts change presentation, not filing. A field
            // reference or filler alone also cannot make a span nonempty.
            if pending == Pending::NONE
                && matches!(
                    (set, octet),
                    (Set::Ir124, 0x8b | 0x8c) | (Set::Ir40, 0x8a..=0x8c)
                )
            {
                return Ok(false);
            }
            return Err(INVALID);
        }
        if !primary.starts_instruction(octet) {
            return Ok(false);
        }
        if pending != Pending::NONE {
            return Err(RegisteredError::UnsupportedRepertoire);
        }
        self.mark(INSTRUCTION, true, false)?;
        Ok(true)
    }
}
