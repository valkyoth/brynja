//! Bibliographic nonspacing marks. Process exactly one graphic per transition.
//! No mark buffer, look-ahead, normalization or maximum number of marks.
use super::{G0, Pending, RegisteredError, graphics::bibliographic_letter};

const BAD: RegisteredError = RegisteredError::UnsupportedRepertoire;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Stack {
    origin: G0,
    below: bool,
    position: Position,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Position {
    Single,
    Left(Span),
    NeedsRight(Span),
    Right,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Span {
    Ligature,
    DoubleTilde,
    Either, // DIN 31624 and ISO 5426 share 5/13 as the left half.
}

enum Mark {
    UpperOrUnordered,
    Below,
    Left(Span),
    Right(Span),
}

fn mark(set: G0, cell: u8) -> Option<Mark> {
    Some(match (set, cell) {
        (G0::Ir231, 0x60..=0x6a | 0x6d..=0x6f | 0x7e) => Mark::UpperOrUnordered,
        (G0::Ir231, 0x70..=0x79) => Mark::Below,
        (G0::Ir231, 0x6b) => Mark::Left(Span::Ligature),
        (G0::Ir231, 0x6c) => Mark::Right(Span::Ligature),
        (G0::Ir231, 0x7a) => Mark::Left(Span::DoubleTilde),
        (G0::Ir231, 0x7b) => Mark::Right(Span::DoubleTilde),
        // IR 38 note 5 specifies nonspacing, not a transmission order.
        // In particular 49 and 57 are strokes, not IR 53's two dot marks.
        (G0::SpacingChart(b'O'), 0x40..=0x5b) => Mark::UpperOrUnordered,
        (G0::SpacingChart(b'P'), 0x40..=0x4f) => Mark::UpperOrUnordered,
        (G0::SpacingChart(b'P'), 0x50..=0x5b) => Mark::Below,
        (G0::SpacingChart(b'O' | b'P'), 0x5d) => Mark::Left(Span::Either),
        (G0::SpacingChart(b'O' | b'P'), 0x5e..=0x5f) => Mark::Right(Span::Either),
        _ => return None,
    })
}

impl Stack {
    pub(super) fn start(origin: G0, byte: u8) -> Option<Result<Pending, RegisteredError>> {
        let stack = Self {
            origin,
            below: false,
            position: Position::Single,
        };
        Some(stack.push(mark(origin, byte)?))
    }

    fn push(mut self, next: Mark) -> Result<Pending, RegisteredError> {
        // ISO 5426 §5.1 and Z39.47 §4.3: read left to right and top to
        // bottom. Equal-side marks keep their wire order. The right half
        // must be present in the next cluster before its base is accepted.
        if self.below && !matches!(next, Mark::Below) {
            return Err(BAD);
        }
        match (next, self.position) {
            (Mark::UpperOrUnordered, _) => (),
            (Mark::Below, Position::NeedsRight(_)) => return Err(BAD),
            (Mark::Below, _) => self.below = true,
            (Mark::Left(span), Position::Single) => self.position = Position::Left(span),
            (Mark::Right(actual), Position::NeedsRight(want)) if actual == want => {
                self.position = Position::Right;
            }
            _ => return Err(BAD),
        }
        Ok(Pending::Stack(self))
    }

    pub(super) fn consume(self, set: G0, byte: u8) -> Result<Pending, RegisteredError> {
        if self.origin == set
            && let Some(next) = mark(set, byte)
        {
            return self.push(next);
        }
        if !bibliographic_letter(self.origin, set, byte) {
            return Err(BAD);
        }
        match self.position {
            Position::Left(span) => Ok(Pending::Stack(Self {
                position: Position::NeedsRight(span),
                below: false,
                ..self
            })),
            Position::NeedsRight(_) => Err(BAD),
            Position::Single | Position::Right => Ok(Pending::None),
        }
    }
}
