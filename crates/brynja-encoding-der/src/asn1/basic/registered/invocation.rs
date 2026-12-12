//! Change an ordinary graphic register and read its mandatory first use.
//! Shared by the outer value and local macro bodies; neither accepts an
//! unused designation or a lock that does not change the active area.
use super::{Adjacent, BasicError, BasicType, G0, INVALID, Pending, c0, g0_designation, g1};

pub(super) fn change<'a>(
    kind: BasicType,
    primary: c0::Set,
    (current, active): (&mut G0, &mut g1::State),
    pending: Pending,
    previous: Adjacent,
    bytes: &'a [u8],
) -> Result<(Pending, Adjacent, &'a [u8]), BasicError> {
    use g1::State;
    let plain = pending == Pending::None;
    match bytes {
        [ss, first @ 0x20..=0x7f, tail @ ..] if primary.super_shift(*ss) => {
            // Ordinary DER has just G0 and possibly G1. Shift a single
            // character of the other designated set into GL, without
            // changing the saved lock. No G2/G3 inference after NSR.
            match *active {
                State::Left(_) if (0x21..=0x7e).contains(first) => {
                    let (next, end) = pending.consume(*current, *first, tail)?;
                    Ok((next, previous.graphic(*current, *first, pending)?, end))
                }
                State::Saved(set) | State::Right(set)
                    if set.accepts_prefix(pending, *first | 0x80) =>
                {
                    let gr = *first | 0x80;
                    Ok((set.following(gr, previous)?, set.adjacency(gr), tail))
                }
                _ => Err(BasicError::UnsupportedRepertoire),
            }
        }
        [0x0e, tail @ ..] if primary.locking_shifts() => {
            let State::Saved(set) = *active else {
                return Err(BasicError::UnsupportedRepertoire);
            };
            if !plain {
                return Err(INVALID);
            }
            let (first, rest) = tail.split_first().ok_or(INVALID)?;
            *active = State::Left(set);
            if !(0x20..=0x7f).contains(first) {
                return Err(INVALID);
            }
            Ok((
                set.following(*first | 0x80, previous)?,
                set.adjacency(*first | 0x80),
                rest,
            ))
        }
        [0x0f, tail @ ..] if primary.locking_shifts() => {
            let State::Left(set) = *active else {
                return Err(BasicError::UnsupportedRepertoire);
            };
            let (first, rest) = tail.split_first().ok_or(INVALID)?;
            let (next, end, adjacent) = match *first {
                0x20 => (pending.space()?, rest, Adjacent::space(pending)),
                0x21..=0x7e => {
                    let (next, end) = pending.consume(*current, *first, rest)?;
                    (next, end, previous.graphic(*current, *first, pending)?)
                }
                0x7f if plain
                    && !matches!(kind, BasicType::GraphicString | BasicType::ObjectDescriptor) =>
                {
                    (Pending::None, rest, Adjacent::Other)
                }
                _ => return Err(INVALID),
            };
            *active = State::Saved(set);
            Ok((next, adjacent, end))
        }
        [0x1b, b'-', tail @ ..] if plain => {
            let (state, next, adjacent, rest) =
                g1::designate(kind, *active, primary, previous, tail)?;
            *active = state;
            Ok((next, adjacent, rest))
        }
        [0x1b, b'-', ..] => Err(BasicError::UnsupportedRepertoire),
        [0x1b, intermediate, tail @ ..] => {
            let (chart, rest) = g0_designation(kind, *intermediate, tail)?;
            if chart == *current {
                return Err(INVALID);
            }
            // ECMA-35 §14.3: designation alone cannot invoke an inactive G0.
            let rest = if let State::Left(set) = *active {
                match rest {
                    [ss, tail @ ..] if primary.super_shift(*ss) => tail,
                    [0x0f, tail @ ..] if primary.locking_shifts() => {
                        *active = State::Saved(set);
                        tail
                    }
                    _ => return Err(BasicError::UnsupportedRepertoire),
                }
            } else {
                rest
            };
            let (&first, remaining) = rest.split_first().ok_or(INVALID)?;
            let (next, end) = pending.consume(chart, first, remaining)?;
            *current = chart;
            Ok((next, previous.graphic(chart, first, pending)?, end))
        }
        _ => Err(INVALID),
    }
}

// A definition cannot borrow a base from outside its boundary. Allow the
// same companion designations and shifts as ordinary GeneralString, while
// rejecting a control, picture opcode or END in the middle of a character.
pub(super) fn text<'a>(
    primary: c0::Set,
    (current, active): (&mut G0, &mut g1::State),
    mut previous: Adjacent,
    mut bytes: &'a [u8],
) -> Result<(Adjacent, &'a [u8]), BasicError> {
    let mut pending = Pending::None;
    loop {
        let (&code, tail) = bytes.split_first().ok_or(INVALID)?;
        (pending, previous, bytes) = match (*active, code) {
            (g1::State::Left(set), 0x20..=0x7f) | (g1::State::Right(set), 0xa0..=0xff) => {
                let gr = code | 0x80;
                if !set.accepts_prefix(pending, gr) {
                    return Err(INVALID);
                }
                (set.following(gr, previous)?, set.adjacency(gr), tail)
            }
            (_, b' ') => (pending.space()?, Adjacent::space(pending), tail),
            (_, 0x21..=0x7e) => {
                let (next, rest) = pending.consume(*current, code, tail)?;
                (next, previous.graphic(*current, code, pending)?, rest)
            }
            _ => change(
                BasicType::GeneralString,
                primary,
                (current, active),
                pending,
                previous,
                bytes,
            )?,
        };
        if pending == Pending::None {
            return previous
                .is_graphic()
                .then_some((previous, bytes))
                .ok_or(INVALID);
        }
    }
}
