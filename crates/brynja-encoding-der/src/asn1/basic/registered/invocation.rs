//! Change an ordinary graphic register and read its mandatory first use.
//! Shared by the outer value and local macro bodies; neither accepts an
//! unused designation or a lock that does not change the active area.
use super::{
    Adjacent, G0, MALFORMED as INVALID, Pending, RegisteredError, RegisteredKind, c0,
    g0_designation, g1,
};

pub(super) fn change<'a>(
    kind: RegisteredKind,
    primary: c0::Set,
    (current, active): (&mut G0, &mut g1::State),
    pending: Pending,
    previous: Adjacent,
    bytes: &'a [u8],
) -> Result<(Pending, Adjacent, &'a [u8]), RegisteredError> {
    use g1::State;
    let plain = pending == Pending::NONE;
    match bytes {
        [ss, first @ 0x20..=0x7f, tail @ ..] if primary.super_shift(*ss) => {
            // Ordinary DER has just G0 and possibly G1. Shift a single
            // character of the other designated set into GL, without
            // changing the saved lock. No G2/G3 inference after NSR.
            match *active {
                State::Left(_) | State::Both(_) if (0x21..=0x7e).contains(first) => {
                    let (next, end) = pending.consume(*current, *first, tail)?;
                    Ok((next, previous.graphic(*current, *first, pending)?, end))
                }
                State::Saved(set) | State::Right(set)
                    if set.accepts_prefix(pending, *first | 0x80) =>
                {
                    let gr = *first | 0x80;
                    Ok((set.following(gr, previous)?, set.adjacency(gr), tail))
                }
                _ => Err(RegisteredError::UnsupportedRepertoire),
            }
        }
        [0x0e, tail @ ..] if primary.locking_shifts() => {
            active.invoke(true, tail)?;
            active.read(pending, previous, tail)
        }
        [0x1b, b'~', tail @ ..] => {
            active.invoke(false, tail)?;
            active.read(pending, previous, tail)
        }
        [0x0f, tail @ ..] if primary.locking_shifts() => {
            let restored = active.restore()?;
            let (first, rest) = tail.split_first().ok_or(INVALID)?;
            let (next, end, adjacent) = match *first {
                0x20 => (pending.space()?, rest, Adjacent::space(pending)),
                0x21..=0x7e => {
                    let (next, end) = pending.consume(*current, *first, rest)?;
                    (next, end, previous.graphic(*current, *first, pending)?)
                }
                0x7f if plain
                    && !matches!(
                        kind,
                        RegisteredKind::GraphicString | RegisteredKind::ObjectDescriptor
                    ) =>
                {
                    (Pending::NONE, rest, Adjacent::OTHER)
                }
                _ => return Err(INVALID),
            };
            *active = restored;
            Ok((next, adjacent, end))
        }
        [0x1b, b'-', tail @ ..] if plain => {
            let (state, next, adjacent, rest) =
                g1::designate(kind, *active, primary, previous, tail)?;
            *active = state;
            Ok((next, adjacent, rest))
        }
        [0x1b, b'-', ..] => Err(RegisteredError::UnsupportedRepertoire),
        [0x1b, intermediate, tail @ ..] => {
            let (chart, rest) = g0_designation(kind, *intermediate, tail)?;
            if chart == *current {
                return Err(INVALID);
            }
            // ECMA-35 §14.3: designation alone cannot invoke an inactive G0.
            let rest = if active.left().is_some() {
                match rest {
                    [ss, tail @ ..] if primary.super_shift(*ss) => tail,
                    [0x0f, tail @ ..] if primary.locking_shifts() => {
                        *active = active.restore()?;
                        tail
                    }
                    _ => return Err(RegisteredError::UnsupportedRepertoire),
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
) -> Result<(Adjacent, &'a [u8]), RegisteredError> {
    let mut pending = Pending::NONE;
    loop {
        let (&code, tail) = bytes.split_first().ok_or(INVALID)?;
        (pending, previous, bytes) = match (*active, code) {
            (register, byte) if register.at(byte).is_some() => {
                register.read(pending, previous, bytes)?
            }
            (_, b' ') => (pending.space()?, Adjacent::space(pending), tail),
            (_, 0x21..=0x7e) => {
                let (next, rest) = pending.consume(*current, code, tail)?;
                (next, previous.graphic(*current, code, pending)?, rest)
            }
            _ => change(
                RegisteredKind::GeneralString,
                primary,
                (current, active),
                pending,
                previous,
                bytes,
            )?,
        };
        if pending == Pending::NONE {
            return previous
                .is_graphic()
                .then_some((previous, bytes))
                .ok_or(INVALID);
        }
    }
}
