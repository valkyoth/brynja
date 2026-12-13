//! Only DER decides when the designation or shift is necessary.

use super::{Adjacent, MALFORMED, Pending, RegisteredError, RegisteredKind};
#[cfg(test)]
use super::{BasicError, INVALID};
pub(super) use brynja_encoding_asn1::__codec::{G1, g1_chart as chart};
#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub(super) enum State {
    Empty,
    Right(G1),
    Left(G1),
    Both(G1),
    Saved(G1), // Still designated, but no longer invoked.
}

impl State {
    // ISO 2022 (ECMA-35 §8.3.3, note 25) allows one register to
    // be invoked in both halves. Designation changes that ONE chart.
    pub(super) fn left(self) -> Option<G1> {
        match self {
            Self::Left(set) | Self::Both(set) => Some(set),
            _ => None,
        }
    }

    pub(super) fn right(self) -> Option<G1> {
        match self {
            Self::Right(set) | Self::Both(set) => Some(set),
            _ => None,
        }
    }

    pub(super) fn at(self, octet: u8) -> Option<G1> {
        match octet {
            0x20..=0x7f => self.left(),
            0xa0..=0xff => self.right(),
            _ => None,
        }
    }

    pub(super) fn read(
        self,
        prefix: Pending,
        previous: Adjacent,
        bytes: &[u8],
    ) -> Result<(Pending, Adjacent, &[u8]), RegisteredError> {
        let (&first, tail) = bytes.split_first().ok_or(MALFORMED)?;
        let set = self.at(first).ok_or(MALFORMED)?;
        let cell = first | 0x80;
        if !set.accepts_prefix(prefix, cell) {
            return Err(MALFORMED);
        }
        Ok((set.following(cell, previous)?, set.adjacency(cell), tail))
    }

    pub(super) fn invoke(&mut self, left: bool, bytes: &[u8]) -> Result<(), RegisteredError> {
        if bytes.first().is_none_or(|b| (*b < 0x80) != left) {
            return Err(MALFORMED);
        }
        *self = self.invoked(left)?;
        Ok(())
    }

    fn invoked(self, left: bool) -> Result<Self, RegisteredError> {
        match (self, left) {
            (Self::Saved(set), true) => Ok(Self::Left(set)),
            (Self::Saved(set), false) => Ok(Self::Right(set)),
            (Self::Right(set), true) | (Self::Left(set), false) => Ok(Self::Both(set)),
            _ => Err(MALFORMED),
        }
    }

    // LS0 affects GL only; the right lock survives unchanged.
    pub(super) fn restore(self) -> Result<Self, RegisteredError> {
        match self {
            Self::Both(set) => Ok(Self::Right(set)),
            Self::Left(set) => Ok(Self::Saved(set)),
            _ => Err(MALFORMED),
        }
    }
}

pub(super) fn designate(
    kind: RegisteredKind,
    active: State,
    primary: super::c0::Set,
    previous: Adjacent,
    bytes: &[u8],
) -> Result<(State, Pending, Adjacent, &[u8]), RegisteredError> {
    let (&final_byte, rest) = bytes.split_first().ok_or(MALFORMED)?;
    let set = chart(final_byte)?;
    set.check_kind(kind)?;
    if matches!(active, State::Right(old) | State::Left(old) | State::Both(old) | State::Saved(old) if old == set)
    {
        return Err(MALFORMED);
    }
    // X.690 Table 3 initializes GL, not GR. ECMA-35 §7.3: designation
    // replaces the chart everywhere that register already has shift status.
    let mut active = match active {
        State::Empty | State::Saved(_) => State::Saved(set),
        State::Left(_) => State::Left(set),
        State::Right(_) => State::Right(set),
        State::Both(_) => State::Both(set),
    };
    if let [ss, first @ 0x20..=0x7f, tail @ ..] = rest
        && primary.super_shift(*ss)
        && active.left().is_none()
    {
        let gr = *first | 0x80;
        return Ok((
            active,
            set.following(gr, previous)?,
            set.adjacency(gr),
            tail,
        ));
    }
    let rest = match rest {
        [0x1b, b'~', tail @ ..] => {
            active.invoke(false, tail)?;
            tail
        }
        [0x0e, tail @ ..] if primary.locking_shifts() => {
            active.invoke(true, tail)?;
            tail
        }
        _ => rest,
    };
    let (pending, adjacent, remaining) = active.read(Pending::NONE, previous, rest)?;
    Ok((active, pending, adjacent, remaining))
}
