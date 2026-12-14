use crate::{
    Component, Definition, Error, Kind, Outer, Slot, Tables, Tag, TypeId,
    check::Budget,
    resolve::{apply, slot},
};

/// A suspended iteration through an untagged CHOICE.
#[derive(Clone, Copy)]
pub(super) struct Frame {
    choice: TypeId,
    next: usize,
}

impl Frame {
    pub(super) const EMPTY: Self = Self {
        choice: TypeId(0),
        next: 0,
    };
}

struct Scan<'a, 's> {
    tables: Tables<'a>,
    slots: &'s mut [Slot],
    budget: &'s mut Budget,
}

impl<'a> Scan<'a, '_> {
    fn outer(
        &self,
        owner: &Definition<'_>,
        field: &Component<'_>,
        pos: usize,
    ) -> Result<Outer, Error> {
        let child = slot(self.tables, self.slots, field.ty)?
            .resolved
            .ok_or(Error::ReferenceCycle(field.ty))?;
        let auto = slot(self.tables, self.slots, owner.id)?.automatic;
        let mode = self.tables.module(owner.module)?.tags;
        Ok(apply(child, field, pos, mode, auto)?.outer)
    }

    fn frame(&mut self, depth: usize, side: usize) -> Result<&mut Frame, Error> {
        self.slots
            .get_mut(depth)
            .and_then(|s| s.cursors.get_mut(side))
            .ok_or(Error::ChoiceCycle)
    }

    fn resume(&mut self, depth: usize, side: usize) -> Result<Option<Outer>, Error> {
        let frame = *self.frame(depth, side)?;
        let owner = self.tables.get(frame.choice)?;
        let Kind::Choice(fields) = owner.kind else {
            return Err(Error::InvalidChoice);
        };
        let Some(field) = fields.get(frame.next) else {
            return Ok(None);
        };
        self.frame(depth, side)?.next = frame.next.checked_add(1).ok_or(Error::Work)?;
        Ok(Some(self.outer(owner, field, frame.next)?))
    }
}

struct Cursor {
    side: usize,
    depth: usize,
    next: Option<Outer>,
}

impl Cursor {
    fn new(side: usize, first: Outer) -> Self {
        Self {
            side,
            depth: 0,
            next: Some(first),
        }
    }

    // Some(None) means an open field: it overlaps any tag. Each push
    // consumes a slot; more nested choices than types implies a cycle.
    fn leaf(&mut self, scan: &mut Scan<'_, '_>) -> Result<Option<Option<Tag>>, Error> {
        loop {
            scan.budget.charge(1)?;
            match self.next.take() {
                Some(Outer::Single(tag)) => return Ok(Some(Some(tag))),
                Some(Outer::Open) => return Ok(Some(None)),
                Some(Outer::Choice(choice)) => {
                    *scan.frame(self.depth, self.side)? = Frame { choice, next: 0 };
                    self.depth = self.depth.checked_add(1).ok_or(Error::ChoiceCycle)?;
                }
                None => {
                    let Some(top) = self.depth.checked_sub(1) else {
                        return Ok(None);
                    };
                    self.next = scan.resume(top, self.side)?;
                    if self.next.is_none() {
                        self.depth = top;
                    }
                }
            }
        }
    }
}

fn overlap(scan: &mut Scan<'_, '_>, a: Outer, b: Outer) -> Result<bool, Error> {
    let mut left = Cursor::new(0, a);
    while let Some(x) = left.leaf(scan)? {
        let mut right = Cursor::new(1, b);
        while let Some(y) = right.leaf(scan)? {
            if x.is_none() || y.is_none() || x == y {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(super) fn check(
    tables: Tables<'_>,
    slots: &mut [Slot],
    budget: &mut Budget,
) -> Result<(), Error> {
    let mut scan = Scan {
        tables,
        slots,
        budget,
    };
    for owner in tables.types {
        scan.budget.charge(1)?;
        let Some(list) = owner.kind.components() else {
            continue;
        };
        let sequence = matches!(owner.kind, Kind::Sequence(_));
        let mut start = 0;
        for (pos, field) in list.iter().enumerate() {
            scan.budget.charge(1)?;
            let outer = scan.outer(owner, field, pos)?;
            // For a SEQUENCE compare the outstanding omittable run
            // against each new member up to and including the next required
            // one. SET and CHOICE require pairwise disjointness throughout.
            for (index, previous) in list.iter().enumerate().take(pos).skip(start) {
                scan.budget.charge(1)?;
                let prior = scan.outer(owner, previous, index)?;
                if overlap(&mut scan, prior, outer)? {
                    return Err(Error::AmbiguousTag(owner.id));
                }
            }
            if sequence && !field.omittable {
                start = pos.checked_add(1).ok_or(Error::Work)?;
            }
        }
    }
    Ok(())
}
