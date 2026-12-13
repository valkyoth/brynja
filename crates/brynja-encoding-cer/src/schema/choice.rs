//! X.680 §8.6 and X.690 §9.3. Walk trusted alternatives without recursion.
use super::{Body, DecodeLimits, Error, Key, Schema, Tag, TagClass};

/// Maximum consecutive untagged CHOICE levels per field. Enforced while
/// building the descriptor, independent of the wire depth budget.
pub const MAX_CHOICE_DEPTH: usize = 16;

// Keep both indices together: a non-CHOICE node cannot have just one.
#[derive(Clone, Copy)]
pub(super) struct Choice {
    pub(super) outer: usize,
    pub(super) leaf: usize,
}

pub(super) type Selection<'s> = (Schema<'s>, Option<Choice>);

fn key(class: TagClass, number: u64) -> Key {
    let class = match class {
        TagClass::Universal => 0,
        TagClass::Application => 1,
        TagClass::ContextSpecific => 2,
        TagClass::Private => 3,
    };
    (class, number)
}

// Only the untagged branches are expanded. Explicit wrappers end the
// walk, regardless of the possible tags within the wrapper.
struct Leaves<'s> {
    pending: Option<Schema<'s>>,
    stack: [&'s [Schema<'s>]; MAX_CHOICE_DEPTH],
    depth: usize,
}

impl<'s> Iterator for Leaves<'s> {
    type Item = Schema<'s>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let item = if let Some(item) = self.pending.take() {
                item
            } else {
                let top = self.depth.checked_sub(1)?;
                let rest = self.stack.get_mut(top)?;
                let Some((&child, tail)) = rest.split_first() else {
                    self.depth = top;
                    continue;
                };
                *rest = tail;
                child
            };
            if let Body::Choice(options, ..) = item.body {
                *self.stack.get_mut(self.depth)? = options;
                self.depth = self.depth.checked_add(1)?;
            } else {
                return Some(item);
            }
        }
    }
}

impl<'s> Schema<'s> {
    fn leaves(self) -> Leaves<'s> {
        Leaves {
            pending: Some(self),
            stack: [&[]; MAX_CHOICE_DEPTH],
            depth: 0,
        }
    }

    pub(super) fn overlaps(self, other: &Self) -> bool {
        self.leaves()
            .any(|a| other.leaves().any(|b| a.tag == b.tag))
    }

    pub(super) fn order_key(self) -> Result<Key, Error> {
        match self.body {
            Body::Choice(_, _, lowest) => Ok(lowest),
            _ => self
                .tag
                .map(|(class, n)| key(class, n))
                .ok_or(Error::Schema),
        }
    }

    /// A nonempty CHOICE with pairwise disjoint effective tags. Nesting
    /// is permitted up to [MAX_CHOICE_DEPTH] without flattening the schema.
    /// The constructed bit never distinguishes alternatives.
    pub fn choice(options: &'s [Self]) -> Result<Self, Error> {
        let mut lowest = options.first().ok_or(Error::Schema)?.order_key()?;
        let mut depth = 1;
        for (i, s) in options.iter().enumerate() {
            if let Body::Choice(_, child_depth, _) = s.body {
                depth = depth.max(child_depth.checked_add(1).ok_or(Error::Schema)?);
                if depth > MAX_CHOICE_DEPTH {
                    return Err(Error::Schema);
                }
            }
            if options.iter().take(i).any(|p| s.overlaps(p)) {
                return Err(Error::Schema);
            }
            lowest = lowest.min(s.order_key()?);
        }
        Ok(Self {
            tag: None,
            body: Body::Choice(options, depth, lowest),
            exact: None,
        })
    }

    pub(super) fn select(
        self,
        tag: Tag,
        limits: &mut DecodeLimits,
    ) -> Result<Option<Selection<'s>>, Error> {
        let matches = |candidate: Self, limits: &mut DecodeLimits| -> Result<bool, Error> {
            limits.charge(1)?;
            if candidate.tag != Some((tag.class(), tag.number())) {
                return Ok(false);
            }
            let form = match candidate.scalar() {
                Some((kind, _)) => !tag.is_constructed() || kind.fragment().is_some(),
                None => tag.is_constructed(),
            };
            if !form {
                return Err(Error::Tag);
            }
            Ok(true)
        };
        if let Body::Choice(options, ..) = self.body {
            // Count the leaves already visited by the budgeted tag search.
            // Explicit wrappers are one alternative, not a second search.
            let mut leaf = 0usize;
            for (outer, option) in options.iter().enumerate() {
                for candidate in option.leaves() {
                    if matches(candidate, limits)? {
                        return Ok(Some((candidate, Some(Choice { outer, leaf }))));
                    }
                    leaf = leaf.checked_add(1).ok_or(Error::Schema)?;
                }
            }
            Ok(None)
        } else {
            Ok(matches(self, limits)?.then_some((self, None)))
        }
    }
}
