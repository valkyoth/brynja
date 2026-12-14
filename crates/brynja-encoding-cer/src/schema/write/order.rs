//! Fallible heapsort over caller-owned indices. Charge before inspecting
//! comparison bytes, including common prefixes. Do not copy child TLVs.
use super::{Body, DecodeError, DecodeLimits, Error, LENGTH, List, Schema};
use core::cmp::Ordering;

pub(super) fn sort(
    schema: Schema<'_>,
    list: List<'_>,
    order: &mut [usize],
    limits: &mut DecodeLimits,
) -> Result<(), Error> {
    if order.len() != list.len() {
        return Err(Error::Workspace);
    }
    for (i, dst) in order.iter_mut().enumerate() {
        *dst = i;
    }
    let mut compare = |i: usize, j: usize| {
        let a = list.get(i)?;
        let b = list.get(j)?;
        limits.charge(1)?;
        match schema.body {
            Body::Fields(fields, true) => {
                let key = |slot: Option<usize>| {
                    fields
                        .get(slot.ok_or(DecodeError::Membership)?)
                        .ok_or(DecodeError::Membership)?
                        .schema
                        .order_key()
                };
                Ok(key(a.field)?.cmp(&key(b.field)?))
            }
            Body::Of(_, _, _, true) => {
                limits.charge(a.bytes.len().max(b.bytes.len()))?;
                Ok(crate::schema::padded_cmp(a.bytes, b.bytes))
            }
            _ => Err(DecodeError::Schema.into()),
        }
    };
    for root in (0..order.len() / 2).rev() {
        sift(order, root, &mut compare)?;
    }
    for end in (1..order.len()).rev() {
        let (heap, rest) = order.split_at_mut_checked(end).ok_or(LENGTH)?;
        core::mem::swap(
            heap.first_mut().ok_or(LENGTH)?,
            rest.first_mut().ok_or(LENGTH)?,
        );
        sift(heap, 0, &mut compare)?;
    }
    Ok(())
}

fn sift(
    heap: &mut [usize],
    mut root: usize,
    compare: &mut impl FnMut(usize, usize) -> Result<Ordering, Error>,
) -> Result<(), Error> {
    while root < heap.len() / 2 {
        let left = root
            .checked_mul(2)
            .and_then(|n| n.checked_add(1))
            .ok_or(LENGTH)?;
        let right = left.checked_add(1).ok_or(LENGTH)?;
        let child = match (heap.get(left), heap.get(right)) {
            (Some(&l), Some(&r)) if compare(l, r)?.is_lt() => right,
            _ => left,
        };
        let (parents, kids) = heap.split_at_mut_checked(child).ok_or(LENGTH)?;
        let a = parents.get_mut(root).ok_or(LENGTH)?;
        let b = kids.first_mut().ok_or(LENGTH)?;
        if !compare(*a, *b)?.is_lt() {
            break;
        }
        core::mem::swap(a, b);
        root = child;
    }
    Ok(())
}
