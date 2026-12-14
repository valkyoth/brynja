//! Read-only views of fully validated documents.
use super::{BasicValue, CerFrame, Links, Schema, Slot};

/// A fully checked logical element. Repeated and SET children retain
/// their original order. String segments are visible in the encoded bytes.
#[derive(Clone, Copy)]
pub struct Node<'a> {
    index: usize,
    frame: CerFrame,
    encoded: &'a [u8],
    links: Links,
    value: Option<BasicValue<'a>>,
}

impl<'a> Node<'a> {
    /// Preorder index to pass to [Document::children] or [Document::node].
    pub const fn index(self) -> usize {
        self.index
    }
    /// Original absolute ranges and received identifier.
    pub const fn frame(self) -> CerFrame {
        self.frame
    }
    /// Exact received encoding, including any end-of-contents.
    pub const fn encoded(self) -> &'a [u8] {
        self.encoded
    }
    /// Preorder index of the parent, or None for the root.
    pub const fn parent(self) -> Option<usize> {
        self.links.parent
    }
    /// Declaration index, collection ordinal, or zero at the root or inside a wrapper.
    pub const fn field(self) -> usize {
        self.links.field
    }
    /// Outermost CHOICE alternative only. For nested alternatives use
    /// [Self::choice_leaf] to distinguish leaves under the same branch.
    pub const fn choice(self) -> Option<usize> {
        match self.links.choice {
            Some(c) => Some(c.outer),
            None => None,
        }
    }
    /// Zero-based leaf in declaration order across consecutive untagged
    /// CHOICEs. For `{{x, y}, z}` the leaves are 0, 1, 2, whereas
    /// [Self::choice] returns 0, 0, 1. An explicit wrapper counts as one
    /// leaf; its child has its own selection. None outside a CHOICE.
    pub const fn choice_leaf(self) -> Option<usize> {
        match self.links.choice {
            Some(c) => Some(c.leaf),
            None => None,
        }
    }
    /// Logical basic value, including any joined string. None for structures.
    pub const fn value(self) -> Option<BasicValue<'a>> {
        self.value
    }
}

/// Borrowed result of a complete successful decode. No generated defaults,
/// sorted copies or replacement encodings are inserted.
pub struct Document<'s, 'a, 'w> {
    pub(in crate::schema) schema: Schema<'s>,
    pub(super) wire: &'a [u8],
    pub(super) scratch: &'a [u8],
    pub(super) slots: &'w [Slot],
}

impl<'a> Document<'_, 'a, '_> {
    /// Exact received document.
    pub const fn encoded(&self) -> &'a [u8] {
        self.wire
    }
    /// Number of semantic nodes. The root is node zero.
    pub const fn node_count(&self) -> usize {
        self.slots.len()
    }
    /// Amount of caller scratch containing joined payloads.
    pub const fn assembled_bytes(&self) -> usize {
        self.scratch.len()
    }

    /// Constant-time index lookup in preorder (not a timing guarantee).
    pub fn node(&self, index: usize) -> Option<Node<'a>> {
        let record = self.slots.get(index)?.0?;
        let frame = record.frame?;
        let encoded = self.wire.get(frame.encoded())?;
        let value = match record.payload {
            None => None,
            Some(p) => Some(BasicValue {
                kind: p.kind,
                encoded,
                unused: p.unused,
                agreement: p.agreement,
                payload: p.bytes(self.wire, self.scratch)?,
            }),
        };
        Some(Node {
            index,
            frame,
            encoded,
            links: record.links,
            value,
        })
    }

    /// Find a field or ordinal among the immediate children only. Absent
    /// fields (including omitted defaults) return None. Flat consecutive
    /// ordinals have a direct lookup. Worst case linear in sibling count;
    /// use [Self::children] for a whole collection.
    pub fn child(&self, parent: usize, field: usize) -> Option<Node<'a>> {
        // A flat OF collection has no intervening descendants. Verify both
        // links: optional fields, SET ordering and nesting can change offsets.
        if let Some(i) = parent.checked_add(1).and_then(|i| i.checked_add(field))
            && let Some(r) = self.slots.get(i).and_then(|s| s.0.as_ref())
            && r.links.parent == Some(parent)
            && r.links.field == field
        {
            return self.node(i);
        }
        self.children(parent).find(|node| node.field() == field)
    }

    /// Immediate children in received order, or none for a leaf or unknown
    /// index. Each step skips the child's entire subtree in constant work.
    /// Walking every sibling list once is linear in the document's nodes.
    /// Like [Self::child], this runs outside the decode budget.
    pub fn children(&self, parent: usize) -> impl Iterator<Item = Node<'a>> + '_ {
        let end = self
            .slots
            .get(parent)
            .and_then(|s| s.0.as_ref())
            .map_or(0, |r| r.subtree_end);
        let mut next = parent.checked_add(1);
        core::iter::from_fn(move || {
            let i = next.take().filter(|&i| i < end)?;
            next = Some(self.slots.get(i)?.0.as_ref()?.subtree_end).filter(|&n| n > i);
            self.node(i)
        })
    }
}

#[cfg(test)]
#[test]
fn sibling_steps_stop_on_a_nonadvancing_bound() -> Result<(), crate::DecodeError> {
    use crate::{BasicType, CerLimits, DecodeLimits};
    let value = Schema::basic(BasicType::Null);
    let list = value.sequence_of(1, 1)?;
    let limits = DecodeLimits {
        framing: CerLimits {
            input_bytes: 6,
            nodes: 2,
            depth: 1,
            work: 8,
        },
        value_bytes: 0,
        work: 4,
    };
    let mut slots = [Slot::EMPTY; 2];
    let wire = b"\x30\x80\x05\0\0\0";
    list.decode_exact::<1>(wire, limits, &mut slots, &mut [])?;
    for end in [0, 1] {
        let [_, child] = &mut slots;
        child
            .0
            .as_mut()
            .ok_or(crate::DecodeError::Workspace)?
            .subtree_end = end;
        let doc = Document {
            schema: list,
            wire,
            scratch: &[],
            slots: &slots,
        };
        let mut children = doc.children(0);
        assert_eq!(children.next().map(|n| n.index()), Some(1));
        assert!(children.next().is_none());
        assert!(children.next().is_none());
    }
    Ok(())
}
