use crate::Fp25519;
use brynja_core::clear_owned_region;

/// Failure to invert a batch of public field elements.
#[derive(Debug, PartialEq, Eq)]
pub enum BatchInvertError {
    /// The caller must supply exactly one workspace element per value.
    WorkspaceLength,
    /// At least one value was zero. No inverse was released.
    ZeroInput,
}

struct Workspace<'a>(&'a mut [Fp25519]);

impl Drop for Workspace<'_> {
    fn drop(&mut self) {
        for element in &mut *self.0 {
            let _ = clear_owned_region(&mut element.0);
        }
    }
}

impl Fp25519 {
    /// Invert a batch of public field elements in place with one inversion.
    ///
    /// An empty batch succeeds with empty workspace. A length mismatch leaves
    /// both slices untouched. Otherwise workspace is cleared on return or
    /// unwind. A zero anywhere rejects the whole batch without changing values.
    /// No allocation, private-input timing guarantee, or zero-skipping mode.
    pub fn batch_invert(
        values: &mut [Self],
        workspace: &mut [Self],
    ) -> Result<(), BatchInvertError> {
        if workspace.len() != values.len() {
            return Err(BatchInvertError::WorkspaceLength);
        }
        if values.is_empty() {
            return Ok(());
        }
        let scratch = Workspace(workspace);
        let mut product = Self::one();
        for (prefix, value) in scratch.0.iter_mut().zip(values.iter()) {
            let next = product.multiply(value);
            *prefix = product;
            product = next;
        }
        // A product in this field is zero iff some factor is zero.
        let mut reciprocal = product.invert().ok_or(BatchInvertError::ZeroInput)?;
        for (slot, value) in scratch.0.iter_mut().zip(values.iter()).rev() {
            // Before step i, reciprocal = 1/(v[0] * ... * v[i]).
            let inverse = reciprocal.multiply(slot);
            reciprocal = reciprocal.multiply(value);
            *slot = inverse;
        }
        // The inverse of every value exists and is staged. Lengths match.
        values.swap_with_slice(scratch.0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn workspace_guard_clears_on_unwind() {
        let mut slots = [Fp25519::one(), Fp25519::one()];
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = Workspace(&mut slots);
            std::panic::resume_unwind(std::boxed::Box::new(()));
        }));
        assert!(result.is_err());
        assert!(slots.iter().all(|v| v.as_le_bytes() == &[0; 32]));
    }
}
