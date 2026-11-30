use super::{Montgomery, Residue, Uint};
use brynja_core::{OwnedSecretRegion, SecretRegionInitialization};

/// Value-free failure from the internal secret-exponent operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretPowerError {
    /// Exponent or destination length did not match the public storage width.
    Width,
    /// The public base belongs to a different Montgomery context.
    ContextMismatch,
    /// The destination's guarded initialization could not complete.
    SecretMemory,
}

impl core::fmt::Display for SecretPowerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Width => "incorrect exponent or output width",
            Self::ContextMismatch => "Montgomery context mismatch",
            Self::SecretMemory => "secret output initialization failed",
        })
    }
}
impl core::error::Error for SecretPowerError {}

impl<const N: usize> Montgomery<N> {
    /// Compute with a public modulus and public encoded base, borrowing the
    /// entire big-endian exponent without trimming or copying it into a Uint.
    /// The result is an ordinary big-endian integer in a clearing output
    /// guard. The caller still owns and must protect the exponent and any
    /// copies it makes of the result. Zero exponent returns one.
    ///
    /// Wrong widths and foreign bases leave the destination unchanged.
    /// After admission, the destination clears on unwinding or guard drop.
    /// Unpublished arithmetic only: no timing qualification, private CRT
    /// parameters, blinding, fault protection or RSA private-key operation.
    pub fn pow_secret_be<'out>(
        &self,
        base: &Residue<'_, N>,
        exponent: &[u8],
        output: &'out mut [u8],
    ) -> Result<OwnedSecretRegion<'out>, SecretPowerError> {
        if exponent.len() != Uint::<N>::BYTES || output.len() != Uint::<N>::BYTES {
            return Err(SecretPowerError::Width);
        }
        self.check_context(base)
            .map_err(|_| SecretPowerError::ContextMismatch)?;
        self.secret_output(base, exponent.iter().copied(), output)
    }

    fn secret_output<'out>(
        &self,
        base: &Residue<'_, N>,
        bytes: impl Iterator<Item = u8>,
        output: &'out mut [u8],
    ) -> Result<OwnedSecretRegion<'out>, SecretPowerError> {
        let mut guard = SecretRegionInitialization::begin(output)
            .map_err(|_| SecretPowerError::SecretMemory)?;
        let mut encoded = Uint::zero();
        self.power_into(base, bytes, &mut encoded);
        let mut ordinary = Uint::zero();
        // Decode with high=0, so T < mR without inspecting the secret result.
        self.reduce_bounded(&mut encoded, &mut Uint::zero(), &mut ordinary);
        let bytes = ordinary.words.as_flattened_mut();
        bytes.reverse(); // little-endian limbs and bytes -> ordinary big-endian
        guard
            .write(bytes)
            .map_err(|_| SecretPowerError::SecretMemory)?;
        guard.finish().map_err(|_| SecretPowerError::SecretMemory)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn interrupted_power_clears_destination() -> Result<(), super::super::MontgomeryError> {
        let ctx = Montgomery::new(Uint {
            words: [17u32.to_le_bytes()],
        })?;
        let base = ctx.zero_residue();
        let mut output = [0xa5; 4];
        let mut steps = 0u8;
        let result = catch_unwind(AssertUnwindSafe(|| {
            let stream = [0, 1, 2, 3].into_iter().inspect(|_| {
                steps = steps.wrapping_add(1);
                assert_ne!(steps, 3, "test interruption");
            });
            drop(ctx.secret_output(&base, stream, &mut output));
        }));
        assert!(result.is_err());
        assert_eq!(steps, 3);
        assert_eq!(output, [0; 4]);
        Ok(())
    }
}
