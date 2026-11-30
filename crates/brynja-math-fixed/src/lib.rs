//! Internal fixed-width unsigned arithmetic. Widths are selected by the
//! caller's type, not by inspecting the input. These are storage capacities,
//! not validated RSA moduli, key formats, or private-key operations.
#![no_std]
#![forbid(unsafe_code)]

mod uint;

pub use brynja_core::{Choice, ConstantTimeEq};
pub use uint::montgomery::MontgomeryError;
#[cfg(feature = "secret-exponent")]
pub use uint::montgomery::secret::SecretPowerError;

/// Montgomery context with a 2048-bit storage capacity.
pub type Montgomery2048 = uint::montgomery::Montgomery<64>;
/// Montgomery context with a 3072-bit storage capacity.
pub type Montgomery3072 = uint::montgomery::Montgomery<96>;
/// Montgomery context with a 4096-bit storage capacity.
pub type Montgomery4096 = uint::montgomery::Montgomery<128>;

/// Context-bound 2048-bit Montgomery representation, not an ordinary integer.
///
/// ```compile_fail,E0308
/// use brynja_math_fixed::{Montgomery2048, Uint2048};
/// fn wrong(ctx: &Montgomery2048, ordinary: &Uint2048, out: &mut Uint2048) {
///     let _ = ctx.decode(ordinary, out);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use brynja_math_fixed::{Montgomery2048, Residue2048};
/// fn double_encode(ctx: &Montgomery2048, r: &Residue2048<'_>, out: &mut Residue2048<'_>) {
///     let _ = ctx.encode(r, out);
/// }
/// ```
pub type Residue2048<'m> = uint::montgomery::Residue<'m, 64>;
/// Context-bound 3072-bit Montgomery representation.
pub type Residue3072<'m> = uint::montgomery::Residue<'m, 96>;
/// Context-bound 4096-bit Montgomery representation.
pub type Residue4096<'m> = uint::montgomery::Residue<'m, 128>;

/// Arithmetic capacities admitted for a *public* modulus size. Selecting
/// storage does not validate an RSA key, scheme or cryptographic strength.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaWidth {
    /// 256 octets.
    Bits2048,
    /// 384 octets.
    Bits3072,
    /// 512 octets.
    Bits4096,
}

impl RsaWidth {
    /// Exact number of big-endian bytes occupied by the selected type.
    pub const fn bytes(self) -> usize {
        match self {
            Self::Bits2048 => Uint2048::BYTES,
            Self::Bits3072 => Uint3072::BYTES,
            Self::Bits4096 => Uint4096::BYTES,
        }
    }

    /// Select an exact supported bit width. Never round up untrusted lengths.
    pub const fn from_modulus_bits(bits: usize) -> Result<Self, WidthError> {
        match bits {
            Uint2048::BITS => Ok(Self::Bits2048),
            Uint3072::BITS => Ok(Self::Bits3072),
            Uint4096::BITS => Ok(Self::Bits4096),
            _ => Err(WidthError),
        }
    }
}

/// Unsigned integer with 2048 bits of storage.
pub type Uint2048 = uint::Uint<64>;
/// Unsigned integer with 3072 bits of storage.
pub type Uint3072 = uint::Uint<96>;
/// Unsigned integer with 4096 bits of storage.
pub type Uint4096 = uint::Uint<128>;

/// Unsupported public capacity or incorrect fixed-width encoding length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WidthError;

impl core::fmt::Display for WidthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("unsupported fixed integer width")
    }
}

impl core::error::Error for WidthError {}
