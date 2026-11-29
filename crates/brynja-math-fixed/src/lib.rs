//! Internal fixed-width unsigned arithmetic. Widths are selected by the
//! caller's type, not by inspecting the input. These are storage capacities,
//! not validated RSA moduli, key formats, or private-key operations.
#![no_std]
#![forbid(unsafe_code)]

mod uint;

pub use brynja_core::ConstantTimeEq;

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
    /// Select an exact supported bit width. Never round up untrusted lengths.
    pub const fn from_modulus_bits(bits: usize) -> Result<Self, WidthError> {
        match bits {
            2048 => Ok(Self::Bits2048),
            3072 => Ok(Self::Bits3072),
            4096 => Ok(Self::Bits4096),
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
#[derive(Debug, PartialEq, Eq)]
pub struct WidthError;
