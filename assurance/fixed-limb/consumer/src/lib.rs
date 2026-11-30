//! Downstream no_std example. All operands are public; this is not RSA.
#![no_std]
#![forbid(unsafe_code)]

use brynja_math_fixed::{Montgomery2048, MontgomeryError, Uint2048};

/// Compute with a short public exponent and write an ordinary integer.
pub fn power(
    modulus: Uint2048,
    base: &Uint2048,
    exponent: u32,
    out: &mut Uint2048,
) -> Result<(), MontgomeryError> {
    let ctx = Montgomery2048::new(modulus)?;
    let mut input = ctx.zero_residue();
    let mut output = ctx.zero_residue();
    ctx.encode(base, &mut input)?;
    ctx.pow_public_u32(&input, exponent, &mut output)?;
    ctx.decode(&output, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small(v: u8) -> Result<Uint2048, brynja_math_fixed::WidthError> {
        let mut bytes = [0; Uint2048::BYTES];
        bytes[Uint2048::BYTES - 1] = v;
        Uint2048::from_be_bytes(&bytes)
    }

    #[test]
    fn downstream_public_contract() -> Result<(), std::boxed::Box<dyn core::error::Error>> {
        let mut out = Uint2048::from_be_bytes(&[0xa5; Uint2048::BYTES])?;
        let mut bytes = [0; Uint2048::BYTES];
        assert_eq!(
            power(small(17)?, &small(17)?, 5, &mut out),
            Err(MontgomeryError::OutOfRange)
        );
        out.write_be_bytes(&mut bytes)?;
        assert_eq!(bytes, [0xa5; Uint2048::BYTES]);
        power(small(17)?, &small(3)?, 5, &mut out)?;
        let mut expected = [0; Uint2048::BYTES];
        expected[Uint2048::BYTES - 1] = 5; // 3^5 mod 17
        out.write_be_bytes(&mut bytes)?;
        assert_eq!(bytes, expected);
        Ok(())
    }
}

#[cfg(test)]
extern crate std;
