//! X.690 §8.5; ISO 6093:1985 §§6–8. Never round through a native float.
use brynja_encoding_asn1::number;

/// Base of the exponent in a binary REAL encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RealBase {
    /// Two.
    Two,
    /// Eight.
    Eight,
    /// Sixteen.
    Sixteen,
}

/// Decimal representation selected by the first REAL contents octet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecimalForm {
    /// Integer notation.
    Nr1,
    /// Explicit decimal mark.
    Nr2,
    /// Explicit decimal mark and exponent.
    Nr3,
}

/// Exact REAL components. No implied normalization of the significand.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum Real<'a> {
    /// Empty contents.
    PlusZero,
    /// Negative zero.
    MinusZero,
    /// Positive infinity.
    PlusInfinity,
    /// Negative infinity.
    MinusInfinity,
    /// Not a number.
    NotANumber,
    /// Sign times `mantissa * 2^scale * base^exponent`.
    Binary {
        /// True for a negative value.
        negative: bool,
        /// Unsigned big-endian magnitude, possibly with leading zeroes.
        mantissa: &'a [u8],
        /// Binary scaling factor from zero to three.
        scale: u8,
        /// Base used by the sender.
        base: RealBase,
        /// Signed big-endian two's complement.
        exponent: &'a [u8],
    },
    /// Decimal digits, retaining all transmitted precision.
    Decimal {
        /// Representation selected by the sender.
        form: DecimalForm,
        /// True for a negative value.
        negative: bool,
        /// Integral digits; may be empty when a fraction is present.
        whole: &'a [u8],
        /// Fraction digits; may be empty.
        fraction: &'a [u8],
        /// Exponent field including its optional sign, only for NR3.
        exponent: Option<&'a [u8]>,
    },
}

pub(super) fn parse(bytes: &[u8]) -> Option<Real<'_>> {
    match bytes {
        [] => Some(Real::PlusZero),
        [0x40] => Some(Real::PlusInfinity),
        [0x41] => Some(Real::MinusInfinity),
        [0x42] => Some(Real::NotANumber),
        [0x43] => Some(Real::MinusZero),
        [code @ 1..=3, field @ ..] => decimal(*code, field),
        [code @ 0x80..=0xff, tail @ ..] => binary(*code, tail),
        _ => None,
    }
}

fn binary(code: u8, tail: &[u8]) -> Option<Real<'_>> {
    let base = match (code >> 4) & 3 {
        0 => RealBase::Two,
        1 => RealBase::Eight,
        2 => RealBase::Sixteen,
        _ => return None,
    };
    let (exponent, mantissa) = match code & 3 {
        3 => {
            let (&len, body) = tail.split_first()?;
            let (exp, rest) = body.split_at_checked(usize::from(len))?;
            // Only the explicit-width form prohibits redundant sign bits.
            if !number::minimal_integer(exp) {
                return None;
            }
            (exp, rest)
        }
        n => tail.split_at_checked(usize::from(n).checked_add(1)?)?,
    };
    mantissa.iter().any(|&b| b != 0).then_some(Real::Binary {
        negative: code & 0x40 != 0,
        mantissa,
        scale: (code >> 2) & 3,
        base,
        exponent,
    })
}

fn unsigned(bytes: &[u8]) -> &[u8] {
    match bytes {
        [b'+' | b'-', tail @ ..] => tail,
        _ => bytes,
    }
}

fn decimal(code: u8, bytes: &[u8]) -> Option<Real<'_>> {
    let field = bytes.get(bytes.iter().position(|&b| b != b' ')?..)?;
    let negative = field.starts_with(b"-");
    let digits = unsigned(field);
    let form = match code {
        1 => DecimalForm::Nr1,
        2 => DecimalForm::Nr2,
        _ => DecimalForm::Nr3,
    };
    let (significand, exponent) = if form == DecimalForm::Nr3 {
        let i = digits.iter().position(|&b| matches!(b, b'e' | b'E'))?;
        let (left, tail) = digits.split_at(i);
        let (_, exp) = tail.split_first()?;
        let n = unsigned(exp);
        // ISO 6093 §8.3 requires '+' for zero; BER still permits extra digits.
        if n.is_empty()
            || !n.iter().all(u8::is_ascii_digit)
            || (n.iter().all(|&b| b == b'0') && !exp.starts_with(b"+"))
        {
            return None;
        }
        (left, Some(exp))
    } else {
        (digits, None)
    };
    let (whole, fraction) = if form == DecimalForm::Nr1 {
        (significand, &[][..])
    } else {
        let i = significand.iter().position(|&b| matches!(b, b',' | b'.'))?;
        let (left, tail) = significand.split_at(i);
        (left, tail.split_first()?.1)
    };
    // X.690 requires a distinct encoding for either zero, regardless of base.
    let mut nonzero = false;
    for &d in whole.iter().chain(fraction) {
        if !d.is_ascii_digit() {
            return None;
        }
        nonzero |= d != b'0';
    }
    nonzero.then_some(Real::Decimal {
        form,
        negative,
        whole,
        fraction,
        exponent,
    })
}
