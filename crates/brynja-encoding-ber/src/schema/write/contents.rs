//! Public content constructors. Scratch is separate from the final output.
use super::{DecodeError, Error, Input, LENGTH};
use crate::{DecimalForm, Real, RealBase};
use brynja_encoding_asn1::number;

const INVALID: Error = Error::Validation(DecodeError::Contents);

// Return borrowed slices only. Both output routes use the same normalization,
// but private bytes never pass through a public Input or ordinary scratch.
pub(in crate::schema) fn signed_digits(mut bytes: &[u8]) -> Result<&[u8], Error> {
    while let [first, second, ..] = bytes {
        if !number::redundant_sign(*first, *second) {
            break;
        }
        bytes = bytes.get(1..).ok_or(INVALID)?;
    }
    if bytes.is_empty() {
        Err(INVALID)
    } else {
        Ok(bytes)
    }
}

pub(in crate::schema) fn magnitude(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    if bytes.is_empty() {
        return Err(INVALID);
    }
    let Some(start) = bytes.iter().position(|&b| b != 0) else {
        return Ok((&[], &[0]));
    };
    let digits = bytes.get(start..).ok_or(INVALID)?;
    let sign: &[u8] = if matches!(digits.first(), Some(128..=255)) {
        &[0]
    } else {
        &[]
    };
    Ok((sign, digits))
}

impl<'a> Input<'a> {
    /// BOOLEAN contents. Chooses FF for true and 00 for false. To keep a
    /// specific nonzero octet, use [Self::Primitive] instead.
    pub const fn boolean(value: bool) -> Self {
        Self::Primitive(if value { &[255] } else { &[0] })
    }

    /// INTEGER or ENUMERATED contents from signed big-endian bytes of
    /// any width, removing redundant sign octets. Rejects empty input.
    pub fn signed(bytes: &'a [u8]) -> Result<Self, Error> {
        Ok(Self::Primitive(signed_digits(bytes)?))
    }

    /// INTEGER or ENUMERATED contents from a nonempty unsigned magnitude.
    /// Use up to one more scratch byte than the input for a positive sign.
    pub fn unsigned(bytes: &[u8], scratch: &'a mut [u8]) -> Result<Self, Error> {
        let (sign, digits) = magnitude(bytes)?;
        // Preserve the public constructor's scratch-free representation of zero.
        if digits == [0] {
            return Ok(Self::Primitive(&[0]));
        }
        Ok(Self::Primitive(join(&[sign, digits], scratch)?))
    }

    /// Primitive BIT STRING contents. Does not change the unused low bits.
    pub fn bits(data: &[u8], unused: u8, scratch: &'a mut [u8]) -> Result<Self, Error> {
        if unused > 7 || (data.is_empty() && unused != 0) {
            return Err(INVALID);
        }
        Ok(Self::Primitive(join(&[&[unused], data], scratch)?))
    }

    /// Pack OBJECT IDENTIFIER arcs, including root 2 followed by u64::MAX.
    /// Use [Self::Primitive] for arcs larger than u64. Each arc contributes
    /// at most ten octets. No first-pair truncation or wrapping.
    pub fn oid(arcs: &[u64], scratch: &'a mut [u8]) -> Result<Self, Error> {
        let [first, second, rest @ ..] = arcs else {
            return Err(INVALID);
        };
        if *first > 2 || (*first < 2 && *second >= 40) {
            return Err(INVALID);
        }
        let pair = u128::from(*first)
            .checked_mul(40)
            .and_then(|n| n.checked_add(u128::from(*second)))
            .ok_or(LENGTH)?;
        pack(Some(pair), rest, scratch)
    }

    /// Pack independent RELATIVE-OID arcs, with no first-pair rule.
    pub fn relative_oid(arcs: &[u64], scratch: &'a mut [u8]) -> Result<Self, Error> {
        if arcs.is_empty() {
            return Err(INVALID);
        }
        pack(None, arcs, scratch)
    }
}

fn pack<'a>(head: Option<u128>, rest: &[u64], scratch: &'a mut [u8]) -> Result<Input<'a>, Error> {
    let groups = head.into_iter().chain(rest.iter().copied().map(u128::from));
    let mut dst = &mut *scratch;
    for arc in groups {
        // The largest packed value is 2^64 + 79, so ten digits suffice.
        let mut started = false;
        for shift in (0..=63).rev().step_by(7) {
            let digit = u8::try_from((arc >> shift) & 127).map_err(|_| LENGTH)?;
            if started || digit != 0 || shift == 0 {
                let (byte, tail) = dst.split_first_mut().ok_or(Error::Workspace)?;
                *byte = if shift == 0 { digit } else { digit | 128 };
                started = true;
                dst = tail;
            }
        }
    }
    let remaining = dst.len();
    let n = scratch.len().checked_sub(remaining).ok_or(LENGTH)?;
    Ok(Input::Primitive(scratch.get(..n).ok_or(LENGTH)?))
}

fn join<'a>(fields: &[&[u8]], scratch: &'a mut [u8]) -> Result<&'a [u8], Error> {
    let len = fields
        .iter()
        .try_fold(0usize, |n, field| n.checked_add(field.len()).ok_or(LENGTH))?;
    let out = scratch.get_mut(..len).ok_or(Error::Workspace)?;
    let mut dst = &mut *out;
    for field in fields {
        let (prefix, rest) = dst.split_at_mut_checked(field.len()).ok_or(LENGTH)?;
        prefix.copy_from_slice(field);
        dst = rest;
    }
    Ok(out)
}

impl Real<'_> {
    /// Build public REAL input from exact parts without floating-point
    /// arithmetic. Uses the supplied exponent width and mantissa. Decimal
    /// digits keep their precision; chooses a period, uppercase E, no
    /// initial spaces or positive mantissa sign. Use [Input::Primitive]
    /// to retain another valid spelling. Scratch may change on error.
    pub fn encode<'a>(self, scratch: &'a mut [u8]) -> Result<Input<'a>, Error> {
        let body = match self {
            Self::PlusZero => &[][..],
            Self::MinusZero => &[0x43],
            Self::PlusInfinity => &[0x40],
            Self::MinusInfinity => &[0x41],
            Self::NotANumber => &[0x42],
            Self::Binary {
                negative,
                mantissa,
                scale,
                base,
                exponent,
            } => {
                let width = u8::try_from(exponent.len()).map_err(|_| INVALID)?;
                if width == 0 || scale > 3 {
                    return Err(INVALID);
                }
                let base_bits = match base {
                    RealBase::Two => 0,
                    RealBase::Eight => 16,
                    RealBase::Sixteen => 32,
                };
                let sign = if negative { 0xc0 } else { 0x80 };
                let first = sign | base_bits | (scale << 2) | width.saturating_sub(1).min(3);
                let extra = if width > 3 {
                    core::slice::from_ref(&width)
                } else {
                    &[]
                };
                join(&[&[first], extra, exponent, mantissa], scratch)?
            }
            Self::Decimal {
                form,
                negative,
                whole,
                fraction,
                exponent,
            } => {
                if !whole.iter().chain(fraction).all(u8::is_ascii_digit) {
                    return Err(INVALID);
                }
                let (code, dot, marker) = match (form, exponent) {
                    (DecimalForm::Nr1, None) if fraction.is_empty() => {
                        (1, b"".as_slice(), b"".as_slice())
                    }
                    (DecimalForm::Nr2, None) => (2, b".".as_slice(), b"".as_slice()),
                    (DecimalForm::Nr3, Some(_)) => (3, b".".as_slice(), b"E".as_slice()),
                    _ => return Err(INVALID),
                };
                let sign = if negative { b"-".as_slice() } else { b"" };
                join(
                    &[
                        &[code],
                        sign,
                        whole,
                        dot,
                        fraction,
                        marker,
                        exponent.unwrap_or_default(),
                    ],
                    scratch,
                )?
            }
        };
        crate::basic::real::parse(body).ok_or(INVALID)?;
        Ok(Input::Primitive(body))
    }
}
