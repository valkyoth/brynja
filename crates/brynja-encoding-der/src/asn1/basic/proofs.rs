use super::*;

// For all two-byte inputs and all caller ceilings, test the actual constructors.
#[kani::proof]
#[kani::unwind(4)]
fn two_octet_budget_and_normalization() {
    let bytes: [u8; 2] = kani::any();
    let ceiling: usize = kani::any();
    let [first, last] = bytes;
    let normalized = BasicValue::normalize_integer(&bytes, ceiling);
    assert_eq!(normalized.is_ok(), ceiling >= bytes.len());
    if let Ok(value) = normalized {
        let fits = i8::try_from(i16::from_be_bytes(bytes)).is_ok();
        if fits {
            assert_eq!(value.contents(), &[last]);
        } else {
            assert_eq!(value.contents(), &bytes);
        }
    }
    assert_eq!(
        BasicType::RelativeOid
            .from_contents(&bytes, ceiling)
            .is_ok(),
        ceiling >= bytes.len() && first != 128 && last < 128
    );
}

// Use numeric range tests independent of the production sign-octet rules.
#[kani::proof]
#[kani::unwind(5)]
fn three_octet_signed_and_unsigned_normalization() {
    let bytes: [u8; 3] = kani::any();
    let [a, b, c] = bytes;
    let signed = i32::from_be_bytes([if a < 128 { 0 } else { 255 }, a, b, c]);
    let minimum: &[u8] = if i8::try_from(signed).is_ok() {
        &[c]
    } else if i16::try_from(signed).is_ok() {
        &[b, c]
    } else {
        &bytes
    };
    assert_eq!(
        BasicValue::normalize_integer(&bytes, 3).map(BasicValue::contents),
        Ok(minimum)
    );
    let positive = u32::from_be_bytes([0, a, b, c]);
    let extended = [0, a, b, c];
    let unsigned: &[u8] = match positive {
        0..=127 => &[c],
        128..=32767 => &[b, c],
        32768..=8388607 => &bytes,
        _ => &extended,
    };
    let mut stage = [0xa5; 4];
    assert_eq!(
        BasicValue::unsigned_integer(&bytes, 4, &mut stage).map(BasicValue::contents),
        Ok(unsigned)
    );
}
