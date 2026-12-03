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
