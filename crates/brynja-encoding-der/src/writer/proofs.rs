//! Bounded proofs for public framing; no typed-value or target timing claim.
use super::*;

fn limits() -> DerLimits {
    DerLimits::builder()
        .input_bytes(usize::MAX)
        .unwrap()
        .depth(2)
        .unwrap()
        .nodes(4)
        .unwrap()
        .children(4)
        .unwrap()
        .identifier_octets(11)
        .unwrap()
        .length_octets(9)
        .unwrap()
        .value_bytes(usize::MAX)
        .unwrap()
        .work(usize::MAX)
        .unwrap()
        .build()
        .unwrap()
}

#[kani::proof]
#[kani::unwind(16)]
fn exact_header_size_or_overflow() {
    let tag: u64 = kani::any();
    let size: usize = kani::any();
    let id = if tag < 31 {
        1
    } else {
        1 + (64 - tag.leading_zeros()).div_ceil(7) as usize
    };
    let len = if size < 128 {
        1
    } else {
        1 + (usize::BITS - size.leading_zeros()).div_ceil(8) as usize
    };
    let plan = DerFramePlan::<2>::measure(TagClass::Private, tag, kani::any(), size, limits());
    match (size.checked_add(id + len), plan) {
        (Some(expected), Ok(p)) => assert_eq!(p.encoded_len(), expected),
        (None, Err(DerWriteError::Framing(DerError::LengthOverflow))) => {}
        _ => assert!(false),
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn short_constructed_commit_is_atomic() {
    let body: [u8; 3] = kani::any();
    let original: [u8; 5] = kani::any();
    let mut output = original;
    let plan =
        DerFramePlan::<2>::measure(TagClass::Universal, 16, true, body.len(), limits()).unwrap();
    let size: usize = kani::any();
    kani::assume(size <= output.len());
    let result = plan.write_exact(&body, &mut output[..size]);
    if result.is_err() {
        assert_eq!(output, original);
    } else {
        assert_eq!(size, 5);
        assert_eq!(output, [0x30, 3, body[0], body[1], body[2]]);
    }
}
