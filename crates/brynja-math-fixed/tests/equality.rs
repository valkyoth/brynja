//! Full-width equality decisions for differences in every bit position.
use brynja_math_fixed::{Choice, ConstantTimeEq, Uint2048, Uint3072, Uint4096, WidthError};

macro_rules! equality_suite {
    ($test:ident, $compare:ident, $ty:ty) => {
        // Keep the three real consumers identifiable in the optimized test
        // executable for the scoped x86-64 barrier-operand inspection.
        #[inline(never)]
        fn $compare(left: &$ty, right: &$ty) -> Choice {
            left.ct_eq(right)
        }

        #[test]
        fn $test() -> Result<(), WidthError> {
            let left_bytes = [0xa5; <$ty>::BYTES];
            let left = <$ty>::from_be_bytes(&left_bytes)?;
            let mut right = <$ty>::zero();
            let mut bytes = left_bytes;
            right.assign_be_bytes(&bytes)?;
            assert!($compare(&left, &right).expose_public());

            for offset in 0..bytes.len() {
                for bit in 0..8 {
                    let mask = 1_u8 << bit;
                    *bytes.get_mut(offset).ok_or(WidthError)? ^= mask;
                    right.assign_be_bytes(&bytes)?;
                    assert!(!$compare(&left, &right).expose_public());
                    *bytes.get_mut(offset).ok_or(WidthError)? ^= mask;
                }
            }
            right.assign_be_bytes(&bytes)?;
            assert!($compare(&right, &left).expose_public());
            Ok(())
        }
    };
}

equality_suite!(equality_2048, compare_2048, Uint2048);
equality_suite!(equality_3072, compare_3072, Uint3072);
equality_suite!(equality_4096, compare_4096, Uint4096);
