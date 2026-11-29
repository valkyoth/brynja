// Compiled inside the no_std consumer and also executed by its host tests.
use crate::stream::{ChaCha20, Error};

pub fn check_last_byte(key: &[u8; 32], nonce: [u8; 12]) {
    let mut last = ChaCha20::new(key, nonce, u32::MAX);
    last.apply_keystream_in_place(&mut [0; 63]).unwrap();
    let mut dst = [0xa6; 2];
    assert_eq!(
        last.apply_keystream(&[0; 2], &mut dst),
        Err(Error::Exhausted)
    );
    assert_eq!(dst, [0xa6; 2]);
    assert_eq!(last.remaining_bytes(), 1);
    last.apply_keystream_in_place(&mut dst[..1]).unwrap();
    assert_eq!(last.remaining_bytes(), 0);
}
