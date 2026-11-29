// Direct leaf consumer: the compatibility facades need not expose raw SIMD
// handles to offer authenticated encryption. All arguments are public fixtures.
use brynja_aead_chacha20poly1305::{mac::OneTimeKey, stream};
#[cfg(target_arch = "x86_64")]
use brynja_aead_chacha20poly1305::{mac::execution::Avx2 as Cpu, stream::ChaCha20Sse2 as Stream};
#[cfg(target_arch = "aarch64")]
use brynja_aead_chacha20poly1305::{mac::neon::Neon as Cpu, stream::ChaCha20Neon as Stream};

pub fn check(key: &[u8; 32], nonce: [u8; 12], aad: &[u8], plain: &[u8], ct: &[u8], tag: &[u8; 16]) {
    let mut last = Stream::new(key, nonce, u32::MAX - 3);
    let mut end = [0x52; 257];
    assert_eq!(
        last.apply_keystream_in_place(&mut end),
        Err(stream::Error::Exhausted)
    );
    assert_eq!(end, [0x52; 257]);
    assert_eq!(last.remaining_bytes(), 256);
    let mut expected = [0x52; 256];
    stream::ChaCha20::new(key, nonce, u32::MAX - 3)
        .apply_keystream_in_place(&mut expected)
        .unwrap();
    last.apply_keystream_in_place(&mut end[..256]).unwrap();
    assert_eq!(end[..256], expected);
    assert_eq!(last.remaining_bytes(), 0);
    assert_eq!(
        last.apply_keystream_in_place(&mut end[256..]),
        Err(stream::Error::Exhausted)
    );
    assert_eq!(end[256], 0x52);
    let mut bytes = plain.to_vec();
    let mut stream = Stream::new(key, nonce, 1);
    let (head, rest) = bytes.split_at_mut(1);
    stream.apply_keystream_in_place(head).unwrap();
    stream.apply_keystream_in_place(rest).unwrap();
    assert_eq!(bytes, ct);

    let mut cpu = Cpu::probe().unwrap();
    let mut k = [0; 32];
    stream::ChaCha20::new(key, nonce, 0)
        .apply_keystream_in_place(&mut k)
        .unwrap();
    let one = OneTimeKey::new(&mut k).unwrap();
    #[cfg(target_arch = "x86_64")]
    let mut mac = one.start_avx2(&mut cpu).unwrap();
    #[cfg(target_arch = "aarch64")]
    let mut mac = one.start_neon(&mut cpu).unwrap();
    for data in [aad, ct] {
        mac.update(data).unwrap();
        mac.update(&[0; 16][..(16 - data.len() % 16) % 16]).unwrap();
    }
    for data in [aad, ct] {
        mac.update(&u64::try_from(data.len()).unwrap().to_le_bytes())
            .unwrap();
    }
    mac.verify(tag).unwrap();
    assert_eq!(k, [0; 32]);
}
