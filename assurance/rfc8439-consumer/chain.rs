// Public RFC fixtures only. This module is compiled outside the workspace.
use brynja_aead_chacha20poly1305::{Error, Sealer, mac, stream};

pub fn chain(
    key: &[u8; 32],
    nonce: [u8; 12],
    aad: &[u8],
    plain: &[u8],
    cipher: &[u8],
    one_time: &[u8; 32],
    frame: &[u8],
    tag: &[u8; 16],
) {
    let mut derived = [0; 32];
    stream::ChaCha20::new(key, nonce, 0)
        .apply_keystream_in_place(&mut derived)
        .unwrap();
    assert_eq!(&derived, one_time);
    let mut auth = mac::OneTimeKey::new(&mut derived).unwrap().start();
    let mut encoded = Vec::new();
    for field in [aad, cipher] {
        encoded.extend_from_slice(field);
        encoded.resize(encoded.len().next_multiple_of(16), 0);
    }
    for field in [aad, cipher] {
        encoded.extend_from_slice(&u64::try_from(field.len()).unwrap().to_le_bytes());
    }
    assert_eq!(encoded, frame);
    for chunk in encoded.chunks(17) {
        auth.update(chunk).unwrap();
    }
    auth.verify(tag).unwrap();
    assert_eq!(derived, [0; 32]);

    let mut payload = plain.to_vec();
    let mut stream = stream::ChaCha20::new(key, nonce, 1);
    for part in payload.chunks_mut(63) {
        stream.apply_keystream_in_place(part).unwrap();
    }
    assert_eq!(payload, cipher);

    brynja_aead_chacha20poly1305::limits::check_last_byte(key, nonce);

    // One reservation for one RFC record. Exhaustion is a preflight failure.
    let mut tx = Sealer::from_reserved_range(
        key,
        nonce[..4].try_into().unwrap(),
        u64::from_be_bytes(nonce[4..].try_into().unwrap()),
        1,
    )
    .unwrap();
    let mut out = vec![0xa7; plain.len()];
    let mut work = vec![0x52; plain.len()];
    assert_eq!(
        tx.seal(aad, plain, &mut out, &mut work).unwrap(),
        (nonce, *tag)
    );
    assert_eq!(out, cipher);
    assert!(work.iter().all(|&v| v == 0));
    work.fill(0x52);
    assert_eq!(
        tx.seal(aad, plain, &mut out, &mut work),
        Err(Error::Exhausted)
    );
    assert_eq!(out, cipher);
    assert!(work.iter().all(|&v| v == 0x52));
}
