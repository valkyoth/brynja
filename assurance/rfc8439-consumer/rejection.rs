//! Packaged opener contract; use the selected portable or paired public API.
use brynja_aead_chacha20poly1305::{Error, Opener};

pub fn check(key: &[u8; 32], nonce: [u8; 12], aad: &[u8], ct: &[u8], tag: &[u8; 16]) {
    let open = Opener::new(key);
    #[cfg(feature = "paired-consumer")]
    let mut pair = brynja_aead_chacha20poly1305::execution::Pair::probe().unwrap();
    #[cfg(feature = "paired-consumer")]
    let mut open = open.with_pair(&mut pair).unwrap();

    assert!(
        !ct.is_empty() && !aad.is_empty(),
        "controls require nonempty RFC inputs"
    );
    for in_place in [false, true] {
        let mut run = |n, a: &[u8], c: &[u8], dst_len, work_len, error| {
            let mut dst = if in_place {
                c.to_vec()
            } else {
                vec![0xaa; dst_len]
            };
            let before = dst.clone();
            let mut work = vec![0xb7; work_len];
            let result = if in_place {
                open.open_in_place(n, a, tag, &mut dst, &mut work)
            } else {
                open.open(n, a, tag, c, &mut dst, &mut work)
            };
            assert_eq!(result, Err(error));
            assert_eq!(dst, before);
            let expected = if error == Error::Length { 0xb7 } else { 0 };
            assert!(work.iter().all(|&byte| byte == expected));
        };
        run(nonce, aad, ct, ct.len(), ct.len() - 1, Error::Length);
        run(nonce, aad, ct, ct.len(), ct.len() + 1, Error::Length);
        if !in_place {
            run(nonce, aad, ct, ct.len() - 1, ct.len(), Error::Length);
            run(nonce, aad, ct, ct.len() + 1, ct.len(), Error::Length);
        }
        let mut other = nonce;
        other[0] ^= 1;
        run(other, aad, ct, ct.len(), ct.len(), Error::Authentication);
        let mut a = aad.to_vec();
        a[0] ^= 1;
        run(nonce, &a, ct, ct.len(), ct.len(), Error::Authentication);
        let mut padded = aad.to_vec();
        padded.push(0);
        run(
            nonce,
            &padded,
            ct,
            ct.len(),
            ct.len(),
            Error::Authentication,
        );
        let mut c = ct.to_vec();
        *c.last_mut().unwrap() ^= 1;
        run(nonce, aad, &c, ct.len(), ct.len(), Error::Authentication);
    }
}
