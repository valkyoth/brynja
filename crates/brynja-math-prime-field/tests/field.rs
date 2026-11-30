//! Public field input boundaries and independent full-width arithmetic vectors.
use brynja_core::Choice;
use brynja_math_prime_field::Fp25519;

type Error = Box<dyn std::error::Error>;

fn hex<const N: usize>(s: &str) -> Result<[u8; N], Error> {
    let (pairs, tail) = s.as_bytes().as_chunks::<2>();
    if !tail.is_empty() || pairs.len() != N {
        return Err("bad fixture width".into());
    }
    let mut out = [0; N];
    for (dst, pair) in out.iter_mut().zip(pairs) {
        *dst = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(out)
}

#[test]
fn strict_encoding() {
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    assert_eq!(Fp25519::MODULUS_LE, p);
    for last in 0xed..=0xff {
        p[0] = last;
        assert!(Fp25519::from_canonical_le(&p).is_none());
    }
    let mut high_bit = [0; 32];
    high_bit[31] = 0x80;
    assert!(Fp25519::from_canonical_le(&high_bit).is_none());
    assert!(Fp25519::from_canonical_le(&[0xff; 32]).is_none());
    assert_eq!(Fp25519::zero().as_le_bytes(), &[0; 32]);
    let mut one = [0; 32];
    one[0] = 1;
    assert_eq!(Fp25519::one().as_le_bytes(), &one);
}

#[test]
fn differential() -> Result<(), Error> {
    let fixture = include_str!("data/fp25519.txt");
    assert_eq!(fixture.lines().count(), 30);
    for row in fixture.lines() {
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        let [a, b, w, sum, diff, prod, sq, red] = fields.as_slice() else {
            return Err("bad field count".into());
        };
        let (x, y) = (hex(a)?, hex(b)?);
        let a = Fp25519::from_canonical_le(&x).ok_or("bad a")?;
        let b = Fp25519::from_canonical_le(&y).ok_or("bad b")?;
        assert_eq!(a.as_le_bytes(), &x);
        assert_eq!(a.ct_eq(&b).expose_public(), x == y);
        assert_eq!(Fp25519::select(&a, &b, Choice::FALSE).as_le_bytes(), &x);
        assert_eq!(Fp25519::select(&a, &b, Choice::TRUE).as_le_bytes(), &y);
        for (actual, expected) in [
            (a.add(&b), sum),
            (a.sub(&b), diff),
            (a.multiply(&b), prod),
            (a.square(), sq),
            (Fp25519::reduce_wide_le(&hex(w)?), red),
        ] {
            assert_eq!(actual.as_le_bytes(), &hex(expected)?);
        }
    }
    Ok(())
}
