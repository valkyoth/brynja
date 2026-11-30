//! Public field input boundaries and independent full-width arithmetic vectors.
use brynja_core::Choice;
use brynja_math_prime_field::{BatchInvertError, Fp25519};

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
fn batch_matches_independent_inverse_encodings() -> Result<(), Error> {
    let mut values = Vec::new();
    let mut expected = Vec::new();
    for row in include_str!("data/fp25519.txt").lines() {
        let mut fields = row.split_ascii_whitespace();
        let input = hex(fields.next().ok_or("missing input")?)?;
        let inverse = fields.nth(7).ok_or("missing inverse")?;
        if inverse != "-" {
            values.push(Fp25519::from_canonical_le(&input).ok_or("noncanonical input")?);
            expected.push(hex::<32>(inverse)?);
        }
    }
    assert_eq!(values.len(), 28);
    let mut workspace: Vec<_> = values.iter().map(|_| Fp25519::one()).collect();
    assert_eq!(Fp25519::batch_invert(&mut values, &mut workspace), Ok(()));
    for (value, inverse) in values.iter().zip(expected) {
        assert_eq!(value.as_le_bytes(), &inverse);
    }
    assert!(workspace.iter().all(|v| v.as_le_bytes() == &[0; 32]));
    Ok(())
}

#[test]
fn batch_boundaries_and_failure_atomicity() -> Result<(), Error> {
    assert_eq!(Fp25519::batch_invert(&mut [], &mut []), Ok(()));
    let mut single = [Fp25519::one()];
    let mut scratch = [Fp25519::one()];
    assert_eq!(Fp25519::batch_invert(&mut single, &mut scratch), Ok(()));
    assert_eq!(single[0].as_le_bytes(), Fp25519::one().as_le_bytes());
    assert_eq!(scratch[0].as_le_bytes(), &[0; 32]);
    for index in 0..3 {
        let mut values = [Fp25519::one(), Fp25519::one(), Fp25519::one()];
        *values.get_mut(index).ok_or("bad zero position")? = Fp25519::zero();
        let original = values.each_ref().map(|v| *v.as_le_bytes());
        let mut slots: [Fp25519; 4] = core::array::from_fn(|_| Fp25519::one());
        for n in [2, 4] {
            assert_eq!(
                Fp25519::batch_invert(&mut values, slots.get_mut(..n).ok_or("bad workspace size")?),
                Err(BatchInvertError::WorkspaceLength)
            );
            assert!(
                slots
                    .iter()
                    .all(|v| v.as_le_bytes() == Fp25519::one().as_le_bytes())
            );
            assert_eq!(values.each_ref().map(|v| *v.as_le_bytes()), original);
        }
        assert_eq!(
            Fp25519::batch_invert(&mut values, &mut slots[..3]),
            Err(BatchInvertError::ZeroInput)
        );
        assert_eq!(values.each_ref().map(|v| *v.as_le_bytes()), original);
        assert!(slots[..3].iter().all(|v| v.as_le_bytes() == &[0; 32]));
        assert_eq!(slots[3].as_le_bytes(), Fp25519::one().as_le_bytes());
    }
    Ok(())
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
        let [
            a,
            b,
            w,
            sum,
            diff,
            prod,
            sq,
            red,
            inverse,
            even_root,
            nonsquare,
        ] = fields.as_slice()
        else {
            return Err("bad field count".into());
        };
        let (x, y) = (hex(a)?, hex(b)?);
        let a = Fp25519::from_canonical_le(&x).ok_or("bad a")?;
        let b = Fp25519::from_canonical_le(&y).ok_or("bad b")?;
        let expected = if *inverse == "-" {
            None
        } else {
            Some(hex(inverse)?)
        };
        assert_eq!(
            a.invert().as_ref().map(Fp25519::as_le_bytes),
            expected.as_ref()
        );
        assert_eq!(a.as_le_bytes(), &x);
        let square = Fp25519::from_canonical_le(&hex(sq)?).ok_or("bad square")?;
        let root = square.sqrt().ok_or("square rejected")?;
        assert_eq!(root.as_le_bytes(), &hex(even_root)?);
        assert_eq!(root.square().as_le_bytes(), square.as_le_bytes());
        let nonsquare = Fp25519::from_canonical_le(&hex(nonsquare)?).ok_or("bad nonsquare")?;
        assert!(nonsquare.sqrt().is_none());
        assert_eq!(a.ct_eq(&b).expose_public(), x == y);
        assert_eq!(Fp25519::select(&a, &b, Choice::FALSE).as_le_bytes(), &x);
        assert_eq!(Fp25519::select(&a, &b, Choice::TRUE).as_le_bytes(), &y);
        assert_eq!(a.conditional_negate(Choice::FALSE).as_le_bytes(), &x);
        assert_eq!(
            a.add(&a.conditional_negate(Choice::TRUE)).as_le_bytes(),
            &[0; 32]
        );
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

#[test]
fn square_root_boundaries() -> Result<(), Error> {
    let one = Fp25519::one();
    let two = one.add(&one);
    let minus_one = Fp25519::zero().sub(&one);
    // Both signs are roots of one. The even canonical root is p-1, not 1.
    assert_eq!(
        one.sqrt().ok_or("one rejected")?.as_le_bytes(),
        minus_one.as_le_bytes()
    );
    // For four, the initial exponent gives a candidate whose square is -4;
    // only the sqrt(-1) correction produces the required root.
    assert_eq!(
        two.square().sqrt().ok_or("four rejected")?.as_le_bytes(),
        two.as_le_bytes()
    );
    assert!(two.sqrt().is_none());
    Ok(())
}

#[test]
fn inversion() -> Result<(), Error> {
    assert!(Fp25519::zero().invert().is_none());
    // Independent integer oracle: pow(x, -1, 2**255-19), little endian.
    for (input, expected) in [
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "0200000000000000000000000000000000000000000000000000000000000000",
            "f7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3f",
        ),
        (
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ),
        (
            "a6bc4ae91eaf3a2e0d76e11df72d738cdaa4f411e4524882dd174415cc07f75d",
            "e63942b76ca0dbf9c24f6fc10414784a9ffc7dba9c9d4361b4e6a6c7e9f1890f",
        ),
    ] {
        let x = Fp25519::from_canonical_le(&hex(input)?).ok_or("bad input")?;
        let inv = x.invert().ok_or("missing inverse")?;
        assert_eq!(inv.as_le_bytes(), &hex(expected)?);
        assert_eq!(x.multiply(&inv).as_le_bytes(), Fp25519::one().as_le_bytes());
    }
    Ok(())
}
