//! Public toy Montgomery curves v² = u³ + A·u² + u, with B=1.
use super::{Affine, F};

type Line<const P: i32> = [F<P>; 2]; // (X:Z); (1:0) is infinity.

fn project<const P: i32>(p: Affine<P>, scale: F<P>) -> Line<P> {
    p.map_or([scale, F::new(0)], |(u, _)| [scale.mul(u), scale])
}

fn normalize<const P: i32>([x, z]: Line<P>) -> Result<Option<F<P>>, &'static str> {
    if let Some(inv) = z.inverse() {
        Ok(Some(x.mul(inv)))
    } else if x != F::new(0) {
        Ok(None)
    } else {
        Err("invalid (0:0)")
    }
}

// Public affine group law, including infinity and vertical tangents.
fn chord<const P: i32>(p: Affine<P>, q: Affine<P>, a: F<P>) -> Result<Affine<P>, &'static str> {
    let (Some((u, v)), Some((w, t))) = (p, q) else {
        return Ok(p.or(q));
    };
    if u == w && v.add(t) == F::new(0) {
        return Ok(None);
    }
    let (num, den) = if u == w {
        (
            F::new(3)
                .mul(u)
                .mul(u)
                .add(F::new(2).mul(a).mul(u))
                .add(F::new(1)),
            v.add(v),
        )
    } else {
        (t.sub(v), w.sub(u))
    };
    let slope = num.mul(den.inverse().ok_or("undefined oracle slope")?);
    let x = slope.mul(slope).sub(a).sub(u).sub(w);
    Ok(Some((x, slope.mul(u.sub(x)).sub(v))))
}

// RFC 7748 §5 step only, not a byte decoder, scalar loop or key agreement.
// The caller must know that difference is u(P-Q); x-only inputs do not prove it.
fn step<const P: i32>(
    p: Line<P>,
    q: Line<P>,
    difference: Option<F<P>>,
    a24: F<P>,
) -> Result<(Line<P>, Line<P>), &'static str> {
    let d = difference
        .filter(|&d| d != F::new(0))
        .ok_or("finite nonzero difference required")?;
    Ok(raw_step(p, q, d, a24))
}

fn raw_step<const P: i32>(
    [x, z]: Line<P>,
    [y, w]: Line<P>,
    d: F<P>,
    a24: F<P>,
) -> (Line<P>, Line<P>) {
    let plus = x.add(z);
    let minus = x.sub(z);
    let aa = plus.mul(plus);
    let bb = minus.mul(minus);
    let e = aa.sub(bb);
    let da = y.sub(w).mul(plus);
    let cb = y.add(w).mul(minus);
    let (sum, diff) = (da.add(cb), da.sub(cb));
    (
        [aa.mul(bb), e.mul(aa.add(a24.mul(e)))],
        [sum.mul(sum), d.mul(diff).mul(diff)],
    )
}

fn exercise<const P: i32>(a: F<P>, order: usize, expected: usize) -> Result<(), &'static str> {
    assert_ne!(a.mul(a), F::new(4));
    let a24 = a
        .sub(F::new(2))
        .mul(F::new(4).inverse().ok_or("odd field required")?);
    let mut points = vec![None];
    for u in (0..P).map(F::new) {
        for v in (0..P).map(F::new) {
            if v.mul(v) == u.mul(u).mul(u).add(a.mul(u).mul(u)).add(u) {
                points.push(Some((u, v)));
            }
        }
    }
    assert_eq!(points.len(), order);
    assert!(normalize([F::<P>::new(0), F::new(0)]).is_err());
    let mut admitted = 0usize;
    let mut zero_difference_pairs = 0usize;
    for &p in &points {
        for &q in &points {
            let minus_q = q.map(|(u, v)| (u, F::new(0).sub(v)));
            let d = chord(p, minus_q, a)?.map(|(u, _)| u);
            if d.is_none() || d == Some(F::new(0)) {
                assert!(step(project(p, F::new(1)), project(q, F::new(1)), d, a24).is_err());
                if d == Some(F::new(0)) {
                    // For these related full points, the sum degenerates to
                    // (0:0), NOT a valid spelling of the projective identity.
                    for s in (1..P).map(F::new) {
                        for t in (1..P).map(F::new) {
                            let (twice, sum) =
                                raw_step(project(p, s), project(q, t), F::new(0), a24);
                            assert_eq!(normalize(twice)?, chord(p, p, a)?.map(|(u, _)| u));
                            assert_eq!(sum, [F::new(0); 2]);
                            assert!(normalize(sum).is_err());
                        }
                    }
                    zero_difference_pairs = zero_difference_pairs.saturating_add(1);
                }
                continue;
            }
            let doubled = chord(p, p, a)?.map(|(u, _)| u);
            let added = chord(p, q, a)?.map(|(u, _)| u);
            for s in (1..P).map(F::new) {
                for t in (1..P).map(F::new) {
                    let (lhs, rhs) = step(project(p, s), project(q, t), d, a24)?;
                    assert_eq!(normalize(lhs)?, doubled);
                    assert_eq!(normalize(rhs)?, added);
                    admitted = admitted.saturating_add(1);
                }
            }
        }
    }
    assert_eq!(zero_difference_pairs, order);
    assert_eq!(admitted, expected);
    Ok(())
}

#[test]
fn all_admitted_steps_over_f7() -> Result<(), &'static str> {
    exercise::<7>(F::new(3), 12, 4320)
}

#[test]
fn all_admitted_steps_over_f11() -> Result<(), &'static str> {
    exercise::<11>(F::new(4), 8, 4800)
}
