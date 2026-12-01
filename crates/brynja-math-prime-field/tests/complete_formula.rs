//! Complete-formula acceptance on public toy fields; not a production curve backend.

mod montgomery;

// Keep the raw representation private, including from the two formula models.
mod field {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(super) struct F<const P: i32>(i32);
    impl<const P: i32> F<P> {
        pub(super) fn new(n: i32) -> Self {
            const { assert!(P == 7 || P == 11, "unreviewed toy field") };
            Self(n.rem_euclid(P))
        }

        pub(super) fn inverse(self) -> Option<Self> {
            (1..P).map(Self::new).find(|&v| self.mul(v) == Self::new(1))
        }

        pub(super) fn add(self, rhs: Self) -> Self {
            Self::new(self.0.wrapping_add(rhs.0))
        }

        pub(super) fn sub(self, rhs: Self) -> Self {
            Self::new(self.0.wrapping_sub(rhs.0))
        }

        pub(super) fn mul(self, rhs: Self) -> Self {
            Self::new(self.0.wrapping_mul(rhs.0))
        }
    }
}
use field::F;

type Triple<const P: i32> = [F<P>; 3];
type Affine<const P: i32> = Option<(F<P>, F<P>)>; // None is infinity.

// Ordinary homogeneous coordinates, not Jacobian: x=X/Z, y=Y/Z.
// An invalid triple is an error, never a second spelling of infinity.
fn normalize<const P: i32>(
    [x, y, z]: Triple<P>,
    a: F<P>,
    b: F<P>,
) -> Result<Affine<P>, &'static str> {
    if z == F::new(0) {
        return if x == F::new(0) && y != F::new(0) {
            Ok(None)
        } else {
            Err("invalid infinity")
        };
    }
    let inv = z.inverse().ok_or("noninvertible Z")?;
    let (x, y) = (x.mul(inv), y.mul(inv));
    if y.mul(y) != x.mul(x).mul(x).add(a.mul(x)).add(b) {
        return Err("off curve");
    }
    Ok(Some((x, y)))
}

// Renes–Costello–Batina, Algorithm 1 (EFD add-2015-rcb), grouped by cross terms.
// No special input dispatch or inversion; here the groups have odd prime order.
fn add<const P: i32>([x, y, z]: Triple<P>, [u, v, w]: Triple<P>, a: F<P>, b: F<P>) -> Triple<P> {
    let (xx, yy, zz) = (x.mul(u), y.mul(v), z.mul(w));
    let xy = x.mul(v).add(y.mul(u));
    let xz = x.mul(w).add(z.mul(u));
    let yz = y.mul(w).add(z.mul(v));
    let mid = a.mul(xz).add(F::new(3).mul(b).mul(zz));
    let lo = yy.sub(mid);
    let hi = yy.add(mid);
    let m = F::new(3).mul(xx).add(a.mul(zz));
    let n = F::new(3).mul(b).mul(xz).add(a.mul(xx.sub(a.mul(zz))));
    [
        xy.mul(lo).sub(yz.mul(n)),
        lo.mul(hi).add(m.mul(n)),
        yz.mul(hi).add(xy.mul(m)),
    ]
}

// Independently branched affine chord/tangent oracle, with brute-force division.
fn oracle<const P: i32>(p: Affine<P>, q: Affine<P>, a: F<P>) -> Result<Affine<P>, &'static str> {
    let (Some((x, y)), Some((u, v))) = (p, q) else {
        return Ok(p.or(q));
    };
    if x == u && y.add(v) == F::new(0) {
        return Ok(None);
    }
    let (num, den) = if x == u {
        (F::new(3).mul(x).mul(x).add(a), y.add(y))
    } else {
        (v.sub(y), u.sub(x))
    };
    let slope = num.mul(den.inverse().ok_or("undefined oracle slope")?);
    let sum_x = slope.mul(slope).sub(x).sub(u);
    Ok(Some((sum_x, slope.mul(x.sub(sum_x)).sub(y))))
}

fn exercise<const P: i32>(a: F<P>, b: F<P>, order: usize, reps: usize) -> Result<(), &'static str> {
    assert_ne!(
        F::new(4).mul(a).mul(a).mul(a).add(F::new(27).mul(b).mul(b)),
        F::new(0)
    );
    let mut points = vec![None];
    for x in (0..P).map(F::new) {
        for y in (0..P).map(F::new) {
            if y.mul(y) == x.mul(x).mul(x).add(a.mul(x)).add(b) {
                points.push(Some((x, y)));
            }
        }
    }
    assert_eq!(points.len(), order);
    let mut inputs = Vec::new();
    for &point in &points {
        for s in (1..P).map(F::new) {
            let triple = point.map_or([F::new(0), s, F::new(0)], |(x, y)| [s.mul(x), s.mul(y), s]);
            assert_eq!(normalize(triple, a, b)?, point);
            let [x, y, z] = triple;
            assert_eq!(
                normalize([x, F::new(0).sub(y), z], a, b)?,
                point.map(|(x, y)| (x, F::new(0).sub(y)))
            );
            inputs.push((point, triple));
        }
    }
    assert_eq!(inputs.len(), reps);
    // Enumerate the complete triple domain as a negative control for the decoder.
    let mut accepted = 0usize;
    for x in (0..P).map(F::new) {
        for y in (0..P).map(F::new) {
            for z in (0..P).map(F::new) {
                if normalize([x, y, z], a, b).is_ok() {
                    accepted = accepted.saturating_add(1);
                }
            }
        }
    }
    assert_eq!(accepted, reps);
    for &(p, left) in &inputs {
        for &(q, right) in &inputs {
            assert_eq!(normalize(add(left, right, a, b), a, b)?, oracle(p, q, a)?);
        }
    }
    Ok(())
}

#[test]
fn all_representatives_over_f7() -> Result<(), &'static str> {
    exercise::<7>(F::new(0), F::new(3), 13, 78)
}

#[test]
fn all_representatives_over_f11() -> Result<(), &'static str> {
    exercise::<11>(F::new(8), F::new(1), 17, 170)
}

#[test]
fn canonical_toy_residues() {
    fn check<const P: i32>() {
        assert_eq!(F::<P>::new(P), F::new(0));
        assert_eq!(F::<P>::new(-1), F::new(P - 1));
        assert_eq!(F::<P>::new(P + 1), F::new(1));
    }
    check::<7>();
    check::<11>();
}

#[test]
fn even_order_is_not_complete() -> Result<(), &'static str> {
    // On y²=x³+x over F7, (0,0) is a nonidentity point of order two.
    let [zero, one] = [F::<7>::new(0), F::new(1)];
    let identity = [zero, one, zero];
    let torsion = [zero, zero, one];
    let o = normalize(identity, one, zero)?;
    let t = normalize(torsion, one, zero)?;
    assert_eq!(t, Some((zero, zero)));
    assert_eq!(oracle(t, t, one)?, None);
    assert_eq!(oracle(o, t, one)?, t);
    let result = add(identity, torsion, one, zero);
    assert_eq!(result, [zero; 3]);
    assert!(normalize(result, one, zero).is_err());
    Ok(())
}
