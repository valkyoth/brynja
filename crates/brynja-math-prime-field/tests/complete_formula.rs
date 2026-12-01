//! Complete-formula acceptance on public toy fields; not a production curve backend.

#[path = "complete_formula/montgomery.rs"]
mod montgomery;

// Only instantiated at 7 and 11. Products of two canonical residues fit i32.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct F<const P: i32>(i32);
impl<const P: i32> F<P> {
    fn new(n: i32) -> Self {
        Self(n.rem_euclid(P))
    }

    fn inverse(self) -> Option<Self> {
        (1..P).map(Self).find(|&v| self.mul(v) == Self(1))
    }

    fn add(self, rhs: Self) -> Self {
        Self::new(self.0.wrapping_add(rhs.0))
    }

    fn sub(self, rhs: Self) -> Self {
        Self::new(self.0.wrapping_sub(rhs.0))
    }

    fn mul(self, rhs: Self) -> Self {
        Self::new(self.0.wrapping_mul(rhs.0))
    }
}

type Triple<const P: i32> = [F<P>; 3];
type Affine<const P: i32> = Option<(F<P>, F<P>)>; // None is infinity.

// Ordinary homogeneous coordinates, not Jacobian: x=X/Z, y=Y/Z.
// An invalid triple is an error, never a second spelling of infinity.
fn normalize<const P: i32>(
    [x, y, z]: Triple<P>,
    a: F<P>,
    b: F<P>,
) -> Result<Affine<P>, &'static str> {
    if z == F(0) {
        return if x == F(0) && y != F(0) {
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
    let mid = a.mul(xz).add(F(3).mul(b).mul(zz));
    let lo = yy.sub(mid);
    let hi = yy.add(mid);
    let m = F(3).mul(xx).add(a.mul(zz));
    let n = F(3).mul(b).mul(xz).add(a.mul(xx.sub(a.mul(zz))));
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
    if x == u && y.add(v) == F(0) {
        return Ok(None);
    }
    let (num, den) = if x == u {
        (F(3).mul(x).mul(x).add(a), y.add(y))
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
        F(0)
    );
    let mut points = vec![None];
    for x in (0..P).map(F) {
        for y in (0..P).map(F) {
            if y.mul(y) == x.mul(x).mul(x).add(a.mul(x)).add(b) {
                points.push(Some((x, y)));
            }
        }
    }
    assert_eq!(points.len(), order);
    let mut inputs = Vec::new();
    for &point in &points {
        for s in (1..P).map(F) {
            let triple = point.map_or([F(0), s, F(0)], |(x, y)| [s.mul(x), s.mul(y), s]);
            assert_eq!(normalize(triple, a, b)?, point);
            let [x, y, z] = triple;
            assert_eq!(
                normalize([x, F(0).sub(y), z], a, b)?,
                point.map(|(x, y)| (x, F(0).sub(y)))
            );
            inputs.push((point, triple));
        }
    }
    assert_eq!(inputs.len(), reps);
    // Enumerate the complete triple domain as a negative control for the decoder.
    let mut accepted = 0usize;
    for x in (0..P).map(F) {
        for y in (0..P).map(F) {
            for z in (0..P).map(F) {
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
    exercise::<7>(F(0), F(3), 13, 78)
}

#[test]
fn all_representatives_over_f11() -> Result<(), &'static str> {
    exercise::<11>(F(8), F(1), 17, 170)
}
