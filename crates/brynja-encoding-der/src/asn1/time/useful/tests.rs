use crate::{Asn1Error, BasicError, BasicType, DerLimits};
use BasicType::{Date, DateTime, TimeOfDay};

#[test]
fn x680_examples_and_midnights_match_wire() -> Result<(), &'static str> {
    let l = (|| {
        DerLimits::builder()
            .input_bytes(64)?
            .depth(1)?
            .nodes(1)?
            .children(1)?
            .identifier_octets(2)?
            .length_octets(1)?
            .value_bytes(60)?
            .work(64)?
            .build()
    })()
    .map_err(|_| "limits")?;
    for (kind, contents, wire) in [
        (Date, &b"19850412"[..], &b"\x1f\x1f\x0819850412"[..]),
        (TimeOfDay, b"152746", b"\x1f\x20\x06152746"),
        (DateTime, b"19850412101530", b"\x1f\x21\x0e19850412101530"),
        (DateTime, b"15820101000000", b"\x1f\x21\x0e15820101000000"),
        (DateTime, b"99991231240000", b"\x1f\x21\x0e99991231240000"),
        (TimeOfDay, b"054460", b"\x1f\x20\x06054460"),
    ] {
        let value = kind.decode_exact::<1>(wire, l).map_err(|_| "decode")?;
        assert_eq!((value.kind(), value.contents()), (kind, contents));
        let plan = kind
            .from_contents(contents, contents.len())
            .map_err(|_| "contents")?
            .plan::<1>(l)
            .map_err(|_| "plan")?;
        let mut dest = [0xa5; 32];
        assert!(
            plan.write_exact(dest.get_mut(..wire.len() - 1).ok_or("short")?)
                .is_err()
        );
        assert_eq!(dest, [0xa5; 32]);
        let exact = dest.get_mut(..wire.len()).ok_or("size")?;
        plan.write_exact(exact).map_err(|_| "write")?;
        assert_eq!(exact, wire);
        assert_eq!(
            kind.from_contents(contents, contents.len() - 1).err(),
            Some(BasicError::ContentsLimit)
        );
        for other in [Date, TimeOfDay, DateTime] {
            if other != kind {
                assert_eq!(
                    other.decode_exact::<1>(wire, l).err(),
                    Some(BasicError::Value(Asn1Error::UnexpectedTag))
                );
            }
        }
    }
    Ok(())
}

#[test]
fn rejects_text_notation_and_keeps_old_profiles_separate() {
    for (kind, contents) in [
        (Date, &b"15811231"[..]),
        (Date, b"00000229"),
        (Date, b"100000101"),
        (Date, b"21000229"),
        (Date, b"20240431"),
        (Date, b"2024-02-29"),
        (Date, b"20240\x0029"),
        (Date, b"+0240229"),
        (Date, b"20240a29"),
        (TimeOfDay, b"24:00:00"),
        (TimeOfDay, b"240001"),
        (TimeOfDay, b"240060"),
        (TimeOfDay, b"235959Z"),
        (TimeOfDay, b"235959.0"),
        (TimeOfDay, b"120000+0100"),
        (DateTime, b"202402292400"),
        (DateTime, b"202402292400000"),
        (DateTime, b"19850412T101530"),
        (DateTime, b"19000229000000"),
        (DateTime, b"20000229235961"),
        (DateTime, b"20000229000000Z"),
        (BasicType::GeneralizedTime, b"20000229240000Z"),
        (BasicType::GeneralizedTime, b"20000228235960Z"),
        (BasicType::GeneralizedTime, b"20000229235961Z"),
        (BasicType::UtcTime, b"000229240000Z"),
        (BasicType::UtcTime, b"000229235960Z"),
    ] {
        assert_eq!(
            kind.from_contents(contents, 64).err(),
            Some(BasicError::Value(Asn1Error::InvalidTime))
        );
    }
}

fn digits<const N: usize>(mut n: u32) -> [u8; N] {
    let mut bytes = [b'0'; N];
    for b in bytes.iter_mut().rev() {
        let [ones, ..] = (n % 10).to_le_bytes();
        *b = b'0' | ones;
        n /= 10;
    }
    bytes
}

fn signature(values: impl Iterator<Item = u32>) -> (u32, u64) {
    values.fold((0, 0xcbf29ce484222325), |(count, hash), n| {
        (
            count.saturating_add(1),
            (hash ^ u64::from(n)).wrapping_mul(0x100000001b3),
        )
    })
}

#[test]
fn calendar_cycle_and_every_six_digit_clock() {
    let dates = (1600..2000)
        .flat_map(|y| (0..=13).flat_map(move |m| (0..=32).map(move |d| y * 10000 + m * 100 + d)));
    // Independent signature from Python datetime.date.fromordinal, Jan 1600–Dec 1999.
    assert_eq!(
        signature(dates.filter(|&n| Date.from_contents(&digits::<8>(n), 8).is_ok())),
        (146097, 0xbf91f225d04d85de)
    );
    // Reference set: 24 hours x 60 minutes x 61 lexical seconds, plus 24:00:00.
    assert_eq!(
        signature((0..1_000_000).filter(|&n| TimeOfDay.from_contents(&digits::<6>(n), 6).is_ok())),
        (87841, 0x9050ff161e8e175f)
    );
}
