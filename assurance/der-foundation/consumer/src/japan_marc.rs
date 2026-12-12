//! Public profile checks, separate from the decoder's register machinery.
extern crate std;

use brynja_encoding_der::{BasicError, BasicType, DerLimits, GeneralStringProfile};

pub(super) fn check(limits: DerLimits) {
    // The cataloguing convention uses these six pairs in the 1990 plane.
    const CODES: [u8; 6] = [78, 79, 80, 81, 82, 83];
    let catalog = GeneralStringProfile::STANDARD.with_japan_marc_cex();
    let mut accepted = 0;
    for id in 0..=u8::MAX {
        // IR 168, one graphic, IR 74 CEX, a 1990-only graphic.
        let mut wire = *b"\x1b\x0f\x1b&@\x1b$B!!\x1b!F\x1cNt%";
        wire[14] = id;
        let body = &wire[2..];
        let decoded = catalog.decode_exact::<4>(&wire, limits);
        let built = catalog.from_contents(body, body.len());
        assert!(
            BasicType::GeneralString
                .decode_exact::<4>(&wire, limits)
                .is_err()
        );
        assert!(
            GeneralStringProfile::STANDARD
                .with_private_iso6429()
                .from_contents(body, body.len())
                .is_err()
        );
        if !CODES.contains(&id) {
            assert_eq!(decoded.err(), Some(BasicError::UnsupportedRepertoire));
            assert_eq!(built.err(), Some(BasicError::UnsupportedRepertoire));
            continue;
        }
        accepted += 1;
        assert_eq!(
            catalog.from_contents(body, body.len() - 1).err(),
            Some(BasicError::ContentsLimit)
        );
        for value in [decoded.unwrap(), built.unwrap()] {
            assert!(value.uses_agreement());
            assert_eq!(value.kind(), BasicType::GeneralString);
            assert_eq!(value.contents(), body);
            let plan = value.plan::<4>(limits).unwrap();
            assert_eq!(plan.encoded_len(), wire.len());
            for n in 0..wire.len() {
                let mut short = std::vec![0xa5; n];
                assert!(plan.write_exact(&mut short).is_err());
                assert!(short.iter().all(|&b| b == 0xa5));
            }
            let mut out = [0; 17];
            plan.write_exact(&mut out).unwrap();
            assert_eq!(out, wire);
        }
        for tag in [7, 20, 21, 25, 0x3b, 0x9b] {
            let mut changed = wire;
            changed[0] = tag;
            assert!(catalog.decode_exact::<4>(&changed, limits).is_err());
        }
    }
    assert_eq!(accepted, 6);
    let joined = b"\x1b&@\x1b$B!!\x1b!F\x1cN\x1cO\x1cP\x1cQ\x1cR\x1cS";
    let agreed = GeneralStringProfile::for_ir134(24, 40)
        .unwrap()
        .with_private_iso6429()
        .with_japan_marc_cex();
    let composite = [joined.as_slice(), b"\x1b!J\x1fAA\x1b\x22C\x91"].concat();
    assert!(agreed.from_contents(&composite, composite.len()).is_ok());
    assert!(catalog.from_contents(&composite, composite.len()).is_err());
    assert!(agreed.from_contents(b"\x1b$B!!\x1b!F\x1cN", 32).is_err());
}
