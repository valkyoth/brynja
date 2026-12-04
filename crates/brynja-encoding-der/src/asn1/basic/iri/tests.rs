use crate::{Asn1Error, BasicError, BasicType, DerLimitBuildError, DerLimits};
use BasicType::{OidIri, RelativeOidIri};

fn limits() -> Result<DerLimits, DerLimitBuildError> {
    DerLimits::builder()
        .input_bytes(128)?
        .depth(1)?
        .nodes(1)?
        .children(1)?
        .identifier_octets(2)?
        .length_octets(2)?
        .value_bytes(120)?
        .work(128)?
        .build()
}

#[test]
fn iri_wire_types_preserve_spelling() -> Result<(), &'static str> {
    let l = limits().map_err(|_| "limits")?;
    for (kind, text, wire) in [
        (
            OidIri,
            "/ISO/Registration_Authority",
            &b"\x1f\x23\x1b/ISO/Registration_Authority"[..],
        ),
        (OidIri, "/2/999", b"\x1f\x23\x06/2/999"),
        (RelativeOidIri, "Café", b"\x1f\x24\x05Caf\xc3\xa9"),
        (RelativeOidIri, "Cafe\u{301}", b"\x1f\x24\x06Cafe\xcc\x81"),
        (RelativeOidIri, "0/40", b"\x1f\x24\x040/40"),
    ] {
        let value = kind.decode_exact::<1>(wire, l).map_err(|_| "decode")?;
        assert_eq!((value.kind(), value.contents()), (kind, text.as_bytes()));
        let other = if kind == OidIri {
            RelativeOidIri
        } else {
            OidIri
        };
        assert_eq!(
            other.decode_exact::<1>(wire, l).err(),
            Some(BasicError::Value(Asn1Error::UnexpectedTag))
        );
        assert_eq!(
            kind.from_contents(text.as_bytes(), text.len().saturating_sub(1))
                .err(),
            Some(BasicError::ContentsLimit)
        );
        let plan = kind
            .from_contents(text.as_bytes(), text.len())
            .map_err(|_| "contents")?
            .plan::<1>(l)
            .map_err(|_| "plan")?;
        let mut out = [0xa5; 64];
        assert!(plan.write_exact(&mut out).is_err());
        assert!(
            plan.write_exact(out.get_mut(..wire.len().saturating_sub(1)).ok_or("short")?)
                .is_err()
        );
        assert_eq!(out, [0xa5; 64]);
        let dest = out.get_mut(..wire.len()).ok_or("size")?;
        plan.write_exact(dest).map_err(|_| "write")?;
        assert_eq!(dest, wire);
    }
    Ok(())
}

#[test]
fn labels_and_root_bounds_are_context_sensitive() {
    for (kind, text) in [
        (OidIri, "/0"),
        (OidIri, "/1/39"),
        (OidIri, "/1/00a"),
        (OidIri, "/2/123456789012345678901234567890"),
        (OidIri, "/Example.Long_Arc"),
        (RelativeOidIri, "999/100"),
        (RelativeOidIri, "a--b/cd-e"),
        (RelativeOidIri, "aa-日/b"),
        (RelativeOidIri, "a.b/~/./.."),
        (RelativeOidIri, "A\u{a0}B"),
    ] {
        assert!(kind.from_contents(text.as_bytes(), 64).is_ok());
    }
    for (kind, text) in [
        (OidIri, ""),
        (OidIri, "/"),
        (OidIri, "//A"),
        (OidIri, "/ISO/"),
        (OidIri, "ISO"),
        (OidIri, "/3"),
        (OidIri, "/0/40"),
        (OidIri, "/1/100"),
        (OidIri, "/2/00"),
        (OidIri, "/2/123/01"),
        (RelativeOidIri, "/ISO"),
        (RelativeOidIri, ""),
        (RelativeOidIri, "a//b"),
        (RelativeOidIri, "a/-b"),
        (RelativeOidIri, "a-/b"),
        (RelativeOidIri, "ab--x"),
        (RelativeOidIri, "é日--x"),
        (RelativeOidIri, "a b"),
        (RelativeOidIri, "a%2fb"),
        (RelativeOidIri, "a?b"),
        (RelativeOidIri, "a#b"),
        (RelativeOidIri, "a:b"),
        (RelativeOidIri, "a\0b"),
        (RelativeOidIri, "\u{20b9}"),
        (RelativeOidIri, "\u{e000}"),
        (RelativeOidIri, "\u{fffe}"),
    ] {
        assert_eq!(
            kind.from_contents(text.as_bytes(), 64).err(),
            Some(BasicError::Value(Asn1Error::InvalidOidIri))
        );
    }
    for contents in [&b"\xc0\xaf"[..], b"\xed\xa0\x80", b"\xf0\x9f\x98"] {
        assert!(RelativeOidIri.from_contents(contents, 64).is_err());
    }
}

#[test]
fn all_non_ascii_scalars_through_public_constructor() {
    // Independent fingerprint from DerivedAge-6.0.0 (not UnicodeData.txt),
    // intersected with X.660 7.5.2 and ISO 10646:2011. Corpus checksum only.
    let mut count = 0u32;
    let mut fingerprint = 0xcbf29ce484222325u64;
    for n in 128..=0x10ffffu32 {
        if let Some(c) = char::from_u32(n) {
            let mut utf8 = [0; 4];
            if RelativeOidIri
                .from_contents(c.encode_utf8(&mut utf8).as_bytes(), 4)
                .is_ok()
            {
                count += 1;
                fingerprint = (fingerprint ^ u64::from(n)).wrapping_mul(0x100000001b3);
            }
        }
    }
    assert_eq!((count, fingerprint), (108946, 0x444584da2b53a3b3));
}
