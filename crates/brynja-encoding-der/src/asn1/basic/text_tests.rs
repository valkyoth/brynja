use super::{BasicError, BasicType, CharacterStringKind};
use crate::{Asn1Error, DerLimitBuildError, DerLimits};

fn limits() -> Result<DerLimits, DerLimitBuildError> {
    DerLimits::builder()
        .input_bytes(64)?
        .depth(1)?
        .nodes(1)?
        .children(1)?
        .identifier_octets(1)?
        .length_octets(2)?
        .value_bytes(62)?
        .work(64)?
        .build()
}

#[test]
fn text_and_time_pairs_match_literal_encodings() -> Result<(), &'static str> {
    use BasicType::{CharacterString as Text, GeneralizedTime, UtcTime};
    use CharacterStringKind::*;
    let l = limits().map_err(|_| "limits")?;
    for (kind, contents, wire) in [
        (Text(Utf8), "é".as_bytes(), &b"\x0c\x02\xc3\xa9"[..]),
        (Text(Numeric), b"1 0", b"\x12\x031 0"),
        (Text(Printable), b"A+?", b"\x13\x03A+?"),
        (Text(Ia5), b"\0\x7f", b"\x16\x02\0\x7f"),
        (Text(Visible), b" ~", b"\x1a\x02 ~"),
        (Text(Universal), b"\0\x01\xf6\0", b"\x1c\x04\0\x01\xf6\0"),
        (Text(Bmp), b"\x20\xac", b"\x1e\x02\x20\xac"),
        (UtcTime, b"000229235959Z", b"\x17\x0d000229235959Z"),
        (
            GeneralizedTime,
            b"20000229235959.001Z",
            b"\x18\x1320000229235959.001Z",
        ),
    ] {
        let value = kind
            .from_contents(contents, contents.len())
            .map_err(|_| "contents")?;
        let decoded = kind.decode_exact::<1>(wire, l).map_err(|_| "decode")?;
        assert_eq!((decoded.kind(), decoded.contents()), (kind, contents));
        let plan = value.plan::<1>(l).map_err(|_| "plan")?;
        assert_eq!(plan.encoded_len(), wire.len());
        let mut out = [0xa5; 64];
        assert!(plan.write_exact(&mut out).is_err());
        assert!(
            plan.write_exact(out.get_mut(..wire.len() - 1).ok_or("short")?)
                .is_err()
        );
        assert_eq!(out, [0xa5; 64]);
        let dest = out.get_mut(..wire.len()).ok_or("destination")?;
        plan.write_exact(dest).map_err(|_| "commit")?;
        assert_eq!(dest, wire);
        assert_eq!(
            kind.from_contents(contents, contents.len() - 1).err(),
            Some(BasicError::ContentsLimit)
        );
        let mut wrong = [0; 64];
        let frame = wrong.get_mut(..wire.len()).ok_or("length")?;
        frame.copy_from_slice(wire);
        *frame.first_mut().ok_or("tag")? |= 0x80;
        assert_eq!(
            kind.decode_exact::<1>(frame, l).err(),
            Some(BasicError::Value(Asn1Error::NonUniversalTag))
        );
    }
    Ok(())
}

#[test]
fn malformed_text_and_times_are_never_repaired() -> Result<(), &'static str> {
    use BasicType::{CharacterString as Text, GeneralizedTime, UtcTime};
    use CharacterStringKind::*;
    let l = limits().map_err(|_| "limits")?;
    for (kind, contents) in [
        (Text(Utf8), &b"\xc0\x80"[..]),
        (Text(Numeric), b"-1"),
        (Text(Printable), b"@"),
        (Text(Ia5), b"\x80"),
        (Text(Visible), b"\x1f"),
        (Text(Universal), b"\0\x11\0\0"),
        (Text(Universal), b"\0\0\0"),
        (Text(Bmp), b"\xd8\0"),
        (Text(Bmp), b"\0"),
        (UtcTime, b"010229235959Z"),
        (UtcTime, b"000229235960Z"),
        (UtcTime, b"000229235959+0000"),
        (GeneralizedTime, b"19000229000000Z"),
        (GeneralizedTime, b"20000229000000.10Z"),
        (GeneralizedTime, b"20000229000000,1Z"),
    ] {
        let err = Some(BasicError::Value(match kind {
            Text(_) => Asn1Error::InvalidCharacterString,
            _ => Asn1Error::InvalidTime,
        }));
        assert_eq!(kind.from_contents(contents, contents.len()).err(), err);
        let mut wire = [0; 64];
        let [tag, length, rest @ ..] = &mut wire[..] else {
            return Err("header");
        };
        *tag = u8::try_from(kind.tag()).map_err(|_| "tag")?;
        *length = u8::try_from(contents.len()).map_err(|_| "length")?;
        rest.get_mut(..contents.len())
            .ok_or("capacity")?
            .copy_from_slice(contents);
        assert_eq!(
            kind.decode_exact::<1>(wire.get(..2 + contents.len()).ok_or("wire")?, l)
                .err(),
            err
        );
    }
    Ok(())
}
