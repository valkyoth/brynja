use crate::{Asn1Error, BasicError, BasicType, DerLimits};
use BasicType::{GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString};

const KINDS: [BasicType; 5] = [
    ObjectDescriptor,
    TeletexString,
    VideotexString,
    GraphicString,
    GeneralString,
];

#[test]
fn graphic_profiles_keep_tag_state_and_output_boundaries() -> Result<(), &'static str> {
    let l = (|| {
        DerLimits::builder()
            .input_bytes(64)?
            .depth(1)?
            .nodes(1)?
            .children(1)?
            .identifier_octets(1)?
            .length_octets(1)?
            .value_bytes(62)?
            .work(64)?
            .build()
    })()
    .map_err(|_| "limits")?;
    for (kind, wire) in [
        (ObjectDescriptor, &b"\x07\x05Jones"[..]),
        (ObjectDescriptor, b"\x07\x08\x1b(uA\x1b(B~"),
        (TeletexString, b"\x14\x05A\x1b(B$"),
        (VideotexString, b"\x15\x03A \x7f"),
        (GraphicString, b"\x19\x04\x1b(u!"),
        (GeneralString, b"\x1b\x05\x1b(u!\x7f"),
    ] {
        let contents = wire.get(2..).ok_or("contents")?;
        let decoded = kind.decode_exact::<1>(wire, l).map_err(|_| "decode")?;
        assert_eq!((decoded.kind(), decoded.contents()), (kind, contents));
        for other in KINDS {
            if other != kind {
                assert!(other.decode_exact::<1>(wire, l).is_err());
            }
        }
        let value = kind
            .from_contents(contents, contents.len())
            .map_err(|_| "construct")?;
        let plan = value.plan::<1>(l).map_err(|_| "plan")?;
        let mut dest = [0xa5; 16];
        assert!(plan.write_exact(&mut dest).is_err());
        assert_eq!(dest, [0xa5; 16]);
        let out = dest.get_mut(..wire.len()).ok_or("size")?;
        plan.write_exact(out).map_err(|_| "write")?;
        assert_eq!(out, wire);
        assert_eq!(
            kind.from_contents(contents, contents.len() - 1).err(),
            Some(BasicError::ContentsLimit)
        );
    }
    Ok(())
}

#[test]
fn all_initial_octets_and_designated_graphic_cells() {
    // Independent row-by-row transcription of the reviewed IR 102 cells:
    // bit n of row r represents column r, row n of the register chart.
    const IR102: [u16; 6] = [0xffe6, 0xffff, 0xffff, 0xafff, 0xfffe, 0x17ff];
    for kind in KINDS {
        assert!(kind.from_contents(b"", 0).is_ok());
        for b in 0..=u8::MAX {
            let graphic = (0x21..=0x7e).contains(&b);
            let admitted_102 = graphic
                && IR102
                    .get(usize::from(b / 16) - 2)
                    .is_some_and(|mask| mask & (1 << (b % 16)) != 0);
            let starts_102 = matches!(kind, TeletexString | VideotexString);
            let fixed = b == 0x20
                || (b == 0x7f && matches!(kind, TeletexString | VideotexString | GeneralString));
            assert_eq!(
                kind.from_contents(&[b], 1).is_ok(),
                fixed || if starts_102 { admitted_102 } else { graphic }
            );
            assert_eq!(
                kind.from_contents(&[27, b'(', b'u', b], 4).is_ok(),
                !starts_102 && admitted_102
            );
            assert_eq!(
                kind.from_contents(&[27, b'(', b'B', b], 4).is_ok(),
                kind == TeletexString && graphic
            );
        }
    }
}

#[test]
fn escapes_are_scoped_and_never_treated_as_text() {
    let bad = Some(BasicError::Value(Asn1Error::InvalidCharacterString));
    for body in [
        &b"\x1b"[..],
        b"abc\x1b(",
        b"\x1b(Bx",
        b"\x1b(u",
        b"\x1b(u x",
        b"\x1b(u\x7f",
        b"\x1b(u~",
        b"\x1b(uA\x1b(uA",
        b"\x1b(uA\x1b(B",
        b"\x7f",
    ] {
        assert_eq!(
            ObjectDescriptor.from_contents(body, 32).err(),
            bad,
            "{body:?}"
        );
    }
    assert_eq!(VideotexString.from_contents(b"\x1b(B~", 4).err(), bad);
    for body in [
        &b"\x1b(J\\"[..],
        b"\x1b$B!!",
        b"\x1b(u$",
        b"\x1b(u#",
        b"\xc3\xa9",
    ] {
        assert_eq!(
            GraphicString.from_contents(body, 32).err(),
            Some(BasicError::UnsupportedRepertoire)
        );
    }
    assert!(GraphicString.from_contents(b"\x1b(ua", 4).is_ok());
    assert!(GraphicString.from_contents(b"~", 1).is_ok()); // New value starts in IR 6.
}
