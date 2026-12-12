use super::{GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString};

#[test]
fn vn2_tones_follow_only_the_44_non_precomposed_uppercase_bases() {
    // All directly addressed graphic bytes in GL and GR, not Unicode case folding.
    let mut count = 0;
    for base in (0x20..=0x7e).chain(0xa0..=0xff) {
        for tone in 0xb0..=0xb4 {
            let allowed = b"AEIOUY\xa5\xa6".contains(&base)
                || (tone == 0xb4 && b"\xa1\xa2\xa3\xa4".contains(&base));
            count += usize::from(allowed);
            let gr = [27, b'-', b'Z', 27, b'~', 0xa0, base, tone];
            for kind in [
                GraphicString,
                GeneralString,
                ObjectDescriptor,
                TeletexString,
                VideotexString,
            ] {
                assert_eq!(
                    kind.from_contents(&gr, gr.len()).is_ok(),
                    allowed && !matches!(kind, TeletexString | VideotexString),
                    "{kind:?} {gr:?}"
                );
            }
            let gl = [27, b'-', b'Z', 14, base & 0x7f, tone & 0x7f];
            if base >= 0xa0 {
                assert_eq!(GeneralString.from_contents(&gl, gl.len()).is_ok(), allowed);
            } else {
                // A tone can be the first invoked cell after an IR 6 vowel.
                let first = [base, 27, b'-', b'Z', 27, b'~', tone];
                assert_eq!(
                    GraphicString.from_contents(&first, first.len()).is_ok(),
                    allowed
                );
            }
            for start in [
                &b"\x1b!K\x1f@@\x1b-Z\xa0"[..],
                b"\x1b\"F\x83A\x1b-Z\x1b~\xa0",
            ] {
                let end = if start.starts_with(b"\x1b!") {
                    &b""[..]
                } else {
                    &b"\x85"[..]
                };
                let wire = [start, &[base, tone], end].concat();
                assert_eq!(
                    GeneralString.from_contents(&wire, wire.len()).is_ok(),
                    allowed,
                    "{wire:?}"
                );
            }
        }
    }
    assert_eq!(count, 44);
    for bad in [
        &b"\x1b-Z\x1b~\xa5\xb4\xb2"[..],
        b"\x1b-Z\x1b~\xb4A",
        b"\x1b-Z\x1b~\xa6\x09\xb1",
        b"\x1b-Z\x1b~\xa5\x1b(BA\xb1",
        b"\x1b-Z\x1b~\xa6\x1b-Z\xb1",
        b"\x1b-Z\x1b~\xa4\xb3",
        b"\x1b-Z\x1b~\xa0\x1b(SA\xb4",
        b"\x1b-Z\x1b~\xa0\x1b\"F\x83A\xb2\x85",
    ] {
        assert!(
            GeneralString.from_contents(bad, bad.len()).is_err(),
            "{bad:?}"
        );
    }
}
