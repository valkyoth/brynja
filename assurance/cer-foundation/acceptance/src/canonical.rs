//! Public exact answers checked under both import paths.
use crate::{LIMITS, answer, cer};
use cer::{
    BasicType::{self, *},
    schema::{Child, Input, Schema, Slot, Workspace},
};

fn scalar(label: &str, ty: BasicType, input: Input<'_>, expected: &[u8]) {
    let n = ty.encoded_len::<6>(input, LIMITS).unwrap();
    assert_eq!(n, expected.len());
    let mut stage = [0; 2048];
    let mut scratch = [0; 2048];
    let plan = ty
        .prepare::<6>(input, LIMITS, &mut stage[..n], &mut scratch)
        .unwrap();
    let mut dst = [0x55; 2048];
    assert!(plan.write_exact(&mut dst[..n - 1]).is_err());
    assert_eq!(dst, [0x55; 2048]);
    plan.write_exact(&mut dst[..n]).unwrap();
    answer(label, &dst[..n], expected);
    let value = ty
        .decode_exact::<6>(expected, LIMITS, &mut scratch)
        .unwrap();
    assert_eq!(value.encoded(), expected);
    if let Input::Primitive(contents) = input {
        assert_eq!(value.payload(), contents);
    }
}

#[cfg_attr(test, test)]
pub fn primitive_answers() {
    scalar("true", Boolean, Input::boolean(true), &[1, 1, 255]);
    scalar(
        "negative",
        Integer,
        Input::signed(&[255, 255, 127]).unwrap(),
        &[2, 2, 255, 127],
    );
    scalar(
        "enum",
        Enumerated,
        Input::signed(&[0, 128]).unwrap(),
        &[10, 2, 0, 128],
    );
    scalar("null", Null, Input::Primitive(&[]), &[5, 0]);
    scalar(
        "bits",
        BitString,
        Input::Bits {
            data: &[0xa0],
            unused: 5,
        },
        &[3, 2, 5, 0xa0],
    );
    scalar(
        "oid",
        ObjectIdentifier,
        Input::oid(&[2, 100, 16384], &mut [0; 8]).unwrap(),
        &[6, 5, 0x81, 0x34, 0x81, 0x80, 0],
    );
    scalar(
        "relative",
        RelativeOid,
        Input::relative_oid(&[0, 127, 128], &mut [0; 8]).unwrap(),
        &[13, 4, 0, 127, 129, 0],
    );
    scalar(
        "utf8",
        CharacterString(cer::CharacterStringKind::Utf8),
        Input::Primitive("雪".as_bytes()),
        b"\x0c\x03\xe9\x9b\xaa",
    );
    scalar(
        "utc",
        UtcTime,
        Input::Primitive(b"240229120101Z"),
        b"\x17\x0d240229120101Z",
    );
    scalar(
        "general",
        GeneralizedTime,
        Input::Primitive(b"20240229120101.5Z"),
        b"\x18\x1120240229120101.5Z",
    );
}

#[cfg_attr(test, test)]
pub fn collection_order() {
    let i = Schema::basic(Integer);
    let children = [
        Child::item(&[2, 1, 2]),
        Child::item(&[2, 1, 1]),
        Child::item(&[2, 1, 1]),
    ];
    for (label, schema, wire) in [
        (
            "ordered",
            i.sequence_of(1, 3).unwrap(),
            [0x30, 128, 2, 1, 2, 2, 1, 1, 2, 1, 1, 0, 0],
        ),
        (
            "sorted",
            i.set_of(1, 3).unwrap(),
            [0x31, 128, 2, 1, 1, 2, 1, 1, 2, 1, 2, 0, 0],
        ),
    ] {
        let mut stage = [0; 13];
        let mut slots = [Slot::EMPTY; 4];
        let mut dst = [0; 13];
        schema
            .prepare::<6>(
                Input::Children(&children),
                LIMITS,
                &mut stage,
                Workspace {
                    slots: &mut slots,
                    scratch: &mut [],
                    order: &mut [0; 3],
                },
            )
            .unwrap()
            .write_exact(&mut dst)
            .unwrap();
        answer(label, &dst, &wire);
        let mut storage = [0; 13];
        for cut in 0..=wire.len() {
            let mut reader = schema
                .decoder::<6>(LIMITS, &mut slots, &mut [], &mut storage)
                .unwrap();
            reader.feed(&wire[..cut]).unwrap();
            reader.feed(&wire[cut..]).unwrap();
            let doc = reader.finish().unwrap();
            assert!(
                doc.children(0)
                    .map(|child| child.encoded())
                    .eq(wire[2..11].as_chunks::<3>().0)
            );
        }
    }
    let unsorted = [0x31, 128, 2, 1, 2, 2, 1, 1, 0, 0];
    assert!(
        i.set_of(1, 3)
            .unwrap()
            .decode_exact::<6>(&unsorted, LIMITS, &mut [Slot::EMPTY; 4], &mut [])
            .is_err()
    );
}

/// Handwritten complete envelopes, including an exact multiple with no empty tail.
pub(crate) fn octets() -> [u8; 1011] {
    let mut wire = [0x61; 1011];
    wire[..6].copy_from_slice(&[0x24, 0x80, 4, 0x82, 3, 232]);
    wire[1006..].copy_from_slice(&[4, 1, 0x61, 0, 0]);
    wire
}

#[cfg_attr(test, test)]
pub fn streaming_thresholds() {
    let payload = [0x61; 2000];
    let mut flat = [0x61; 1004];
    flat[..4].copy_from_slice(&[4, 0x82, 3, 232]);
    let segmented = octets();
    let mut full = [0x61; 2012];
    full[..6].copy_from_slice(&[0x24, 0x80, 4, 0x82, 3, 232]);
    full[1006..1010].copy_from_slice(&[4, 0x82, 3, 232]);
    full[2010..].fill(0);
    for (label, len, wire) in [
        ("threshold", 1000, flat.as_slice()),
        ("split", 1001, &segmented),
        ("multiple", 2000, &full),
    ] {
        scalar(label, OctetString, Input::Primitive(&payload[..len]), wire);
        for chunk in [1, 37, 999, 1000, 1001, 2000] {
            let mut output = [0; 2012];
            let mut used = 0;
            let mut sink = |offered: &[u8]| {
                let n = offered.len().min(7);
                output[used..used + n].copy_from_slice(&offered[..n]);
                used += n;
                n
            };
            let mut writer = Schema::basic(OctetString)
                .encoder(&mut sink, len, 0, LIMITS, &mut [])
                .unwrap();
            for part in payload[..len].chunks(chunk) {
                writer.feed(part).unwrap();
            }
            assert_eq!(writer.finish().unwrap(), wire.len());
            assert_eq!(&output[..used], wire);
        }
    }
}

#[cfg_attr(test, test)]
pub fn typed_rejections() {
    for (ty, wire) in [
        (Integer, &[2, 2, 0, 42][..]),
        (Boolean, &[1, 1, 1]),
        (OctetString, &[4, 0x81, 1, 65]),
        (OctetString, &[0x24, 0x80, 4, 1, 65, 0, 0]),
        (BitString, &[3, 2, 5, 0xa1]),
    ] {
        assert!(ty.decode_exact::<6>(wire, LIMITS, &mut [0; 16]).is_err());
    }
    let mut calls = 0;
    let mut scratch = [0; 2];
    let mut sink = |chunk: &[u8]| {
        calls += 1;
        chunk.len()
    };
    let mut writer = Schema::basic(Integer)
        .encoder(&mut sink, 2, 0, LIMITS, &mut scratch)
        .unwrap();
    writer.feed(&[0, 42]).unwrap();
    assert!(writer.finish().is_err());
    assert_eq!(calls, 0);
}
