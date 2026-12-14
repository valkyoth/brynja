//! BER campaigns over bounded, synthetic public bytes.

use brynja_core::SecretRegionInitialization;
use brynja_encoding_ber::schema::{Child, Field, Input, Schema, Segment, Slot};
use brynja_encoding_ber::{
    BasicType, BerLimits, CharacterStringKind as Text, DecodeLimits, LengthForm, Reader,
};

const MAX: usize = 4096;

fn frame_limits() -> BerLimits {
    BerLimits {
        input_bytes: MAX + 64,
        depth: 8,
        nodes: 128,
        work: MAX + 192,
    }
}

fn limits() -> DecodeLimits {
    DecodeLimits {
        framing: frame_limits(),
        value_bytes: MAX,
        work: 262_144,
    }
}

fn wire(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        n @ 0..=127 => out.push(n as u8),
        n @ 128..=255 => out.extend_from_slice(&[0x81, n as u8]),
        n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(contents);
    out
}

fn split_read(
    input: &[u8],
    cut: usize,
) -> Result<brynja_encoding_ber::BerFrame, brynja_encoding_ber::BerError> {
    let mut reader = Reader::<8>::new(frame_limits())?;
    reader.feed(&input[..cut])?;
    reader.feed(&[])?;
    reader.feed(&input[cut..])?;
    reader.finish()
}

pub fn frames(data: &[u8]) {
    if data.len() > MAX {
        return;
    }
    let expected = brynja_encoding_ber::decode_exact::<8>(data, frame_limits());
    for cut in [0, data.len() / 3, data.len() / 2, data.len()] {
        assert_eq!(split_read(data, cut), expected);
    }
}

const TYPES: &[BasicType] = &[
    BasicType::Boolean,
    BasicType::Integer,
    BasicType::BitString,
    BasicType::OctetString,
    BasicType::Null,
    BasicType::ObjectIdentifier,
    BasicType::Enumerated,
    BasicType::RelativeOid,
    BasicType::Real,
    BasicType::ObjectDescriptor,
    BasicType::TeletexString,
    BasicType::VideotexString,
    BasicType::GraphicString,
    BasicType::GeneralString,
    BasicType::Time,
    BasicType::OidIri,
    BasicType::RelativeOidIri,
    BasicType::UtcTime,
    BasicType::GeneralizedTime,
    BasicType::Date,
    BasicType::TimeOfDay,
    BasicType::DateTime,
    BasicType::Duration,
    BasicType::CharacterString(Text::Utf8),
    BasicType::CharacterString(Text::Numeric),
    BasicType::CharacterString(Text::Printable),
    BasicType::CharacterString(Text::Ia5),
    BasicType::CharacterString(Text::Visible),
    BasicType::CharacterString(Text::Universal),
    BasicType::CharacterString(Text::Bmp),
];

fn checked_octets(contents: &[u8]) {
    let schema = Schema::basic(BasicType::OctetString);
    let input = Input::Primitive(contents);
    let expected = wire(4, contents);
    assert_eq!(
        schema.encoded_len::<8>(input, limits()).unwrap(),
        expected.len()
    );
    let mut stage = vec![0; expected.len()];
    let mut slots = [Slot::EMPTY];
    let mut scratch = vec![0; contents.len()];
    let document = schema
        .prepare::<8>(input, limits(), &mut stage, &mut slots, &mut scratch)
        .unwrap();
    assert_eq!(document.encoded(), expected);
    let mut short = vec![0xa5; expected.len().saturating_sub(1)];
    assert!(document.write_exact(&mut short).is_err());
    assert!(short.iter().all(|&b| b == 0xa5));

    let cut = contents.len() / 2;
    let parts = [
        Segment::Octets(&contents[..cut]),
        Segment::Octets(&contents[cut..]),
    ];
    let input = Input::Segments(LengthForm::Indefinite, &parts);
    let mut expected = vec![0x24, 0x80];
    expected.extend_from_slice(&wire(4, &contents[..cut]));
    expected.extend_from_slice(&wire(4, &contents[cut..]));
    expected.extend_from_slice(&[0, 0]);
    let mut stage = vec![0; expected.len()];
    let mut slots = [Slot::EMPTY];
    let mut scratch = vec![0; contents.len()];
    let document = schema
        .prepare::<8>(input, limits(), &mut stage, &mut slots, &mut scratch)
        .unwrap();
    assert_eq!(document.encoded(), expected);
}

pub fn values(data: &[u8]) {
    if data.len() > MAX {
        return;
    }
    let mut scratch = vec![0; MAX * 2];
    for kind in TYPES.iter().copied() {
        scratch.fill(0);
        if let Ok(value) = kind.decode_exact::<8>(data, limits(), &mut scratch) {
            assert_eq!(value.encoded(), data);
            assert!(value.payload().len() <= MAX);
        }
    }
    let body = data.get(1..).unwrap_or_default();
    checked_octets(body);
}

fn check_document(schema: Schema<'_>, wire: &[u8]) {
    let mut slots = [Slot::EMPTY; 128];
    let mut scratch = [0; MAX];
    if let Ok(document) = schema.decode_exact::<8>(wire, limits(), &mut slots, &mut scratch) {
        assert_eq!(document.encoded(), wire);
        for index in 0..document.node_count() {
            let node = document.node(index).unwrap();
            if let Some(parent) = node.parent() {
                assert!(parent < index);
            }
        }
    }
}

fn guarded_octets(contents: &[u8]) {
    use brynja_encoding_ber::schema::secret::{Destination, Input as SecretInput};

    let expected = wire(4, contents);
    let mut output = vec![0xa5; expected.len()];
    let mut scratch = vec![0xa5; contents.len()];
    if contents.is_empty() {
        let encoded = Destination::new(&mut output)
            .unwrap()
            .encode::<8, 1>(
                Schema::basic(BasicType::OctetString),
                SecretInput::Empty,
                limits(),
                &mut scratch,
            )
            .unwrap();
        let region = encoded.into_region();
        assert_eq!(region.expose(), expected);
        drop(region);
    } else {
        let mut source = contents.to_vec();
        let mut initialization = SecretRegionInitialization::begin(&mut source).unwrap();
        initialization.write(contents).unwrap();
        let owner = initialization.finish().unwrap();
        let encoded = Destination::new(&mut output)
            .unwrap()
            .encode::<8, 1>(
                Schema::basic(BasicType::OctetString),
                SecretInput::Primitive(&owner),
                limits(),
                &mut scratch,
            )
            .unwrap();
        let region = encoded.into_region();
        assert_eq!(region.expose(), expected);
        drop(region);
        drop(owner);
        assert!(source.iter().all(|&b| b == 0));
    }
    assert!(output.iter().all(|&b| b == 0));
    assert!(scratch.iter().all(|&b| b == 0));
}

pub fn schema(data: &[u8]) {
    if data.len() > MAX / 2 {
        return;
    }
    let fields = [
        Field::required(Schema::basic(BasicType::Integer)),
        Field::optional(Schema::basic(BasicType::OctetString)),
    ];
    let sequence = Schema::sequence(&fields).unwrap();
    let set = Schema::set(&fields).unwrap();
    check_document(sequence, data);
    check_document(set, data);
    guarded_octets(data);

    let integer = [2, 1, data.first().copied().unwrap_or(0)];
    let octets = wire(4, data);
    let children = [Child::field(0, &integer), Child::field(1, &octets)];
    let mut body = integer.to_vec();
    body.extend_from_slice(&octets);
    for (schema, tag) in [(sequence, 0x30), (set, 0x31)] {
        for form in [
            LengthForm::Definite,
            LengthForm::Long(2),
            LengthForm::Indefinite,
        ] {
            let expected = match form {
                LengthForm::Definite => wire(tag, &body),
                LengthForm::Long(2) => {
                    let mut value = vec![tag, 0x82, (body.len() >> 8) as u8, body.len() as u8];
                    value.extend_from_slice(&body);
                    value
                }
                LengthForm::Indefinite => {
                    let mut value = vec![tag, 0x80];
                    value.extend_from_slice(&body);
                    value.extend_from_slice(&[0, 0]);
                    value
                }
                LengthForm::Long(_) => unreachable!(),
            };
            let input = Input::Children(form, &children);
            let mut stage = vec![0; expected.len()];
            let mut slots = [Slot::EMPTY; 3];
            let mut scratch = vec![0; data.len()];
            let document = schema
                .prepare::<8>(input, limits(), &mut stage, &mut slots, &mut scratch)
                .unwrap();
            assert_eq!(document.encoded(), expected);
            check_document(schema, &expected);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_ber_boundaries() {
        for seed in [b"".as_slice(), b"\x04\0", b"\x30\x80\x02\x01\0\0\0"] {
            frames(seed);
            values(seed);
            schema(seed);
        }
        for n in [0, 1, 127, 128, 999, 1000, 1001, 2048] {
            let data = vec![0x61; n];
            frames(&data);
            values(&data);
            schema(&data);
        }
    }
}
