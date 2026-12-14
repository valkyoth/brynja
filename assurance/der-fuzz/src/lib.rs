//! Bounded, synthetic public bytes only. No sockets, file parsing or private data.
#![forbid(unsafe_code)]
pub mod ber;
pub mod cer;
use brynja_core::SecretRegionInitialization;
use brynja_encoding_der::schema::{Child, Field, Input, Limits, Schema, Slot};
use brynja_encoding_der::{
    BasicType, CharacterStringKind as Text, DerFramePlan, DerLimits, Reader, TagClass,
};

const MAX: usize = 4096;
fn limits() -> DerLimits {
    DerLimits::builder()
        .input_bytes(MAX + 32)
        .unwrap()
        .depth(8)
        .unwrap()
        .nodes(128)
        .unwrap()
        .children(128)
        .unwrap()
        .identifier_octets(11)
        .unwrap()
        .length_octets(5)
        .unwrap()
        .value_bytes(MAX)
        .unwrap()
        .work(131072)
        .unwrap()
        .build()
        .unwrap()
}

// Independent short-tag and definite-length encoder, not Brynja writer output.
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

fn full_read(input: &[u8]) -> bool {
    let Ok(mut reader) = Reader::<8>::new(input, limits()) else {
        return false;
    };
    loop {
        match reader.next_event() {
            Ok(Some(_)) => {}
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

pub fn frames(data: &[u8]) {
    if data.len() > MAX {
        return;
    }
    // Both directions use the same resource limits and independently built envelope.
    for (tag, number, constructed) in [(4, 4, false), (48, 16, true)] {
        let expected = wire(tag, data);
        let admitted = full_read(&expected);
        let plan = DerFramePlan::<8>::measure(
            TagClass::Universal,
            number,
            constructed,
            data.len(),
            limits(),
        )
        .unwrap();
        let mut output = vec![0xa5; expected.len()];
        let result = plan.write_exact(data, &mut output);
        assert_eq!(result.is_ok(), admitted);
        if admitted {
            assert_eq!(output, expected);
        } else {
            assert!(output.iter().all(|b| *b == 0xa5));
        }
    }
    // Full event traversal; valid multi-value input isn't confused with a single frame.
    let _ = full_read(data);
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

pub fn values(data: &[u8]) {
    if data.len() > MAX {
        return;
    }
    for kind in TYPES.iter().copied() {
        if let Ok(value) = kind.decode_exact::<8>(data, limits()) {
            let plan = value.plan::<8>(limits()).unwrap();
            let mut out = vec![0; plan.encoded_len()];
            plan.write_exact(&mut out).unwrap();
            assert_eq!(out, data);
        }
    }
    // A selector also supplies contents that don't already carry a DER header.
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let kind = TYPES[usize::from(selector) % TYPES.len()];
    if let Ok(value) = kind.from_contents(body, MAX) {
        let plan = value.plan::<8>(limits()).unwrap();
        let mut out = vec![0xa5; plan.encoded_len()];
        plan.write_exact(&mut out).unwrap();
        let read = kind.decode_exact::<8>(&out, limits()).unwrap();
        assert_eq!(read.contents(), body);
    }
    // An independent expected encoding prevents a mutually wrong round trip passing.
    let expected = wire(4, body);
    let value = BasicType::OctetString.from_contents(body, MAX).unwrap();
    let mut out = vec![0; expected.len()];
    value
        .plan::<8>(limits())
        .unwrap()
        .write_exact(&mut out)
        .unwrap();
    assert_eq!(out, expected);
}

fn round_trip(schema: Schema<'_>, input: &[u8]) -> bool {
    let bound = Limits {
        der: limits(),
        work: 131072,
    };
    let mut slots = [Slot::EMPTY; 128];
    if let Ok(doc) = schema.decode_exact::<8>(input, bound, &mut slots) {
        let mut children = Vec::new();
        for i in 1..doc.node_count() {
            let node = doc.node(i).unwrap();
            if node.parent() == Some(0) {
                children.push(Child::field(node.field(), node.element().encoded()));
            }
        }
        let mut stage = vec![0; input.len()];
        let mut output_slots = [Slot::EMPTY; 128];
        let written = schema
            .prepare::<8>(
                Input::Children(&mut children),
                bound,
                &mut stage,
                &mut output_slots,
            )
            .unwrap();
        assert_eq!(written.encoded(), input);
        true
    } else {
        false
    }
}

fn guarded_octets(contents: &[u8]) {
    use brynja_encoding_der::schema::secret::{Destination, Input as SecretInput};

    let expected = wire(4, contents);
    let mut output = vec![0xa5; expected.len()];
    let bound = Limits {
        der: limits(),
        work: 131072,
    };
    if contents.is_empty() {
        let encoded = Destination::new(&mut output)
            .unwrap()
            .encode::<8, 1>(
                Schema::primitive(BasicType::OctetString),
                SecretInput::Empty,
                bound,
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
                Schema::primitive(BasicType::OctetString),
                SecretInput::Primitive(&owner),
                bound,
            )
            .unwrap();
        let region = encoded.into_region();
        assert_eq!(region.expose(), expected);
        drop(region);
        drop(owner);
        assert!(source.iter().all(|&b| b == 0));
    }
    assert!(output.iter().all(|&b| b == 0));
}

pub fn schema(data: &[u8]) {
    if data.len() > MAX / 2 {
        return;
    }
    guarded_octets(data);
    let fields = [
        Field::required(Schema::primitive(BasicType::Integer)),
        Field::optional(Schema::primitive(BasicType::OctetString)),
    ];
    let seq = Schema::sequence(&fields).unwrap();
    let set = Schema::set(&fields).unwrap();
    for (schema, tag) in [(seq, 48), (set, 49)] {
        round_trip(schema, data);
        let mut body = vec![2, 1, data.first().copied().unwrap_or(0)];
        body.extend_from_slice(&wire(4, data));
        assert!(round_trip(schema, &wire(tag, &body)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_public_seeds_and_length_transitions() {
        for seed in [
            b"".as_slice(),
            b"\x02\x01\x00",
            b"\x04\x00",
            b"\x30\x03\x02\x01\x00",
            b"\x31\x03\x02\x01\xff",
        ] {
            frames(seed);
            values(seed);
            schema(seed);
        }
        for n in [0, 1, 127, 128, 255, 256, 2048, 4096, 4097] {
            let input = vec![0x37; n];
            frames(&input);
            values(&input);
            schema(&input);
        }
    }
}
