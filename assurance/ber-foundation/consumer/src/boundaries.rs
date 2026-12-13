//! A public sink can see a prefix even when validation ultimately fails.
use super::{Input, LIMITS, Schema, Slot, ber};
use ber::{BasicType, BerLength, TagClass::Universal, schema::Segment};

#[cfg_attr(test, test)]
pub fn provisional_output() {
    // A SEQUENCE without its required field frames correctly. The typed
    // stream can emit its header before validation. The staged path cannot
    // return a committable document for that value.
    let fields = [ber::schema::Field::required(Schema::basic(
        BasicType::Integer,
    ))];
    let record = Schema::sequence(&fields).unwrap();
    let mut slots = [Slot::EMPTY];
    let mut scratch = [];
    let mut retained = [0; 8];
    let mut sent = [0; 8];
    let mut n = 0;
    let mut sink = |bytes: &[u8]| {
        sent[n..n + bytes.len()].copy_from_slice(bytes);
        n += bytes.len();
        bytes.len()
    };
    {
        let mut writer = record
            .encoder::<6>(&mut sink, LIMITS, &mut slots, &mut scratch, &mut retained)
            .unwrap();
        writer.begin(Universal, 16, BerLength::Indefinite).unwrap();
        let err = writer.end().unwrap_err();
        assert_eq!(
            err.reason,
            ber::EncodeError::Validation(ber::DecodeError::Membership)
        );
        assert_eq!(err.written, 2);
        assert_eq!(writer.finish().unwrap_err().reason, ber::EncodeError::State);
    }
    assert_eq!(&sent[..n], b"\x30\x80");
    assert_eq!(
        record
            .prepare::<6>(
                Input::Children(ber::LengthForm::Indefinite, &[]),
                LIMITS,
                &mut [0; 8],
                &mut slots,
                &mut scratch
            )
            .err(),
        Some(ber::EncodeError::Validation(ber::DecodeError::Membership))
    );
}

#[cfg_attr(test, test)]
pub fn short_writes() {
    let schema = Schema::basic(BasicType::OctetString);
    let mut bytes = [0; 11];
    let mut used = 0;
    let mut sink = |part: &[u8]| {
        bytes[used] = part[0];
        used += 1;
        1
    };
    let mut slots = [Slot::EMPTY];
    let mut scratch = [0; 3];
    let mut retained = [0; 11];
    let mut writer = schema
        .encoder::<6>(&mut sink, LIMITS, &mut slots, &mut scratch, &mut retained)
        .unwrap();
    writer.begin(Universal, 4, BerLength::Indefinite).unwrap();
    writer.chunk(Segment::Octets(b"A")).unwrap();
    writer.chunk(Segment::Octets(b"\0B")).unwrap();
    writer.end().unwrap();
    assert_eq!(writer.finish().unwrap(), 11);
    assert_eq!(bytes, *b"\x24\x80\x04\x01A\x04\x02\0B\0\0");
}

#[cfg_attr(test, test)]
pub fn cumulative_limits() {
    // All four framing limits are exact here: two nested containers, a
    // primitive child and two EOCs. No budget resets between chunks.
    let wire = b"\x24\x80\x24\x80\x04\x02AB\0\0\0\0";
    let parts = [Segment::Encoded(b"\x24\x80\x04\x02AB\0\0")];
    let input = Input::Segments(ber::LengthForm::Indefinite, &parts);
    let schema = Schema::basic(BasicType::OctetString);
    let exact = ber::BerLimits {
        input_bytes: 12,
        depth: 2,
        nodes: 3,
        work: 15,
    };
    for (i, framing) in [
        exact,
        ber::BerLimits {
            input_bytes: 11,
            ..exact
        },
        ber::BerLimits { depth: 1, ..exact },
        ber::BerLimits { nodes: 2, ..exact },
        ber::BerLimits { work: 14, ..exact },
    ]
    .into_iter()
    .enumerate()
    {
        let limits = ber::DecodeLimits { framing, ..LIMITS };
        let mut slots = [Slot::EMPTY];
        let mut scratch = [0; 2];
        let mut stage = [0; 12];
        let prepared = schema.prepare::<2>(input, limits, &mut stage, &mut slots, &mut scratch);
        assert_eq!(prepared.is_ok(), i == 0);
        if let Ok(doc) = prepared {
            assert_eq!(doc.encoded(), wire);
        }
        let mut retained = [0; 12];
        let mut reader = schema
            .decoder::<2>(limits, &mut slots, &mut scratch, &mut retained)
            .unwrap();
        let fed = wire.chunks(1).try_for_each(|byte| reader.feed(byte));
        let result = fed.and_then(|_| reader.finish());
        assert_eq!(result.is_ok(), i == 0);
        if let Ok(doc) = result {
            assert_eq!(doc.node(0).unwrap().value().unwrap().payload(), b"AB");
        }
    }
}

#[cfg(any(feature = "facade", feature = "facade-secret"))]
#[cfg_attr(test, test)]
pub fn strict_pki() {
    use brynja::pki::{DerError, DerLimits, Reader};
    let der = DerLimits::builder()
        .input_bytes(256)
        .unwrap()
        .depth(6)
        .unwrap()
        .nodes(32)
        .unwrap()
        .children(32)
        .unwrap()
        .identifier_octets(12)
        .unwrap()
        .length_octets(9)
        .unwrap()
        .value_bytes(128)
        .unwrap()
        .work(2048)
        .unwrap()
        .build()
        .unwrap();
    for (wire, err) in [
        (
            b"\x24\x80\x04\x01A\0\0".as_slice(),
            DerError::IndefiniteLength,
        ),
        (b"\x04\x81\x01A", DerError::NonMinimalLength),
    ] {
        let mut scratch = [0; 1];
        assert_eq!(
            BasicType::OctetString
                .decode_exact::<6>(wire, LIMITS, &mut scratch)
                .unwrap()
                .payload(),
            b"A"
        );
        assert_eq!(
            Reader::<6>::new(wire, der).unwrap().next_event().err(),
            Some(err)
        );
    }
}
