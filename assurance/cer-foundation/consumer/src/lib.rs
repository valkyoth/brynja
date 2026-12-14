//! Public APIs only. Build from the three unpacked codecs, never a path
//! dependency on their working trees. These are fixed wire contrasts, not
//! one codec deciding what another codec ought to accept.
#![no_std]
#![forbid(unsafe_code)]

use brynja_encoding_ber as ber;
use brynja_encoding_cer as cer;
use brynja_encoding_der as der;

const CER: cer::DecodeLimits = cer::DecodeLimits {
    framing: cer::CerLimits {
        input_bytes: 4096,
        depth: 4,
        nodes: 32,
        work: 8192,
    },
    value_bytes: 2048,
    work: 16384,
};
const BER: ber::DecodeLimits = ber::DecodeLimits {
    framing: ber::BerLimits {
        input_bytes: 4096,
        depth: 4,
        nodes: 32,
        work: 8192,
    },
    value_bytes: 2048,
    work: 16384,
};

fn limits() -> Result<der::DerLimits, der::DerLimitBuildError> {
    der::DerLimits::builder()
        .input_bytes(4096)?
        .depth(4)?
        .nodes(32)?
        .children(16)?
        .identifier_octets(4)?
        .length_octets(4)?
        .value_bytes(2048)?
        .work(16384)?
        .build()
}

/// Keep each reader in the bare-metal build too.
pub fn integer(wire: &[u8]) -> Result<[bool; 3], der::DerLimitBuildError> {
    Ok([
        ber::BasicType::Integer
            .decode_exact::<4>(wire, BER, &mut [])
            .is_ok(),
        cer::BasicType::Integer
            .decode_exact::<4>(wire, CER, &mut [])
            .is_ok(),
        der::BasicType::Integer
            .decode_exact::<4>(wire, limits()?)
            .is_ok(),
    ])
}

#[test]
fn lengths_and_minimal_integer() -> Result<(), der::DerLimitBuildError> {
    assert_eq!(integer(&[2, 1, 42])?, [true; 3]);
    assert_eq!(integer(&[2, 0x82, 0, 1, 42])?, [true, false, false]);
    assert_eq!(integer(&[2, 2, 0, 42])?, [false; 3]);
    assert_eq!(integer(&[2, 1, 42, 0, 0])?, [false; 3]);
    Ok(())
}

#[test]
fn every_boolean() -> Result<(), der::DerLimitBuildError> {
    for octet in 0..=255 {
        let wire = [1, 1, octet];
        let b = ber::BasicType::Boolean.decode_exact::<4>(&wire, BER, &mut []);
        assert_eq!(b.ok().and_then(|v| v.boolean()), Some(octet != 0));
        let admitted = matches!(octet, 0 | 255);
        assert_eq!(
            cer::BasicType::Boolean
                .decode_exact::<4>(&wire, CER, &mut [])
                .is_ok(),
            admitted
        );
        assert_eq!(
            der::BasicType::Boolean
                .decode_exact::<4>(&wire, limits()?)
                .is_ok(),
            admitted
        );
    }
    Ok(())
}

#[test]
fn short_and_long_octets() -> Result<(), der::DerLimitBuildError> {
    let mut flat = [0x61; 1005];
    flat[..4].copy_from_slice(&[4, 0x82, 3, 0xe9]);
    let mut split = [0x61; 1011];
    split[..6].copy_from_slice(&[0x24, 0x80, 4, 0x82, 3, 0xe8]);
    split[1006..].copy_from_slice(&[4, 1, 0x61, 0, 0]);
    for (wire, accept_cer, accept_der, len) in [
        (&[4, 1, 0x61][..], true, true, 1),
        (&[0x24, 0x80, 4, 1, 0x61, 0, 0], false, false, 1),
        (&flat, false, true, 1001),
        (&split, true, false, 1001),
    ] {
        let mut scratch = [0; 1001];
        let b = ber::BasicType::OctetString.decode_exact::<4>(wire, BER, &mut scratch);
        assert_eq!(b.ok().map(|v| v.payload().len()), Some(len));
        let c = cer::BasicType::OctetString.decode_exact::<4>(wire, CER, &mut scratch);
        assert_eq!(c.is_ok(), accept_cer);
        if let Ok(value) = c {
            assert_eq!(value.payload().len(), len);
            assert!(value.payload().iter().all(|&b| b == 0x61));
            assert_eq!(value.encoded(), wire);
        }
        let d = der::BasicType::OctetString.decode_exact::<4>(wire, limits()?);
        assert_eq!(d.is_ok(), accept_der);
    }
    Ok(())
}

#[test]
fn choice_orders_are_not_interchangeable() -> Result<(), &'static str> {
    // SET { x CHOICE {[0] INTEGER, [5] INTEGER}, y [3] INTEGER }, x selects [5].
    // BER accepts either order. DER sorts [3] before the active [5]. CER
    // places x first because [0] is the smallest tag x could have had.
    let c = cer::schema::Schema::basic(cer::BasicType::Integer);
    let ctx = cer::TagClass::ContextSpecific;
    let ctag = |n| c.implicit(ctx, n).map_err(|_| "CER tag");
    let ca = [ctag(0)?, ctag(5)?];
    let cf = [
        cer::schema::Field::required(cer::schema::Schema::choice(&ca).map_err(|_| "CER choice")?),
        cer::schema::Field::required(ctag(3)?),
    ];
    let cs = cer::schema::Schema::set(&cf).map_err(|_| "CER set")?;

    let d = der::schema::Schema::primitive(der::BasicType::Integer);
    let dtag = |n| {
        d.implicit(der::TagClass::ContextSpecific, n)
            .map_err(|_| "DER tag")
    };
    let da = [dtag(0)?, dtag(5)?];
    let df = [
        der::schema::Field::required(der::schema::Schema::choice(&da).map_err(|_| "DER choice")?),
        der::schema::Field::required(dtag(3)?),
    ];
    let ds = der::schema::Schema::set(&df).map_err(|_| "DER set")?;
    let dl = der::schema::Limits {
        der: limits().map_err(|_| "DER limits")?,
        work: 16384,
    };

    let b = ber::schema::Schema::basic(ber::BasicType::Integer);
    let btag = |n| {
        b.implicit(ber::TagClass::ContextSpecific, n)
            .map_err(|_| "BER tag")
    };
    let ba = [btag(0)?, btag(5)?];
    let bf = [
        ber::schema::Field::required(ber::schema::Schema::choice(&ba).map_err(|_| "BER choice")?),
        ber::schema::Field::required(btag(3)?),
    ];
    let bs = ber::schema::Schema::set(&bf).map_err(|_| "BER set")?;
    for (wire, accept_cer, accept_der) in [
        (&[0x31, 0x80, 0x85, 1, 1, 0x83, 1, 2, 0, 0][..], true, false),
        (&[0x31, 0x80, 0x83, 1, 2, 0x85, 1, 1, 0, 0], false, false),
        (&[0x31, 6, 0x83, 1, 2, 0x85, 1, 1], false, true),
        (&[0x31, 6, 0x85, 1, 1, 0x83, 1, 2], false, false),
    ] {
        assert!(
            bs.decode_exact::<4>(wire, BER, &mut [ber::schema::Slot::EMPTY; 3], &mut [])
                .is_ok()
        );
        assert_eq!(
            ds.decode_exact::<4>(wire, dl, &mut [der::schema::Slot::EMPTY; 3])
                .is_ok(),
            accept_der
        );
        assert_eq!(
            cs.decode_exact::<4>(wire, CER, &mut [cer::schema::Slot::EMPTY; 3], &mut [])
                .is_ok(),
            accept_cer
        );
    }
    Ok(())
}

#[test]
fn nested_collection_preserves_received_spans() -> Result<(), &'static str> {
    // Two indefinite SEQUENCEs inside a SEQUENCE OF. Both codecs must
    // preserve each element's own end marker, not its parent's.
    let wire = [
        0x30, 128, 0x30, 128, 2, 1, 7, 0, 0, 0x30, 128, 2, 1, 8, 2, 1, 9, 0, 0, 0, 0,
    ];
    let spans = [0..21, 2..9, 4..7, 9..19, 11..14, 14..17];
    let ci = cer::schema::Schema::basic(cer::BasicType::Integer);
    let row = ci.sequence_of(1, 2).map_err(|_| "CER row")?;
    let table = row.sequence_of(2, 2).map_err(|_| "CER table")?;
    let mut cs = [cer::schema::Slot::EMPTY; 6];
    let cd = table
        .decode_exact::<4>(&wire, CER, &mut cs, &mut [])
        .map_err(|_| "CER")?;
    let bi = ber::schema::Schema::basic(ber::BasicType::Integer);
    let row = bi.sequence_of(1, 2).map_err(|_| "BER row")?;
    let table = row.sequence_of(2, 2).map_err(|_| "BER table")?;
    let mut bs = [ber::schema::Slot::EMPTY; 6];
    let bd = table
        .decode_exact::<4>(&wire, BER, &mut bs, &mut [])
        .map_err(|_| "BER")?;
    assert_eq!(cd.node_count(), spans.len());
    assert_eq!(bd.node_count(), spans.len());
    assert!(cd.children(0).map(|child| child.index()).eq([1, 3]));
    for (i, expected) in spans.into_iter().enumerate() {
        let c = cd.node(i).ok_or("missing CER node")?;
        let b = bd.node(i).ok_or("missing BER node")?;
        assert_eq!(c.frame().encoded(), expected);
        assert_eq!(b.frame().encoded(), expected);
        assert_eq!(c.encoded(), b.encoded());
        assert_eq!(c.parent(), b.parent());
        assert_eq!(c.field(), b.field());
    }
    Ok(())
}

#[test]
fn utc_offsets_and_fractional_seconds() -> Result<(), der::DerLimitBuildError> {
    for (wire, canonical) in [
        (&b"\x18\x1120240229235959.1Z"[..], true),
        (b"\x18\x1220240229235959.10Z", false),
        (b"\x18\x1320240229235959+0100", false),
    ] {
        assert!(
            ber::BasicType::GeneralizedTime
                .decode_exact::<4>(wire, BER, &mut [])
                .is_ok()
        );
        assert_eq!(
            cer::BasicType::GeneralizedTime
                .decode_exact::<4>(wire, CER, &mut [])
                .is_ok(),
            canonical
        );
        assert_eq!(
            der::BasicType::GeneralizedTime
                .decode_exact::<4>(wire, limits()?)
                .is_ok(),
            canonical
        );
    }
    Ok(())
}

/// Keep both CER writer entry points in the bare-metal check.
pub fn write_octets(
    data: &[u8],
    stage: &mut [u8],
    scratch: &mut [u8],
    output: &mut [u8],
) -> Result<(), cer::EncodeError> {
    cer::BasicType::OctetString
        .prepare::<4>(cer::schema::Input::Primitive(data), CER, stage, scratch)?
        .write_exact(output)
}

/// A public segmented encoding can also be emitted without retaining the value.
pub fn stream_octets(
    data: &[u8],
    sink: &mut dyn cer::stream::Sink,
) -> Result<usize, cer::stream::StreamError> {
    let mut writer = cer::schema::Schema::basic(cer::BasicType::OctetString).encoder(
        sink,
        data.len(),
        0,
        CER,
        &mut [],
    )?;
    for chunk in data.chunks(37) {
        writer.feed(chunk)?;
    }
    writer.finish()
}

/// Also type-check a guarded handoff on Cortex-M, with no public result.
#[cfg(feature = "secret-output")]
pub fn write_private_integer<'a>(
    value: &brynja_core::OwnedSecretRegion<'_>,
    output: &'a mut [u8],
) -> Result<brynja_core::OwnedSecretRegion<'a>, cer::EncodeError> {
    use cer::schema::{
        Schema, Slot, Workspace,
        secret::{Destination, Input},
    };
    Ok(Destination::new(output)?
        .encode::<4>(
            Schema::basic(cer::BasicType::Integer),
            Input::Primitive(value),
            CER,
            Workspace::from_slots(&mut [Slot::EMPTY]),
        )?
        .into_region())
}

#[test]
fn three_writers_preserve_their_own_string_rules() -> Result<(), &'static str> {
    let data = [0x61; 1001];
    let mut flat = [0x61; 1005];
    flat[..4].copy_from_slice(&[4, 0x82, 3, 0xe9]);
    let mut split = [0x61; 1011];
    split[..6].copy_from_slice(&[0x24, 0x80, 4, 0x82, 3, 0xe8]);
    split[1006..].copy_from_slice(&[4, 1, 0x61, 0, 0]);

    let mut dest = [0; 1005];
    der::BasicType::OctetString
        .from_contents(&data, 1001)
        .map_err(|_| "DER contents")?
        .plan::<4>(limits().map_err(|_| "DER limits")?)
        .map_err(|_| "DER plan")?
        .write_exact(&mut dest)
        .map_err(|_| "DER write")?;
    assert_eq!(dest, flat);
    dest.fill(0);
    ber::schema::Schema::basic(ber::BasicType::OctetString)
        .prepare::<4>(
            ber::schema::Input::Primitive(&data),
            BER,
            &mut [0; 1005],
            &mut [ber::schema::Slot::EMPTY],
            &mut [],
        )
        .map_err(|_| "BER prepare")?
        .write_exact(&mut dest)
        .map_err(|_| "BER write")?;
    assert_eq!(dest, flat);
    let mut dest = [0; 1011];
    write_octets(&data, &mut [0; 1011], &mut [0; 1001], &mut dest).map_err(|_| "CER write")?;
    assert_eq!(dest, split);
    dest.fill(0);
    let mut pos = 0;
    let n = stream_octets(&data, &mut |bytes: &[u8]| {
        let n = bytes.len().min(7);
        dest[pos..pos + n].copy_from_slice(&bytes[..n]);
        pos += n;
        n
    })
    .map_err(|_| "CER stream")?;
    assert_eq!((n, pos), (1011, 1011));
    assert_eq!(dest, split);
    Ok(())
}

#[test]
fn staged_output_is_exact_even_for_short_values() -> Result<(), cer::EncodeError> {
    let mut dest = [0x55; 4];
    for data in [&[][..], &[42], &[42, 43, 44]] {
        assert_eq!(
            write_octets(data, &mut [0; 5], &mut [], &mut dest),
            Err(cer::EncodeError::DestinationLength)
        );
        assert_eq!(dest, [0x55; 4]);
    }
    write_octets(&[42, 43], &mut [0; 4], &mut [], &mut dest)?;
    assert_eq!(dest, [4, 2, 42, 43]);
    Ok(())
}
