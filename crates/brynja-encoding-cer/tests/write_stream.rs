//! Independent string answers and provisional public sink contracts.
use brynja_encoding_cer::{
    BasicType::*,
    CerLimits,
    CharacterStringKind::Utf8,
    DecodeError as D, DecodeLimits, EncodeError as E,
    TagClass::Private,
    schema::{Child, Input, Schema, Slot, Workspace},
    stream::StreamError,
};

const LIMITS: DecodeLimits = DecodeLimits {
    framing: CerLimits {
        input_bytes: 8192,
        depth: 8,
        nodes: 100,
        work: 8292,
    },
    value_bytes: 4096,
    work: 40000,
};

fn primitive(tag: u8, data: &[u8], count: Option<u8>) -> Vec<u8> {
    let n = data.len().saturating_add(usize::from(count.is_some()));
    let [a, b] = u16::try_from(n).unwrap_or_default().to_be_bytes();
    let mut v = match n {
        0..128 => vec![tag, b],
        128..256 => vec![tag, 129, b],
        _ => vec![tag, 130, a, b],
    };
    v.extend(count);
    v.extend_from_slice(data);
    v
}

fn reference(outer: u8, data: &[u8], count: Option<u8>) -> Vec<u8> {
    let (inner, size) = if count.is_some() { (3, 999) } else { (4, 1000) };
    if data.len() <= size {
        return primitive(outer, data, count);
    }
    let mut wire = vec![outer | 32, 128];
    let mut pieces = data.chunks(size).peekable();
    while let Some(payload) = pieces.next() {
        let n = if pieces.peek().is_none() {
            count
        } else {
            count.map(|_| 0)
        };
        wire.extend(primitive(inner, payload, n));
    }
    wire.extend([0, 0]);
    wire
}

#[test]
fn every_split_at_counted_and_uncounted_boundaries() -> Result<(), Box<dyn std::error::Error>> {
    for bits in [false, true] {
        let (kind, tag) = if bits {
            (BitString, 3)
        } else {
            (OctetString, 4)
        };
        let s = Schema::basic(kind);
        for n in [
            0usize, 1, 126, 127, 128, 255, 256, 998, 999, 1000, 1001, 1998, 1999, 2000, 2001, 3000,
        ] {
            let count = bits.then_some(if n == 0 { 0 } else { 3 });
            let data = vec![0xa8; n];
            let expected = reference(tag, &data, count);
            let input = match count {
                None => Input::Primitive(&data),
                Some(c) => Input::bits(&data, c)?,
            };
            let mut stage = vec![0x55; expected.len()];
            let mut scratch = vec![0x55; n];
            let v = kind.prepare::<8>(input, LIMITS, &mut stage, &mut scratch)?;
            assert_eq!(v.encoded(), expected);
            assert_eq!(kind.encoded_len::<8>(input, LIMITS)?, expected.len());
            for cut in 0..=n {
                let mut wire = Vec::new();
                let mut sink = |b: &[u8]| {
                    assert!(!b.is_empty() && b.len() <= 1000);
                    wire.extend_from_slice(b);
                    b.len()
                };
                let mut stream =
                    s.encoder(&mut sink, n, count.unwrap_or_default(), LIMITS, &mut [])?;
                let (a, b) = data.split_at(cut);
                stream.feed(a)?;
                stream.feed(&[])?;
                stream.feed(b)?;
                assert_eq!(stream.finish()?, expected.len());
                assert_eq!(wire, expected);
            }
        }
    }
    Ok(())
}

#[test]
fn implicit_character_and_bit_segments_are_not_retagged() -> Result<(), Box<dyn std::error::Error>>
{
    let text = [&[b'A'; 999][..], "日".as_bytes()].concat();
    let bits = vec![128; 1000];
    for (s, data, unused) in [
        (Schema::basic(CharacterString(Utf8)), text.as_slice(), None),
        (Schema::named_bits(7993), bits.as_slice(), Some(7)),
    ] {
        let tagged = s.implicit(Private, 9)?;
        let expected = reference(0xc9, data, unused);
        let mut wire = Vec::new();
        let mut sink = |bytes: &[u8]| {
            let piece = bytes.get(..3).unwrap_or(bytes);
            wire.extend_from_slice(piece);
            piece.len()
        };
        let mut retained = vec![0x55; data.len()];
        let mut stream = tagged.encoder(
            &mut sink,
            data.len(),
            unused.unwrap_or_default(),
            LIMITS,
            &mut retained,
        )?;
        for chunk in data.chunks(7) {
            stream.feed(chunk)?;
            assert_eq!(stream.written(), 0);
        }
        assert_eq!(stream.finish()?, expected.len());
        assert_eq!(wire, expected);
        let mut stage = vec![0; wire.len()];
        let mut joined = vec![0; data.len()];
        let mut slots = [Slot::EMPTY];
        let input = match unused {
            Some(c) => Input::bits(data, c)?,
            None => Input::Primitive(data),
        };
        let doc = tagged.prepare::<8>(
            input,
            LIMITS,
            &mut stage,
            Workspace {
                slots: &mut slots,
                scratch: &mut joined,
                order: &mut [],
            },
        )?;
        assert_eq!(doc.encoded(), expected);
    }
    Ok(())
}

#[test]
fn interrupted_writes_report_only_acknowledged_bytes() -> Result<(), StreamError> {
    let schema = Schema::basic(OctetString);
    let bytes = [9; 1001];
    let expected = reference(4, &bytes, None);
    for stop in 0..expected.len() {
        let mut out = Vec::new();
        let mut sink = |b: &[u8]| {
            let room = stop.saturating_sub(out.len());
            let chunk = b.get(..room).unwrap_or(b);
            out.extend_from_slice(chunk);
            chunk.len()
        };
        let result = (|| {
            let mut writer = schema.encoder(&mut sink, bytes.len(), 0, LIMITS, &mut [])?;
            let result = writer.feed(&bytes).and_then(|()| writer.finish());
            assert_eq!(
                writer.feed(&[]).err(),
                Some(StreamError {
                    written: stop,
                    reason: E::State
                })
            );
            assert_eq!(
                writer.finish().err(),
                Some(StreamError {
                    written: stop,
                    reason: E::State
                })
            );
            result
        })();
        assert_eq!(
            result,
            Err(StreamError {
                written: stop,
                reason: E::Sink
            })
        );
        assert_eq!(expected.get(..stop), Some(out.as_slice()));
    }
    let mut lies = |_: &[u8]| usize::MAX;
    assert_eq!(
        schema.encoder(&mut lies, 0, 0, LIMITS, &mut []).err(),
        Some(StreamError {
            written: 0,
            reason: E::Sink
        })
    );
    // A buffered scalar can encounter its first sink failure only in finish.
    for stop in 0..3 {
        let mut out = Vec::new();
        let mut sink = |b: &[u8]| {
            if out.len() == stop {
                return 0;
            }
            out.extend(b.first().copied());
            1
        };
        let mut scratch = [0];
        let mut stream = Schema::basic(Integer).encoder(&mut sink, 1, 0, LIMITS, &mut scratch)?;
        stream.feed(&[42])?;
        assert_eq!(stream.written(), 0);
        assert_eq!(
            stream.finish(),
            Err(StreamError {
                written: stop,
                reason: E::Sink
            })
        );
        assert_eq!(stream.finish().err().map(|e| e.reason), Some(E::State));
        assert_eq!(out.as_slice(), [2, 1, 42].get(..stop).unwrap_or_default());
    }
    Ok(())
}

#[test]
fn completed_invalid_and_short_streams_are_terminal() -> Result<(), StreamError> {
    let schema = Schema::basic(BitString);
    for (payload, reason) in [
        (&[][..], E::ContentsLength),
        (&[127], E::Validation(D::Contents)),
        (&[0, 0], E::ContentsLength),
    ] {
        let mut sink = |b: &[u8]| b.len();
        let mut stream = schema.encoder(&mut sink, 1, 7, LIMITS, &mut [])?;
        let result = stream.feed(payload).and_then(|()| stream.finish());
        assert_eq!(result, Err(StreamError { written: 3, reason }));
        assert_eq!(stream.finish().err().map(|e| e.reason), Some(E::State));
    }
    let mut sink = |b: &[u8]| b.len();
    let mut stream = schema.encoder(&mut sink, 0, 0, LIMITS, &mut [])?;
    assert_eq!(stream.finish()?, 3);
    assert_eq!(
        stream.feed(&[]),
        Err(StreamError {
            written: 3,
            reason: E::State
        })
    );
    assert_eq!(
        stream.finish(),
        Err(StreamError {
            written: 3,
            reason: E::State
        })
    );
    let text = Schema::basic(CharacterString(Utf8));
    assert_eq!(
        text.encoder(&mut sink, 2, 0, LIMITS, &mut [0]).err(),
        Some(StreamError {
            written: 0,
            reason: E::Workspace
        })
    );
    // Buffered values must pass both syntax and schema checks before even
    // the header reaches the sink. Check calls, not just accepted bytes.
    for (schema, size, payload, unused, reason) in [
        (text, 2, &[192, 128][..], 0, E::Validation(D::Contents)),
        (
            Schema::basic(Integer),
            2,
            &[0, 1],
            0,
            E::Validation(D::Contents),
        ),
        (
            Schema::named_bits(1),
            1,
            &[0x40],
            6,
            E::Validation(D::Constraint),
        ),
        (
            Schema::named_bits(8),
            1,
            &[0x81],
            7,
            E::Validation(D::Contents),
        ),
        (text, 2, &[65], 0, E::ContentsLength),
    ] {
        let mut called = false;
        let mut sink = |b: &[u8]| {
            called = true;
            b.len()
        };
        let mut buf = [0; 2];
        let mut stream = schema.encoder(&mut sink, size, unused, LIMITS, &mut buf)?;
        for byte in payload.chunks(1) {
            stream.feed(byte)?;
        }
        assert_eq!(stream.finish(), Err(StreamError { written: 0, reason }));
        assert_eq!(stream.finish().err().map(|e| e.reason), Some(E::State));
        assert!(!called);
    }
    let mut called = false;
    let mut sink = |b: &[u8]| {
        called = true;
        b.len()
    };
    let mut scratch = [0];
    let mut stream = Schema::basic(Integer).encoder(
        &mut sink,
        1,
        0,
        DecodeLimits { work: 0, ..LIMITS },
        &mut scratch,
    )?;
    stream.feed(&[42])?;
    assert_eq!(
        stream.finish(),
        Err(StreamError {
            written: 0,
            reason: E::Validation(D::Work)
        })
    );
    assert!(!called);
    Ok(())
}

#[test]
fn sink_unwind_retires_without_retrying_the_prefix() -> Result<(), StreamError> {
    let mut sink = |b: &[u8]| {
        if b == [7, 9] {
            std::panic::resume_unwind(Box::new(()));
        }
        b.len()
    };
    let mut writer = Schema::basic(OctetString).encoder(&mut sink, 2, 0, LIMITS, &mut [])?;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| writer.feed(&[7, 9])));
    assert!(result.is_err());
    assert_eq!(writer.written(), 2);
    assert_eq!(
        writer.feed(&[7, 9]),
        Err(StreamError {
            written: 2,
            reason: E::State
        })
    );
    assert_eq!(
        writer.finish(),
        Err(StreamError {
            written: 2,
            reason: E::State
        })
    );
    let mut scratch = [0; 2];
    let mut buffered = Schema::basic(Integer).encoder(&mut sink, 2, 0, LIMITS, &mut scratch)?;
    buffered.feed(&[7, 9])?;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| buffered.finish()));
    assert!(result.is_err());
    assert_eq!(buffered.written(), 2);
    assert_eq!(buffered.finish().err().map(|e| e.reason), Some(E::State));
    Ok(())
}

#[test]
fn prepared_message_replays_in_sorted_order_even_with_one_byte_writes()
-> Result<(), Box<dyn std::error::Error>> {
    let int = Schema::basic(Integer);
    let list = int.set_of(1, 2)?;
    let mut stage = [0; 10];
    let mut slots = [Slot::EMPTY; 3];
    let mut order = [0; 2];
    let doc = list.prepare::<8>(
        Input::Children(&[Child::item(&[2, 1, 7]), Child::item(&[2, 1, 5])]),
        LIMITS,
        &mut stage,
        Workspace {
            slots: &mut slots,
            order: &mut order,
            scratch: &mut [],
        },
    )?;
    let mut out = Vec::new();
    let mut sink = |b: &[u8]| {
        out.extend(b.first().copied());
        1
    };
    assert_eq!(doc.write_to(&mut sink)?, 10);
    assert_eq!(
        doc.child(0, 0)
            .and_then(|n| n.value())
            .ok_or(D::Membership)?
            .write_to(&mut sink)?,
        3
    );
    assert_eq!(out, [49, 128, 2, 1, 5, 2, 1, 7, 0, 0, 2, 1, 5]);
    let mut room = 4;
    assert_eq!(
        doc.write_to(&mut |_: &[u8]| core::mem::take(&mut room)),
        Err(StreamError {
            written: 4,
            reason: E::Sink
        })
    );
    Ok(())
}

#[test]
fn overflow_and_bad_shape_never_call_the_sink() {
    let limits = DecodeLimits {
        framing: CerLimits {
            input_bytes: usize::MAX,
            nodes: usize::MAX,
            work: usize::MAX,
            depth: 1,
        },
        value_bytes: usize::MAX,
        work: usize::MAX,
    };
    let mut called = false;
    let mut sink = |_: &[u8]| {
        called = true;
        0
    };
    for kind in [OctetString, BitString, Integer] {
        assert_eq!(
            Schema::basic(kind)
                .encoder(&mut sink, usize::MAX, 0, limits, &mut [])
                .err()
                .map(|e| e.reason),
            Some(E::Framing(brynja_encoding_cer::CerError::Limit(
                brynja_encoding_cer::CerLimit::Length
            )))
        );
    }
    assert!(
        Schema::basic(BitString)
            .encoder(&mut sink, 0, 1, LIMITS, &mut [])
            .is_err()
    );
    assert!(
        Schema::basic(OctetString)
            .encoder(&mut sink, 4, 1, LIMITS, &mut [])
            .is_err()
    );
    assert!(!called);
}
