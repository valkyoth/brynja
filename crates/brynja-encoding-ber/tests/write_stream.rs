//! Public sink, cumulative budget and stream state conformance.
use brynja_encoding_ber::{
    BasicType, BerError,
    BerLength::{Definite, Indefinite},
    BerLimits, DecodeLimits, EncodeError,
    TagClass::{Private, Universal},
    schema::{Schema, Segment, Slot},
    stream::{StreamError, StreamWriter},
};

type Test = Result<(), Box<dyn std::error::Error>>;

const LIMITS: BerLimits = BerLimits {
    input_bytes: 4096,
    depth: 4,
    nodes: 64,
    work: 4160,
};
const EXPECTED: &[u8] = b"\x30\x80\x24\x0b\x04\x02ab\x24\x80\x04\x01c\0\0\x02\x01\x05\0\0";

fn sample(w: &mut StreamWriter<'_, 4>) -> Result<usize, StreamError> {
    w.begin(Universal, 16, Indefinite)?;
    w.begin(Universal, 4, Definite(11))?;
    w.chunk(Segment::Octets(b"ab"))?;
    w.chunk(Segment::Encoded(b"\x24\x80\x04\x01c\0\0"))?;
    w.end()?;
    w.primitive(Universal, 2, &[5])?;
    w.end()?;
    w.finish()
}

#[test]
fn sink_cuts_report_exact_acknowledgement_and_retire() -> Test {
    for cut in 0..=EXPECTED.len() {
        let mut output = Vec::new();
        let mut sink = |bytes: &[u8]| {
            assert!(!bytes.is_empty());
            let n = 2.min(cut.saturating_sub(output.len())).min(bytes.len());
            output.extend(bytes.iter().take(n).copied());
            n
        };
        let mut w = StreamWriter::<4>::new(&mut sink, LIMITS)?;
        let result = sample(&mut w);
        assert_eq!(w.written(), cut);
        if cut == EXPECTED.len() {
            assert_eq!(result, Ok(cut));
        } else {
            assert_eq!(
                result,
                Err(StreamError {
                    written: cut,
                    reason: EncodeError::Sink
                })
            );
        }
        let stopped = StreamError {
            written: cut,
            reason: EncodeError::State,
        };
        assert_eq!(w.finish(), Err(stopped));
        assert_eq!(w.end(), Err(stopped));
        assert_eq!(w.primitive(Universal, 5, &[]), Err(stopped));
        assert_eq!(Some(output.as_slice()), EXPECTED.get(..cut));
    }
    Ok(())
}

#[test]
fn dishonest_sink_or_unwind_cannot_resume() -> Test {
    let mut excess = |_: &[u8]| usize::MAX;
    let mut w = StreamWriter::<4>::new(&mut excess, LIMITS)?;
    assert_eq!(
        sample(&mut w),
        Err(StreamError {
            written: 0,
            reason: EncodeError::Sink
        })
    );
    assert!(w.finish().is_err());
    let mut count = 0usize;
    let mut interrupted = |bytes: &[u8]| {
        count = count.saturating_add(1);
        if count == 2 {
            std::panic::resume_unwind(Box::new(()));
        }
        bytes.len()
    };
    let mut w = StreamWriter::<4>::new(&mut interrupted, LIMITS)?;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sample(&mut w)));
    assert!(result.is_err());
    assert_eq!(w.written(), 2);
    assert_eq!(
        w.finish(),
        Err(StreamError {
            written: 2,
            reason: EncodeError::State
        })
    );
    assert_eq!(count, 2);
    Ok(())
}

#[test]
fn definite_primitive_splits_and_nested_empty_values() -> Test {
    let body = [0x55; 128];
    for at in 0..=body.len() {
        let (head, tail) = body.split_at_checked(at).ok_or(EncodeError::State)?;
        let mut out = Vec::new();
        let mut sink = |bytes: &[u8]| {
            out.extend_from_slice(bytes);
            bytes.len()
        };
        let mut w = StreamWriter::<4>::new(&mut sink, LIMITS)?;
        w.begin(Universal, 16, Definite(139))?;
        w.begin(Universal, 17, Definite(0))?;
        w.end()?;
        w.begin(Universal, 17, Indefinite)?;
        w.end()?;
        w.begin_primitive(Private, 128, 128)?;
        w.data(head)?;
        w.data(&[])?;
        w.data(tail)?;
        w.end()?;
        w.end()?;
        let answer = [
            &[
                0x30, 0x81, 139, 0x31, 0, 0x31, 128, 0, 0, 0xdf, 0x81, 0, 0x81, 128,
            ][..],
            &body,
        ]
        .concat();
        assert_eq!(w.finish()?, answer.len());
        assert_eq!(out, answer);
    }
    Ok(())
}

#[test]
fn nested_message_uses_one_budget() -> Test {
    let n = EXPECTED.len();
    let exact = BerLimits {
        input_bytes: n,
        depth: 3,
        nodes: 6,
        work: n.saturating_add(6),
    };
    for limits in [
        exact,
        BerLimits {
            input_bytes: n.saturating_sub(1),
            ..exact
        },
        BerLimits { depth: 2, ..exact },
        BerLimits { nodes: 5, ..exact },
        BerLimits {
            work: n.saturating_add(5),
            ..exact
        },
    ] {
        let mut sink = <[u8]>::len;
        let mut w = StreamWriter::<4>::new(&mut sink, limits)?;
        assert_eq!(sample(&mut w).is_ok(), limits == exact);
        assert!(w.end().is_err());
    }
    Ok(())
}

#[test]
fn explicit_closes_and_exact_boundaries() -> Test {
    for case in 0..15 {
        let mut sink = <[u8]>::len;
        let mut w = StreamWriter::<4>::new(&mut sink, LIMITS)?;
        let error = match case {
            0 => w.finish().map(|_| ()),
            1 => w.end(),
            2 => w.data(&[]),
            3 => w.chunk(Segment::Octets(b"x")),
            4 => {
                w.begin(Universal, 16, Definite(1))?;
                w.end()
            }
            5 => {
                w.begin_primitive(Universal, 4, 2)?;
                w.data(b"x")?;
                w.end()
            }
            6 => {
                w.begin_primitive(Universal, 4, 1)?;
                w.data(b"xx")
            }
            7 => {
                w.begin(Universal, 16, Indefinite)?;
                w.finish().map(|_| ())
            }
            8 => {
                w.begin(Universal, 16, Definite(0))?;
                w.finish().map(|_| ())
            }
            9 => {
                w.begin_primitive(Universal, 4, 0)?;
                w.primitive(Universal, 5, &[])
            }
            10 => {
                w.begin(Universal, 16, Indefinite)?;
                w.begin(Universal, 16, Definite(0))?;
                w.element(&[5, 0])
            }
            11 => {
                w.primitive(Universal, 5, &[])?;
                w.element(&[5, 0])
            }
            12 => w.element(&[4, 0, 4, 0]),
            13 => w.begin(Universal, 16, Definite(usize::MAX)),
            _ => w.begin_primitive(Universal, 4, usize::MAX),
        };
        let why = error.err().ok_or(EncodeError::State)?;
        assert_eq!(why.written, w.written());
        if case == 10 {
            assert_eq!(why.reason, BerError::Boundary.into());
        }
        if case == 11 {
            assert_eq!(why.reason, BerError::TrailingData.into());
        }
        assert_eq!(w.finish().err().map(|s| s.reason), Some(EncodeError::State));
    }
    Ok(())
}

#[test]
fn typed_stream_checks_fragments_on_finish_and_limits() -> Test {
    let limits = DecodeLimits {
        framing: LIMITS,
        value_bytes: 2,
        work: 32,
    };
    let schema = Schema::basic(BasicType::BitString);
    for first_unused in 0..=7 {
        let mut out = Vec::new();
        let mut sink = |bytes: &[u8]| {
            out.extend_from_slice(bytes);
            bytes.len()
        };
        let mut slots = [Slot::EMPTY];
        let mut scratch = [0; 2];
        let mut store = [0; 12];
        let mut w = schema.encoder::<4>(&mut sink, limits, &mut slots, &mut scratch, &mut store)?;
        let result = (|| {
            w.begin(Universal, 3, Indefinite)?;
            w.chunk(Segment::Bits {
                data: &[255],
                unused: first_unused,
            })?;
            w.chunk(Segment::Bits {
                data: &[127],
                unused: 3,
            })?;
            w.end()?;
            w.finish()
        })();
        if first_unused == 0 {
            assert_eq!(result?, 12);
            assert_eq!(out, [0x23, 128, 3, 2, 0, 255, 3, 2, 3, 127, 0, 0]);
        } else {
            assert!(result.is_err());
            assert!(w.end().is_err());
        }
    }
    for (n, work, value_bytes) in [(2, 32, 2), (4, 0, 2), (4, 32, 0)] {
        let mut sink = <[u8]>::len;
        let mut slots = [Slot::EMPTY];
        let mut wire = vec![0; n];
        let mut w = schema.encoder::<4>(
            &mut sink,
            DecodeLimits {
                work,
                value_bytes,
                ..limits
            },
            &mut slots,
            &mut [],
            &mut wire,
        )?;
        let result = w
            .primitive(Universal, 3, &[0, 255])
            .and_then(|_| w.finish());
        assert!(result.is_err());
        assert!(w.finish().is_err());
    }
    Ok(())
}
