//! Public archive consumer. Expected headers below are literals, not reader output.
extern crate std;

use super::write_sequence;
use brynja_encoding_der::{
    DerError, DerEvent, DerFramePlan, DerLimits, DerWriteError, Reader, TagClass,
};
use std::vec;

type Plan = DerFramePlan<4>;

fn limits([input, depth, nodes, children, id, len, value, work]: [usize; 8]) -> DerLimits {
    DerLimits::builder()
        .input_bytes(input)
        .unwrap()
        .depth(depth)
        .unwrap()
        .nodes(nodes)
        .unwrap()
        .children(children)
        .unwrap()
        .identifier_octets(id)
        .unwrap()
        .length_octets(len)
        .unwrap()
        .value_bytes(value)
        .unwrap()
        .work(work)
        .unwrap()
        .build()
        .unwrap()
}

const LARGE: [usize; 8] = [usize::MAX, 4, 256, 256, 11, 9, usize::MAX, usize::MAX];

#[test]
fn exact_wire_headers_in_both_directions() {
    use TagClass::{Application, ContextSpecific, Private, Universal};
    let l = limits(LARGE);
    for (class, number, id) in [
        (Universal, 4, &[4][..]),
        (Application, 0, &[0x40]),
        (ContextSpecific, 30, &[0x9e]),
        (Private, 31, &[0xdf, 31]),
        (Application, 127, &[0x5f, 127]),
        (ContextSpecific, 128, &[0x9f, 0x81, 0]),
        (Private, 16383, &[0xdf, 0xff, 0x7f]),
        (Universal, 16384, &[0x1f, 0x81, 0x80, 0]),
        (
            Private,
            u64::MAX,
            &[
                0xdf, 0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
            ],
        ),
    ] {
        for (size, length) in [
            (0, &[0][..]),
            (1, &[1]),
            (127, &[127]),
            (128, &[0x81, 128]),
            (255, &[0x81, 255]),
            (256, &[0x82, 1, 0]),
            (65536, &[0x83, 1, 0, 0]),
        ] {
            let body = vec![0x39; size];
            let wire = [id, length, &body].concat();
            let mut reader = Reader::<4>::new(&wire, l).unwrap();
            let Some(DerEvent::Primitive(e)) = reader.next_event().unwrap() else {
                panic!("primitive")
            };
            assert_eq!(
                (e.tag().class(), e.tag().number(), e.contents()),
                (class, number, body.as_slice())
            );
            let plan = Plan::measure(
                e.tag().class(),
                e.tag().number(),
                e.tag().is_constructed(),
                e.contents().len(),
                l,
            )
            .unwrap();
            assert_eq!(plan.encoded_len(), wire.len());
            let mut out = vec![0xa5; wire.len()];
            plan.write_exact(e.contents(), &mut out).unwrap();
            assert_eq!(out, wire);
            assert!(reader.next_event().unwrap().is_none());
        }
    }
}

#[test]
fn limits_include_outer_envelope_and_all_children() {
    let body = [0x30, 2, 4, 0, 5, 0];
    let exact = [8, 2, 4, 2, 1, 1, 6, 16]; // work: 8 + 4 + 2 + 2
    let mut out = [0; 8];
    write_sequence(&body, &mut out, limits(exact)).unwrap();
    assert_eq!(out, [0x30, 6, 0x30, 2, 4, 0, 5, 0]);
    for (i, error) in [
        (0, DerError::InputLimit),
        (1, DerError::DepthLimit),
        (2, DerError::NodeLimit),
        (3, DerError::ChildLimit),
        (4, DerError::InvalidLimits),
        (5, DerError::InvalidLimits),
        (6, DerError::ValueLimit),
        (7, DerError::WorkLimit),
    ] {
        let mut lower = exact;
        lower[i] -= 1;
        out.fill(0xa5);
        assert_eq!(
            write_sequence(&body, &mut out, limits(lower)),
            Err(DerWriteError::Framing(error))
        );
        assert_eq!(out, [0xa5; 8]);
    }
    let mut narrow = LARGE;
    narrow[4] = 1;
    narrow[5] = 1;
    for (tag, size, error) in [
        (31, 0, DerError::IdentifierOctetsLimit),
        (4, 128, DerError::LengthOctetsLimit),
        (0, 0, DerError::EndOfContents),
    ] {
        assert_eq!(
            Plan::measure(TagClass::Universal, tag, false, size, limits(narrow)).err(),
            Some(error.into())
        );
    }
    assert_eq!(
        Plan::measure(TagClass::Universal, 4, false, usize::MAX, limits(LARGE)).err(),
        Some(DerError::LengthOverflow.into())
    );
}

#[test]
fn failure_never_publishes_a_prefix() {
    let l = limits(LARGE);
    let plan = Plan::measure(TagClass::Universal, 16, true, 4, l).unwrap();
    for n in 0..=8 {
        let mut out = vec![0xa5; n];
        if n != plan.encoded_len() {
            assert_eq!(
                plan.write_exact(&[5, 0, 5, 0], &mut out),
                Err(DerWriteError::DestinationLength)
            );
        } else {
            assert_eq!(
                plan.write_exact(&[5, 0], &mut out),
                Err(DerWriteError::ContentsLength)
            );
            for body in [[5, 0, 4, 1], [4, 0, 0x30, 0x80], [5, 0, 4, 0x81]] {
                assert!(matches!(
                    plan.write_exact(&body, &mut out),
                    Err(DerWriteError::Framing(_))
                ));
            }
        }
        assert!(out.iter().all(|b| *b == 0xa5));
    }
}

#[test]
fn two_octet_child_contents_match_full_reader_acceptance() {
    let l = limits(LARGE);
    for n in 0..=u16::MAX {
        let [a, b] = n.to_be_bytes();
        let wire = [0x30, 2, a, b];
        let mut r = Reader::<4>::new(&wire, l).unwrap();
        let accepted = loop {
            match r.next_event() {
                Ok(Some(_)) => {}
                Ok(None) => break true,
                Err(_) => break false,
            }
        };
        let mut out = [0xa5; 4];
        assert_eq!(write_sequence(&[a, b], &mut out, l).is_ok(), accepted);
        assert_eq!(out, if accepted { wire } else { [0xa5; 4] });
    }
}
