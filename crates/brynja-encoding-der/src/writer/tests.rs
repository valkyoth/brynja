use super::{DerError, DerFramePlan, DerLimits, DerWriteError, HEADER_CAPACITY, Header, TagClass};

fn limits(depth: usize, work: usize) -> Result<DerLimits, DerWriteError> {
    let make = || {
        DerLimits::builder()
            .input_bytes(256)?
            .depth(depth)?
            .nodes(8)?
            .children(8)?
            .identifier_octets(11)?
            .length_octets(4)?
            .value_bytes(256)?
            .work(work)?
            .build()
    };
    make().map_err(|_| DerError::InvalidLimits.into())
}

#[test]
fn literal_high_tag_and_long_length() -> Result<(), DerWriteError> {
    let plan =
        DerFramePlan::<1>::measure(TagClass::ContextSpecific, 128, false, 128, limits(1, 133)?)?;
    let body = [0x55; 128];
    let mut output = [0; 133];
    assert_eq!(plan.encoded_len(), output.len());
    plan.write_exact(&body, &mut output)?;
    assert_eq!(
        output.split_at(5),
        (&[0x9f, 0x81, 0x00, 0x81, 0x80][..], &body[..])
    );
    Ok(())
}

#[test]
fn planned_root_shares_work_and_late_errors_preserve_output() -> Result<(), DerWriteError> {
    // SEQUENCE of two empty frames: 6 + 2 + 2 units of work.
    let plan =
        |work| DerFramePlan::<1>::measure(TagClass::Universal, 16, true, 4, limits(1, work)?);
    let mut out = [0xa5; 6];
    assert_eq!(
        plan(9)?.write_exact(&[5, 0, 5, 0], &mut out),
        Err(DerError::WorkLimit.into())
    );
    assert_eq!(out, [0xa5; 6]);
    assert_eq!(
        plan(10)?.write_exact(&[5, 0, 4, 1], &mut out),
        Err(DerError::BoundaryViolation.into())
    );
    assert_eq!(out, [0xa5; 6]);
    plan(10)?.write_exact(&[5, 0, 5, 0], &mut out)?;
    assert_eq!(out, [0x30, 4, 5, 0, 5, 0]);
    Ok(())
}

#[test]
fn rejects_depth_larger_than_static_stack() -> Result<(), DerWriteError> {
    assert_eq!(
        DerFramePlan::<1>::measure(TagClass::Universal, 16, true, 0, limits(2, 20)?).err(),
        Some(DerWriteError::Framing(DerError::InvalidLimits))
    );
    Ok(())
}

#[test]
fn framing_does_not_choose_set_order() -> Result<(), DerWriteError> {
    use crate::{Asn1Error, CanonicalSet, CanonicalSetOf, DerEvent, Reader};
    let l = limits(2, 32)?;
    let plan = DerFramePlan::<2>::measure(TagClass::Universal, 17, true, 6, l)?;
    let mut out = [0; 8];
    plan.write_exact(&[2, 1, 1, 2, 1, 2], &mut out)?;
    let mut reader = Reader::<2>::new(&out, l)?;
    let Some(DerEvent::ConstructedStart(set)) = reader.next_event()? else {
        return Err(DerError::BoundaryViolation.into());
    };
    // Two INTEGERs in ascending value order: valid SET OF ordering, but
    // duplicate direct tags when checked as SET components.
    assert!(CanonicalSetOf::decode::<2>(set, l).is_ok());
    assert_eq!(
        CanonicalSet::decode::<2>(set, l).err(),
        Some(Asn1Error::InvalidSetOrder)
    );
    Ok(())
}

#[test]
fn header_cursor_cannot_move_backwards() {
    let header = Header {
        bytes: [0; HEADER_CAPACITY],
        used: 2,
    };
    assert_eq!(header.octets_since(1), Ok(1));
    assert_eq!(header.octets_since(2), Ok(0));
    assert_eq!(header.octets_since(3), Err(DerError::LengthOverflow));
}
