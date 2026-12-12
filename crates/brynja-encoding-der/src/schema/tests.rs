use super::*;

const INT: Schema<'static> = Schema::primitive(BasicType::Integer);

fn limits(depth: usize) -> Result<Limits, Error> {
    let der = (|| {
        DerLimits::builder()
            .input_bytes(128)?
            .depth(depth)?
            .nodes(16)?
            .children(8)?
            .identifier_octets(6)?
            .length_octets(2)?
            .value_bytes(120)?
            .work(1024)?
            .build()
    })()
    .map_err(|_| DerError::InvalidLimits)?;
    Ok(Limits { der, work: 4096 })
}

#[test]
fn nested_schema_preserves_original_and_limits_depth() -> Result<(), Error> {
    let inner = INT.explicit(TagClass::ContextSpecific, 2)?;
    let outer = inner.sequence_of(1, 1)?;
    let wire = [48, 5, 162, 3, 2, 1, 1];
    let mut slots = [Slot::EMPTY; 3];
    let doc = outer.decode_exact::<4>(&wire, limits(4)?, &mut slots)?;
    assert_eq!(doc.node_count(), 3);
    let node = doc.node(2).ok_or(Error::Workspace)?;
    assert_eq!(node.parent(), Some(1));
    assert_eq!(node.element().encoded(), &[2, 1, 1]);
    assert!(
        outer
            .decode_exact::<4>(&wire, limits(1)?, &mut slots)
            .is_err()
    );
    Ok(())
}

#[test]
fn set_of_all_small_permutations_and_fixed_commit() -> Result<(), Error> {
    let set = INT.set_of(3, 3)?;
    for [a, b, c] in [
        [1, 2, 3],
        [1, 3, 2],
        [2, 1, 3],
        [2, 3, 1],
        [3, 1, 2],
        [3, 2, 1],
    ] {
        let wire = [49, 9, 2, 1, a, 2, 1, b, 2, 1, c];
        let mut slots = [Slot::EMPTY; 4];
        assert_eq!(
            set.decode_exact::<4>(&wire, limits(4)?, &mut slots).is_ok(),
            a < b && b < c
        );
        let mut stage = [0; 11];
        let doc = set.prepare::<4>(
            Input::Children(&mut [
                Child::item(&[2, 1, a]),
                Child::item(&[2, 1, b]),
                Child::item(&[2, 1, c]),
            ]),
            limits(4)?,
            &mut stage,
            &mut slots,
        )?;
        let mut short = [42; 10];
        assert_eq!(
            doc.write_exact(&mut short),
            Err(Error::Write(DerWriteError::DestinationLength))
        );
        assert_eq!(short, [42; 10]);
        let mut out = [0; 11];
        doc.write_exact(&mut out)?;
        assert_eq!(out, [49, 9, 2, 1, 1, 2, 1, 2, 2, 1, 3]);
    }
    Ok(())
}

#[test]
fn schema_budget_shared_across_children() -> Result<(), Error> {
    let seq = INT.sequence_of(2, 2)?;
    let wire = [48, 6, 2, 1, 1, 2, 1, 2];
    let mut limits = limits(4)?;
    let mut slots = [Slot::EMPTY; 3];
    // One root selection and two primitive selections plus their contents.
    limits.work = 4;
    assert_eq!(
        seq.decode_exact::<4>(&wire, limits, &mut slots).err(),
        Some(Error::Work)
    );
    limits.work = 5;
    seq.decode_exact::<4>(&wire, limits, &mut slots)?;
    Ok(())
}
