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
fn nested_open_pair_keeps_its_value_policy_and_identifier() -> Result<(), Error> {
    let entries = [
        (&[1][..], Bound::Required(INT)),
        (&[2][..], Bound::Optional(INT)),
        (&[3][..], Bound::Absent),
    ];
    for id in 1..=3 {
        let selector = [id];
        let pair = Schema::bind_open_pair(INT, &selector, &entries)?;
        let tagged = pair.schema()?.implicit(TagClass::ContextSpecific, 0)?;
        let fields = [Field::required(tagged), Field::required(INT)];
        let outer = Schema::sequence(&fields)?;
        let mut slots = [Slot::EMPTY; 5];
        // The following INTEGER belongs to the outer sequence, never the pair.
        let missing = [48, 8, 160, 3, 2, 1, id, 2, 1, 7];
        let present = [48, 11, 160, 6, 2, 1, id, 2, 1, 9, 2, 1, 7];
        for (wire, allowed) in [(&missing[..], id != 1), (&present[..], id != 3)] {
            let decoded = outer.decode_exact::<4>(wire, limits(4)?, &mut slots);
            assert_eq!(decoded.is_ok(), allowed);
            let mut stage = [0; 13];
            let pair_wire = wire
                .get(2..wire.len().saturating_sub(3))
                .ok_or(Error::Workspace)?;
            let mut parts = [Child::field(0, pair_wire), Child::field(1, &[2, 1, 7])];
            let mut index = [Slot::EMPTY; 5];
            let prepared = outer.prepare::<4>(
                Input::Children(&mut parts),
                limits(4)?,
                &mut stage,
                &mut index,
            );
            if allowed {
                assert_eq!(prepared?.encoded(), wire);
            } else {
                assert_eq!(prepared.err(), Some(Error::Membership));
            }
        }
        let wrong = [48, 8, 160, 3, 2, 1, 4, 2, 1, 7];
        assert_eq!(
            outer
                .decode_exact::<4>(&wrong, limits(4)?, &mut slots)
                .err(),
            Some(Error::Constraint)
        );
    }
    Ok(())
}

#[test]
fn nested_schema_preserves_original_and_limits_depth() -> Result<(), Error> {
    const SHALLOW: usize = Schema::traversal_storage::<1>();
    assert!(Schema::traversal_storage::<4>() > SHALLOW);
    assert!(SHALLOW > core::mem::size_of::<crate::Reader<'_, 1>>());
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
fn constants_follow_the_selected_codec_at_construction() -> Result<(), Error> {
    let oid = Schema::primitive(BasicType::ObjectIdentifier);
    let tagged = INT.implicit(TagClass::Application, 3)?;
    let declared = Schema::enumerated(&[&[1], &[2]])?;
    let text = Schema::general(GeneralStringProfile::STANDARD.with_japan_marc_cex());
    let marc = b"\x1b&@\x1b$B!!\x1b!F\x1cN!!\x1cO";
    let video = Schema::videotex(VideotexStringProfile::new(5).with_definitions(b"\x80!X\x85"));
    let body = b"\x1b%A\x1b.z\x19!\x1b%@";
    for (schema, good, bad) in [
        (oid, &[42][..], &[128][..]),
        (tagged, &[0, 128], &[0, 1]),
        (declared, &[1], &[3]),
        (Schema::named_bits(1), &[7, 128], &[0, 128]),
        (text, marc, b"\x1b!"),
        (video, body, b"\x1b%A"),
    ] {
        assert!(schema.exact_contents(bad).is_err());
        let pinned = schema.exact_contents(good)?;
        assert_eq!(pinned.exact_contents(good).err(), Some(Error::Schema));
        pinned.prepare::<4>(
            Input::Primitive(good),
            limits(4)?,
            &mut [0; 32],
            &mut [Slot::EMPTY],
        )?;
    }
    assert!(
        Schema::primitive(BasicType::GeneralString)
            .exact_contents(marc)
            .is_err()
    );
    assert!(
        Schema::primitive(BasicType::VideotexString)
            .exact_contents(body)
            .is_err()
    );
    Ok(())
}

#[test]
fn replay_ceiling_covers_default_and_agreed_profiles() -> Result<(), Error> {
    let standard = Schema::primitive(BasicType::VideotexString);
    let custom =
        Schema::videotex(VideotexStringProfile::new(usize::MAX).with_definitions(b"\x80!X\x85"));
    // The limit counts actual contents and dictionary size once. Text
    // without an IR 108 entry never loads definitions or replays macros.
    for (schema, wire, work) in [
        (standard, &b"\x15\x07\x1b%AX\x1b%@"[..], 1 + 7 + 8 * 7),
        (
            custom,
            b"\x15\x0b\x1b%A\x1b.z\x19!\x1b%@",
            1 + 11 + 8 * (11 + 4),
        ),
        (custom, b"\x15\x01A", 2),
    ] {
        let mut budget = limits(4)?;
        budget.work = work;
        schema.decode_exact::<4>(wire, budget, &mut [Slot::EMPTY])?;
        budget.work = work.saturating_sub(1);
        assert_eq!(
            schema
                .decode_exact::<4>(wire, budget, &mut [Slot::EMPTY])
                .err(),
            Some(Error::Work)
        );
    }
    Ok(())
}

#[test]
fn replay_reservation_is_shared_by_reader_and_writer() -> Result<(), Error> {
    let profile = VideotexStringProfile::new(5).with_definitions(b"\x80!X\x85");
    let text = Schema::videotex(profile);
    let seq = text.sequence_of(2, 2)?;
    let child = b"\x15\x0b\x1b%A\x1b.z\x19!\x1b%@";
    let wire = b"\x30\x1a\x15\x0b\x1b%A\x1b.z\x19!\x1b%@\x15\x0b\x1b%A\x1b.z\x19!\x1b%@";
    let mut budget = limits(4)?;
    let mut slots = [Slot::EMPTY; 3];
    // One root, then two children each spending 1 + 11 + 5.
    budget.work = 34;
    assert_eq!(
        seq.decode_exact::<4>(wire, budget, &mut slots).err(),
        Some(Error::Work)
    );
    budget.work = 35;
    seq.decode_exact::<4>(wire, budget, &mut slots)?;
    // Writing additionally inspects two 13-byte children and stages 28 bytes.
    for (work, expected) in [(88, Some(Error::Work)), (89, None)] {
        budget.work = work;
        let mut stage = [0; 28];
        let mut children = [Child::item(child); 2];
        let result = seq
            .prepare::<4>(
                Input::Children(&mut children),
                budget,
                &mut stage,
                &mut [Slot::EMPTY; 3],
            )
            .err();
        assert_eq!(result, expected);
        if expected.is_none() {
            assert_eq!(&stage, wire);
        }
    }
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
