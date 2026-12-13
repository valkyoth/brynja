//! Guarded encoding lifecycle, including late failure after output is staged.
#![cfg(feature = "secret-output")]

use brynja_core::{OwnedSecretRegion, SecretRegionInitialization};
use brynja_encoding_ber::{
    BasicType::*,
    BerLimits, DecodeError, DecodeLimits, EncodeError as Error,
    LengthForm::{Definite, Indefinite},
    TagClass::Application,
    schema::{
        Field, Schema, Slot,
        secret::{Child, Destination, Encoded, Input, MAX_NODES},
    },
};

const LIMITS: DecodeLimits = DecodeLimits {
    framing: BerLimits {
        input_bytes: 128,
        nodes: 16,
        depth: 4,
        work: 144,
    },
    value_bytes: 32,
    work: 128,
};
const OCTETS: Schema<'static> = Schema::basic(OctetString);
const NIL: Schema<'static> = Schema::basic(Null);

fn own<'a>(storage: &'a mut [u8], data: &[u8]) -> Result<OwnedSecretRegion<'a>, Error> {
    let mut init = SecretRegionInitialization::begin(storage).map_err(|_| Error::Workspace)?;
    init.write(data).map_err(|_| Error::Workspace)?;
    init.finish().map_err(|_| Error::Workspace)
}

fn encode<'a>(
    out: &'a mut [u8],
    schema: Schema<'_>,
    input: Input<'_>,
) -> Result<Encoded<'a>, Error> {
    assert_eq!(input.encoded_len::<4, 8>(schema, LIMITS)?, out.len());
    let mut scratch = [0x55; 32];
    let result = Destination::new(out)?.encode::<4, 8>(schema, input, LIMITS, &mut scratch);
    assert_eq!(scratch, [0; 32]);
    result
}

#[test]
fn guarded_primitive_transfer_cancellation_and_unwind() -> Result<(), Error> {
    let mut dst = [0x55; 4];
    drop(Destination::new(&mut dst)?);
    assert_eq!(dst, [0; 4]);
    assert!(Destination::new(&mut []).is_err());
    let mut storage = [0; 2];
    let payload = own(&mut storage, b"ab")?;
    let encoded = encode(&mut dst, OCTETS, Input::Primitive(&payload))?;
    assert_eq!(encoded.encoded_len(), 4);
    let next = encoded.into_region();
    assert_eq!(next.expose(), b"\x04\x02ab");
    drop(next);
    assert_eq!(dst, [0; 4]);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), Error> {
        let _owned = encode(&mut dst, OCTETS, Input::Primitive(&payload))?;
        std::panic::resume_unwind(Box::new(()))
    }));
    assert!(result.is_err());
    assert_eq!(dst, [0; 4]);
    assert_eq!(payload.expose(), b"ab");
    drop(payload);
    assert_eq!(storage, [0; 2]);
    Ok(())
}

#[test]
fn guarded_integer_contents_and_workspace_lifetime() -> Result<(), Error> {
    let vectors: &[(&[u8], &[u8], &[u8])] = &[
        (&[0, 0, 0], &[0], &[0]),
        (&[0, 0x7f], &[0x7f], &[0x7f]),
        (&[0x80], &[0x80], &[0, 0x80]),
        (&[0, 0, 0x80], &[0, 0x80], &[0, 0x80]),
        (&[0xff, 0xff], &[0xff], &[0, 0xff, 0xff]),
        (&[0xff, 0x80], &[0x80], &[0, 0xff, 0x80]),
        (&[0xff, 0x7f], &[0xff, 0x7f], &[0, 0xff, 0x7f]),
    ];
    for &(raw, signed, unsigned) in vectors {
        let mut storage = [0; 3];
        let source = own(storage.get_mut(..raw.len()).ok_or(Error::Workspace)?, raw)?;
        for (is_signed, expected) in [(true, signed), (false, unsigned)] {
            let mut work = [0x55; 5];
            let value = if is_signed {
                Input::signed_into(&source, &mut work)?
            } else {
                Input::unsigned_into(&source, &mut work)?
            };
            assert_eq!(value.expose(), expected);
            let mut wire = vec![0x55; expected.len() + 2];
            let encoded = encode(&mut wire, Schema::basic(Integer), Input::Primitive(&value))?;
            let mut answer = vec![
                2,
                u8::try_from(expected.len()).map_err(|_| Error::Workspace)?,
            ];
            answer.extend_from_slice(expected);
            assert_eq!(encoded.into_region().expose(), answer);
            assert!(wire.iter().all(|&b| b == 0));
            drop(value);
            assert_eq!(work, [0; 5]);
            let mut short = vec![0x55; expected.len() - 1];
            let failure = if is_signed {
                Input::signed_into(&source, &mut short)
            } else {
                Input::unsigned_into(&source, &mut short)
            };
            assert_eq!(failure.err(), Some(Error::Workspace));
            assert!(short.iter().all(|&b| b == 0));
            assert_eq!(source.expose(), raw);
        }
        drop(source);
        assert_eq!(storage, [0; 3]);
    }
    Ok(())
}

#[test]
fn guarded_constraints_charge_the_full_enumeration() -> Result<(), Error> {
    use brynja_encoding_ber::schema::Input as PublicInput;

    let allowed: &[&[u8]] = &[&[1, 2], &[0], &[1, 3]];
    let schema = Schema::enumerated(allowed)?;
    let exact = schema.exact_contents(&[1, 2])?;
    // Same first match, same budget: public stops after 1 + 2 + 1 + 2
    // units. Guarded output must also charge the remaining two entries.
    let tight = DecodeLimits { work: 6, ..LIMITS };
    let mut stage = [0; 4];
    let mut slots = [Slot::EMPTY];
    let public = schema.prepare::<4>(
        PublicInput::Primitive(&[1, 2]),
        tight,
        &mut stage,
        &mut slots,
        &mut [],
    )?;
    assert_eq!(public.encoded(), &[10, 2, 1, 2]);
    let mut storage = [0; 2];
    let first = own(&mut storage, &[1, 2])?;
    let mut wire = [0x55; 4];
    assert_eq!(
        Destination::new(&mut wire)?
            .encode::<4, 1>(schema, Input::Primitive(&first), tight, &mut [])
            .err(),
        Some(Error::Validation(DecodeError::Work))
    );
    assert_eq!(wire, [0; 4]);
    let full = DecodeLimits { work: 10, ..LIMITS };
    let guarded = Destination::new(&mut wire)?.encode::<4, 1>(
        schema,
        Input::Primitive(&first),
        full,
        &mut [],
    )?;
    assert_eq!(guarded.into_region().expose(), public.encoded());
    assert_eq!(wire, [0; 4]);

    for raw in [[1, 2], [1, 3], [2, 2], [1, 4]] {
        let mut storage = [0; 2];
        let source = own(&mut storage, &raw)?;
        // Tag + value bytes + three candidates + two equal-width comparisons.
        // The extra exact constraint charges two more, even on a mismatch.
        for (ty, cost, valid) in [
            (schema, 10, raw == [1, 2] || raw == [1, 3]),
            (exact, 12, raw == [1, 2]),
        ] {
            for work in [cost - 1, cost] {
                let mut wire = [0x55; 4];
                let result = Destination::new(&mut wire)?.encode::<4, 1>(
                    ty,
                    Input::Primitive(&source),
                    DecodeLimits { work, ..LIMITS },
                    &mut [],
                );
                let expected = if work < cost {
                    Some(Error::Validation(DecodeError::Work))
                } else if valid {
                    None
                } else {
                    Some(Error::Validation(DecodeError::Constraint))
                };
                assert_eq!(result.err(), expected);
                assert_eq!(wire, [0; 4]);
            }
        }
    }
    Ok(())
}

#[test]
fn guarded_node_capacity_is_bounded() -> Result<(), Error> {
    assert_eq!(MAX_NODES, 256);
    let len = Input::Empty.encoded_len::<4, MAX_NODES>(NIL, LIMITS)?;
    assert_eq!(len, 2);
    let mut dst = [0x55; 2];
    let value =
        Destination::new(&mut dst)?.encode::<4, MAX_NODES>(NIL, Input::Empty, LIMITS, &mut [])?;
    assert_eq!(value.into_region().expose(), &[5, 0]);
    assert_eq!(dst, [0; 2]);
    Ok(())
}

#[test]
fn guarded_nested_segments_transfer_and_cleanup() -> Result<(), Error> {
    let mut source = [0; 2];
    let owner = own(&mut source, b"ab")?;
    let mut child = [0; 4];
    let leaf = encode(&mut child, OCTETS, Input::Primitive(&owner))?;
    let mut joined = [0; 12];
    let value = encode(
        &mut joined,
        OCTETS,
        Input::Segments(Indefinite, &[&leaf, &leaf]),
    )?;
    let mut nested = [0; 14];
    let outer = encode(&mut nested, OCTETS, Input::Segments(Definite, &[&value]))?;
    let octets = outer.into_region();
    assert_eq!(octets.expose(), b"\x24\x0c\x24\x80\x04\x02ab\x04\x02ab\0\0");
    drop(octets);
    let mut workspace = [0x55; 3];
    nested.fill(0x55);
    assert!(
        Destination::new(&mut nested)?
            .encode::<4, 8>(
                OCTETS,
                Input::Segments(Definite, &[&value]),
                LIMITS,
                &mut workspace
            )
            .is_err()
    );
    assert_eq!(workspace, [0; 3]);
    assert_eq!(nested, [0; 14]);
    drop(value);
    assert_eq!(joined, [0; 12]);
    drop(leaf);
    assert_eq!(child, [0; 4]);
    assert_eq!(owner.expose(), b"ab");
    Ok(())
}

#[test]
fn mixed_public_fields_choice_tags_and_collections() -> Result<(), Error> {
    let mut slots = [Slot::EMPTY];
    let public = NIL.decode_exact::<4>(&[5, 0], LIMITS, &mut slots, &mut [])?;
    let mut child = [0; 2];
    let value = encode(&mut child, OCTETS, Input::Empty)?;
    let arms = [NIL, OCTETS];
    let choice = Schema::choice(&arms)?;
    let mut chosen = [0; 2];
    let selected = encode(&mut chosen, choice, Input::Selected(&value))?;
    let set_fields = [Field::required(NIL), Field::required(OCTETS)];
    let set = Schema::set(&set_fields)?;
    let mut out = [0; 6];
    let fields = [Child::field(1, &selected), Child::public_field(0, &public)];
    let mixed = encode(&mut out, set, Input::Children(Definite, &fields))?;
    assert_eq!(mixed.into_region().expose(), &[0x31, 4, 4, 0, 5, 0]);
    assert_eq!(out, [0; 6]);
    let items = [Child::public_item(&public), Child::item(&selected)];
    let list = encode(
        &mut out,
        choice.set_of(2, 2)?,
        Input::Children(Definite, &items),
    )?;
    assert_eq!(list.into_region().expose(), &[0x31, 4, 5, 0, 4, 0]);
    let wrapped = encode(
        &mut out,
        choice.explicit(Application, 3)?,
        Input::Children(Indefinite, &[Child::item(&selected)]),
    )?;
    assert_eq!(wrapped.into_region().expose(), &[0x63, 128, 4, 0, 0, 0]);
    drop(selected);
    assert_eq!(chosen, [0; 2]);
    Ok(())
}

#[test]
fn binary_profile_checks_selected_leaves_and_extensions() -> Result<(), Error> {
    // Trailing zeroes do not count toward the named width. A later
    // set bit changes validity even at the same encoded length.
    for (last, accepted) in [(0, true), (1, false)] {
        let mut source = [0; 3];
        let payload = own(&mut source, &[0, 0x80, last])?;
        let mut dst = [0x55; 5];
        let result = encode(&mut dst, Schema::named_bits(1), Input::Primitive(&payload));
        if accepted {
            assert_eq!(result?.into_region().expose(), [3, 3, 0, 0x80, 0]);
        } else {
            assert_eq!(
                result.err(),
                Some(Error::Validation(DecodeError::Constraint))
            );
        }
        assert_eq!(dst, [0; 5]);
    }
    let mut child = [0; 2];
    let tagged = OCTETS.implicit(Application, 2)?;
    let leaf = encode(&mut child, tagged, Input::Empty)?;
    let text = Schema::basic(GeneralString).implicit(Application, 2)?;
    let arms = [NIL, text];
    let binary = [NIL, OCTETS];
    for schema in [
        Schema::opaque(),
        Schema::choice(&arms)?,
        Schema::choice_extensible(&binary)?,
    ] {
        let mut out = [0x55; 2];
        assert_eq!(
            encode(&mut out, schema, Input::Selected(&leaf)).err(),
            Some(Error::Validation(DecodeError::Schema))
        );
        assert_eq!(out, [0; 2]);
    }
    let mut out = [0x55; 4];
    let unknown = Schema::sequence_extensible(&[], &[])?;
    assert_eq!(
        encode(
            &mut out,
            unknown,
            Input::Children(Definite, &[Child::field(0, &leaf)])
        )
        .err(),
        Some(Error::Validation(DecodeError::Schema))
    );
    assert_eq!(out, [0; 4]);
    let mut slots = [Slot::EMPTY];
    let public = text.decode_exact::<4>(&[0x42, 0], LIMITS, &mut slots, &mut [])?;
    let wrapped = text.explicit(Application, 3)?;
    assert_eq!(
        encode(
            &mut out,
            wrapped,
            Input::Children(Definite, &[Child::public_item(&public)])
        )
        .err(),
        Some(Error::Validation(DecodeError::Schema))
    );
    assert_eq!(out, [0; 4]);
    Ok(())
}

#[test]
fn early_length_and_late_slot_or_field_failure_clear_output() -> Result<(), Error> {
    let mut child = [0; 2];
    let leaf = encode(&mut child, NIL, Input::Empty)?;
    let fields = [Field::required(NIL)];
    let schema = Schema::sequence(&fields)?;
    let mut scratch = [0x55; 8];
    let mut short = [0x55; 3];
    let children = [Child::field(0, &leaf)];
    assert_eq!(
        Destination::new(&mut short)?
            .encode::<4, 2>(
                schema,
                Input::Children(Definite, &children),
                LIMITS,
                &mut scratch
            )
            .err(),
        Some(Error::DestinationLength)
    );
    assert_eq!(short, [0; 3]);
    assert_eq!(scratch, [0; 8]);
    let mut out = [0x55; 4];
    for wrong_field in [false, true] {
        scratch.fill(0x55);
        let destination = Destination::new(&mut out)?;
        let error = if wrong_field {
            destination
                .encode::<4, 2>(
                    schema,
                    Input::Children(Definite, &[Child::field(1, &leaf)]),
                    LIMITS,
                    &mut scratch,
                )
                .err()
        } else {
            destination
                .encode::<4, 1>(
                    schema,
                    Input::Children(Definite, &children),
                    LIMITS,
                    &mut scratch,
                )
                .err()
        };
        assert_eq!(
            error,
            Some(Error::Validation(if wrong_field {
                DecodeError::Membership
            } else {
                DecodeError::Workspace
            }))
        );
        assert_eq!(out, [0; 4]);
        assert_eq!(scratch, [0; 8]);
    }
    assert_eq!(leaf.into_region().expose(), &[5, 0]);
    assert_eq!(child, [0; 2]);
    Ok(())
}
