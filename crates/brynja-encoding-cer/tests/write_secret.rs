//! Guarded binary ownership. No secret output is available on error.
#![cfg(feature = "secret-output")]
use brynja_core::{OwnedSecretRegion, SecretRegionInitialization};
use brynja_encoding_cer::{
    BasicType::*,
    CerLimits, DecodeError as D, DecodeLimits, EncodeError as E,
    schema::{
        Field, Schema, Slot, Workspace,
        secret::{Child, Destination, Encoded, Input},
    },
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

fn own<'a>(dst: &'a mut [u8], data: &[u8]) -> Result<OwnedSecretRegion<'a>, E> {
    let mut init = SecretRegionInitialization::begin(dst).map_err(|_| E::Workspace)?;
    init.write(data).map_err(|_| E::Workspace)?;
    init.finish().map_err(|_| E::Workspace)
}

fn encode<'a>(schema: Schema<'_>, input: Input<'_>, out: &'a mut [u8]) -> Result<Encoded<'a>, E> {
    let mut order = [77; 4];
    let mut scratch = [0x55; 1024];
    let result = Destination::new(out)?.encode::<8>(
        schema,
        input,
        LIMITS,
        Workspace {
            slots: &mut [Slot::EMPTY; 8],
            scratch: &mut scratch,
            order: &mut order,
        },
    );
    assert_eq!(scratch, [0; 1024]);
    assert_eq!(order, [0; 4]);
    result
}

#[test]
fn guarded_integer_builders_and_explicit_handoff_clear_on_drop() -> Result<(), E> {
    for (signed, original, canonical) in [
        (true, [255, 255, 128], &[128][..]),
        (true, [0, 0, 127], &[127]),
        (false, [0, 0, 255], &[0, 255]),
        (false, [0; 3], &[0]),
    ] {
        let mut bytes = [0; 3];
        let value = own(&mut bytes, &original)?;
        let mut storage = [0x55; 4];
        let n = if signed {
            Input::signed_into(&value, &mut storage)?
        } else {
            Input::unsigned_into(&value, &mut storage)?
        };
        assert_eq!(n.expose(), canonical);
        let schema = Schema::basic(Integer);
        let input = Input::Primitive(&n);
        let mut dst = vec![0x55; input.encoded_len::<8>(schema, LIMITS)?];
        let encoded = encode(schema, input, &mut dst)?;
        let owner = encoded.into_region();
        assert_eq!(
            owner.expose(),
            [
                &[2, u8::try_from(canonical.len()).map_err(|_| E::Workspace)?][..],
                canonical
            ]
            .concat()
        );
        drop(owner);
        assert!(dst.iter().all(|&b| b == 0));
        drop(n);
        assert_eq!(storage, [0; 4]);
        drop(value);
        assert_eq!(bytes, [0; 3]);
    }
    let mut short = [55; 1];
    let mut src = [0; 1];
    let n = own(&mut src, &[255])?;
    assert_eq!(
        Input::unsigned_into(&n, &mut short).err(),
        Some(E::Workspace)
    );
    assert_eq!(short, [0]);
    Ok(())
}

#[test]
fn guarded_fragments_clear_on_success_and_late_errors() -> Result<(), E> {
    let mut source = [0; 1000];
    let payload = own(&mut source, &[128; 1000])?;
    let make = || Input::Bits {
        data: &payload,
        unused: 7,
    };
    let schema = Schema::named_bits(7993);
    let len = make().encoded_len::<8>(schema, LIMITS)?;
    assert_eq!(len, 1012);
    let mut dst = [0x55; 1012];
    let result = encode(schema, make(), &mut dst)?;
    assert_eq!(result.encoded_len(), 1012);
    let expected = [
        &[35, 128, 3, 130, 3, 232, 0][..],
        &[128; 999],
        &[3, 2, 7, 128, 0, 0],
    ]
    .concat();
    assert_eq!(result.into_region().expose(), expected);
    assert_eq!(dst, [0; 1012]);
    for (s, reason) in [
        (Schema::named_bits(7992), D::Constraint),
        (Schema::basic(GeneralString), D::Schema),
    ] {
        dst.fill(0x55);
        let input = match reason {
            D::Constraint => make(),
            _ => Input::Primitive(&payload),
        };
        let size = input.encoded_len::<8>(s, LIMITS)?;
        let region = dst.get_mut(..size).ok_or(E::Workspace)?;
        assert_eq!(encode(s, input, region).err(), Some(E::Validation(reason)));
        assert!(region.iter().all(|&b| b == 0));
    }
    assert_eq!(payload.expose(), &[128; 1000]);
    Ok(())
}

#[test]
fn mixed_set_of_uses_full_tlvs_and_clears_all_work_areas() -> Result<(), E> {
    let mut source = [0; 1];
    let payload = own(&mut source, &[7])?;
    let int = Schema::basic(Integer);
    let list = int.set_of(2, 2)?;
    let mut child_dst = [0x55; 3];
    let private = encode(int, Input::Primitive(&payload), &mut child_dst)?;
    let mut slots = [Slot::EMPTY];
    let public = int.decode_exact::<8>(&[2, 1, 3], LIMITS, &mut slots, &mut [])?;
    let children = [Child::item(&private), Child::public_item(&public)];
    let mut dst = [0x55; 10];
    let result = encode(list, Input::Children(&children), &mut dst)?;
    assert_eq!(
        result.into_region().expose(),
        &[49, 128, 2, 1, 3, 2, 1, 7, 0, 0]
    );
    assert_eq!(dst, [0; 10]);
    for (count, space, reason) in [(3, 1, E::Workspace), (2, 2, E::Validation(D::Workspace))] {
        let mut order = vec![66; space];
        let mut scratch = vec![7; 12];
        dst.fill(0x55);
        let mut slots = vec![Slot::EMPTY; count];
        let result = Destination::new(&mut dst)?.encode::<8>(
            list,
            Input::Children(&children),
            LIMITS,
            Workspace {
                slots: &mut slots,
                order: &mut order,
                scratch: &mut scratch,
            },
        );
        assert_eq!(result.err(), Some(reason));
        assert_eq!(dst, [0; 10]);
        assert!(order.iter().all(|&n| n == 0));
        assert_eq!(scratch, [0; 12]);
    }
    drop(private);
    assert_eq!(child_dst, [0; 3]);
    drop(payload);
    assert_eq!(source, [0; 1]);
    Ok(())
}

#[test]
fn private_constraints_charge_every_equal_length_entry() -> Result<(), E> {
    let mut src = [0; 1];
    let payload = own(&mut src, &[1])?;
    let items = [&[1][..], &[0, 128], &[3]];
    let enumeration = Schema::enumerated(&items)?.exact_contents(&[1])?;
    // One tag, one payload octet, one exact byte, three probes, two octets.
    let mut limits = DecodeLimits { work: 7, ..LIMITS };
    let mut slots = [Slot::EMPTY];
    enumeration.decode_exact::<8>(&[10, 1, 1], limits, &mut slots, &mut [])?;
    let mut dst = [0x55; 3];
    let too_short = Destination::new(&mut dst)?.encode::<8>(
        enumeration,
        Input::Primitive(&payload),
        limits,
        Workspace::from_slots(&mut slots),
    );
    assert_eq!(too_short.err(), Some(E::Validation(D::Work)));
    assert_eq!(dst, [0; 3]);
    limits.work = 8;
    let valid = Destination::new(&mut dst)?.encode::<8>(
        enumeration,
        Input::Primitive(&payload),
        limits,
        Workspace::from_slots(&mut slots),
    )?;
    assert_eq!(valid.into_region().expose(), &[10, 1, 1]);
    assert_eq!(dst, [0; 3]);
    let wrong = Schema::basic(Integer).exact_contents(&[2])?;
    assert_eq!(
        encode(wrong, Input::Primitive(&payload), &mut dst).err(),
        Some(E::Validation(D::Constraint))
    );
    assert_eq!(dst, [0; 3]);
    Ok(())
}

#[test]
fn guarded_defaults_and_chosen_binary_leaves() -> Result<(), E> {
    let int = Schema::basic(Integer);
    let choices = [int, Schema::basic(GeneralString)];
    let choice = Schema::choice(&choices)?;
    let mut slots = [Slot::EMPTY];
    let default = choice.decode_exact::<8>(&[2, 1, 42], LIMITS, &mut slots, &mut [])?;
    let fields = [
        Field::defaulted(&default),
        Field::required(Schema::basic(Null)),
    ];
    let parent = Schema::set(&fields)?;
    let mut src = [0; 1];
    let id = own(&mut src, &[42])?;
    let mut dst = [0; 3];
    let private = encode(int, Input::Primitive(&id), &mut dst)?;
    let mut selected = [0; 3];
    let item = encode(choice, Input::Selected(&private), &mut selected)?;
    let mut null = [0; 2];
    let empty = encode(Schema::basic(Null), Input::Empty, &mut null)?;
    let children = [Child::field(1, &empty), Child::field(0, &item)];
    let mut wire = [0; 6];
    let encoded = encode(parent, Input::Children(&children), &mut wire)?;
    assert_eq!(encoded.into_region().expose(), &[49, 128, 5, 0, 0, 0]);
    assert_eq!(wire, [0; 6]);
    let mut text_slots = [Slot::EMPTY];
    let text = choice.decode_exact::<8>(&[27, 1, b'A'], LIMITS, &mut text_slots, &mut [])?;
    let mixed = [Child::public_field(0, &text), Child::field(1, &empty)];
    let mut out = [0x55; 9];
    assert_eq!(
        encode(parent, Input::Children(&mixed), &mut out).err(),
        Some(E::Validation(D::Schema))
    );
    assert_eq!(out, [0; 9]);
    Ok(())
}

#[test]
fn cancelled_and_wrong_size_destinations_never_retain_bytes() -> Result<(), E> {
    assert_eq!(Destination::new(&mut []).err(), Some(E::Workspace));
    let mut dst = [0x55; 3];
    drop(Destination::new(&mut dst)?);
    assert_eq!(dst, [0; 3]);
    dst.fill(0x55);
    assert_eq!(
        encode(Schema::basic(Null), Input::Empty, &mut dst).err(),
        Some(E::DestinationLength)
    );
    assert_eq!(dst, [0; 3]);
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), E> {
        let mut data = [0];
        let owner = own(&mut data, &[9])?;
        let _encoded = encode(Schema::basic(Integer), Input::Primitive(&owner), &mut dst)?;
        std::panic::resume_unwind(Box::new(()))
    }));
    assert!(unwind.is_err());
    assert_eq!(dst, [0; 3]);
    Ok(())
}
