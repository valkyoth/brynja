extern crate std;

use super::*;
use crate::{CharacterStringKind, DerError, DerLimits, TagClass, schema::Field};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

const INTEGER: Schema<'static> = Schema::primitive(BasicType::Integer);
const NULL: Schema<'static> = Schema::primitive(BasicType::Null);

fn limits() -> Result<Limits, Error> {
    limits_with_children(8)
}

fn limits_with_children(children: usize) -> Result<Limits, Error> {
    let der = (|| {
        DerLimits::builder()
            .input_bytes(512)?
            .depth(4)?
            .nodes(16)?
            .children(children)?
            .identifier_octets(6)?
            .length_octets(2)?
            .value_bytes(500)?
            .work(4096)?
            .build()
    })()
    .map_err(|_| Error::Schema)?;
    Ok(Limits { der, work: 4096 })
}

fn source<'a>(storage: &'a mut [u8], data: &[u8]) -> Result<OwnedSecretRegion<'a>, Error> {
    let mut init = SecretRegionInitialization::begin(storage).map_err(|_| Error::Workspace)?;
    init.write(data).map_err(|_| Error::Workspace)?;
    init.finish().map_err(|_| Error::Workspace)
}

#[test]
fn cancel_replace_transfer_and_drop_clear_only_the_owned_range() -> Result<(), Error> {
    let mut out = [0xaa; 4];
    let mut other = [0xbb; 2];
    assert!(Destination::new(&mut []).is_err());
    drop(Destination::new(&mut other)?);
    assert_eq!(other, [0; 2]);
    let mut owner =
        Destination::new(&mut out[1..3])?.encode::<4, 1>(NULL, Input::Empty, limits()?)?;
    assert_eq!(owner.0.expose(), &[5, 0]);
    owner = Destination::new(&mut other)?.encode::<4, 1>(NULL, Input::Empty, limits()?)?;
    let region = owner.into_region();
    assert_eq!(region.expose(), &[5, 0]);
    drop(region);
    assert_eq!(out, [0xaa, 0, 0, 0xaa]);
    assert_eq!(other, [0; 2]);
    Ok(())
}

#[test]
fn adjacent_cleanup_unwind_clears_partial_and_complete_values() -> Result<(), Error> {
    struct Adjacent;
    impl Drop for Adjacent {
        fn drop(&mut self) {
            resume_unwind(std::boxed::Box::new(()));
        }
    }
    let mut partial = [0xaa; 5];
    let mut complete = [0xbb; 2];
    let l = limits()?;
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<(), Error> {
        let _owner = Destination::new(&mut complete)?.encode::<4, 1>(NULL, Input::Empty, l)?;
        let mut dest = Destination::new(&mut partial)?;
        dest.init.write(&[4, 3, 5]).map_err(|_| Error::Workspace)?;
        drop(Adjacent);
        Ok(())
    }));
    assert!(result.is_err());
    assert_eq!(partial, [0; 5]);
    assert_eq!(complete, [0; 2]);
    Ok(())
}

#[test]
fn failure_before_during_and_after_initialization_clears_capacity() -> Result<(), Error> {
    let mut input = [0; 2];
    let invalid = source(&mut input, &[0, 7])?;
    for len in 1..=6 {
        let mut out = [0xaa; 7];
        let (target, adjacent) = out.split_at_mut_checked(len).ok_or(Error::Workspace)?;
        let err = Destination::new(target)?
            .encode::<4, 1>(INTEGER, Input::Primitive(&invalid), limits()?)
            .err();
        match len {
            1..=3 => assert_eq!(err, Some(Error::Workspace)),
            4 => assert!(matches!(err, Some(Error::Value(_)))),
            _ => assert_eq!(err, Some(Error::Write(DerWriteError::DestinationLength))),
        }
        assert!(target.iter().all(|&b| b == 0));
        assert!(adjacent.iter().all(|&b| b == 0xaa));
    }
    assert_eq!(invalid.expose(), &[0, 7]);
    drop(invalid);
    assert_eq!(input, [0; 2]);
    Ok(())
}

#[test]
fn nested_sort_and_late_slot_failure_preserve_child_owners() -> Result<(), Error> {
    let l = limits()?;
    let mut first = [0; 1];
    let mut second = [0; 1];
    let a = source(&mut first, &[2])?;
    let b = source(&mut second, &[1])?;
    let mut left = [0; 3];
    let mut right = [0; 3];
    let x = Destination::new(&mut left)?.encode::<4, 1>(INTEGER, Input::Primitive(&a), l)?;
    let y = Destination::new(&mut right)?.encode::<4, 1>(INTEGER, Input::Primitive(&b), l)?;
    let children = [Child::field(0, &x), Child::field(0, &y)];
    let set = INTEGER.set_of(2, 2)?;
    let mut out = [0xab; 8];
    assert_eq!(
        Destination::new(&mut out)?
            .encode::<4, 2>(set, Input::Children(&children), l)
            .err(),
        Some(Error::Workspace)
    );
    assert_eq!(out, [0; 8]);
    let value = Destination::new(&mut out)?.encode::<4, 3>(set, Input::Children(&children), l)?;
    assert_eq!(value.0.expose(), &[0x31, 6, 2, 1, 1, 2, 1, 2]);
    assert_eq!(x.0.expose(), &[2, 1, 2]);
    assert_eq!(y.0.expose(), &[2, 1, 1]);
    drop((value, x, y));
    assert_eq!(out, [0; 8]);
    assert_eq!(left, [0; 3]);
    assert_eq!(right, [0; 3]);
    Ok(())
}

#[test]
fn private_set_orders_fields_by_tag_not_declaration() -> Result<(), Error> {
    let l = limits()?;
    let octets = Schema::primitive(BasicType::OctetString);
    let fields = [Field::required(octets), Field::required(INTEGER)];
    let mut raw = [0];
    let source = source(&mut raw, &[9])?;
    let (mut a, mut b, mut out) = ([0; 3], [0; 3], [0xaa; 8]);
    let bytes = Destination::new(&mut a)?.encode::<4, 1>(octets, Input::Primitive(&source), l)?;
    let number = Destination::new(&mut b)?.encode::<4, 1>(INTEGER, Input::Primitive(&source), l)?;
    let children = [Child::field(0, &bytes), Child::field(1, &number)];
    let result = Destination::new(&mut out)?.encode::<4, 3>(
        Schema::set(&fields)?,
        Input::Children(&children),
        l,
    )?;
    assert_eq!(result.0.expose(), &[0x31, 6, 2, 1, 9, 4, 1, 9]);
    drop(result);
    assert_eq!(out, [0; 8]);
    Ok(())
}

#[test]
fn omitted_private_default_requires_exact_shorter_destination() -> Result<(), Error> {
    let l = limits()?;
    let mut slots = [Slot::EMPTY];
    let default = INTEGER.decode_exact::<4>(&[2, 1, 7], l, &mut slots)?;
    let fields = [Field::defaulted(&default)];
    let seq = Schema::sequence(&fields)?;
    let mut raw = [0];
    let source = source(&mut raw, &[7])?;
    let mut bytes = [0; 3];
    let value =
        Destination::new(&mut bytes)?.encode::<4, 1>(INTEGER, Input::Primitive(&source), l)?;
    let children = [Child::field(0, &value)];
    let mut out = [0xaa; 5];
    assert_eq!(
        Destination::new(&mut out)?
            .encode::<4, 2>(seq, Input::Children(&children), l)
            .err(),
        Some(Error::Write(DerWriteError::DestinationLength))
    );
    assert_eq!(out, [0; 5]);
    let mut exact = [0xaa; 2];
    let result =
        Destination::new(&mut exact)?.encode::<4, 2>(seq, Input::Children(&children), l)?;
    assert_eq!(result.0.expose(), &[0x30, 0]);
    drop(result);
    assert_eq!(exact, [0; 2]);
    assert_eq!(value.0.expose(), &[2, 1, 7]);
    Ok(())
}

#[test]
fn explicit_wrapper_validates_child_before_release() -> Result<(), Error> {
    let l = limits()?;
    let mut bytes = [0; 2];
    let value = Destination::new(&mut bytes)?.encode::<4, 1>(NULL, Input::Empty, l)?;
    let children = [Child::field(0, &value)];
    let mut out = [0xaa; 4];
    let wrong = INTEGER.explicit(TagClass::ContextSpecific, 3)?;
    assert_eq!(
        Destination::new(&mut out)?
            .encode::<4, 2>(wrong, Input::Children(&children), l)
            .err(),
        Some(Error::Tag)
    );
    assert_eq!(out, [0; 4]);
    let wrapper = NULL.explicit(TagClass::ContextSpecific, 3)?;
    let result =
        Destination::new(&mut out)?.encode::<4, 2>(wrapper, Input::Children(&children), l)?;
    assert_eq!(result.0.expose(), &[0xa3, 2, 5, 0]);
    drop(result);
    assert_eq!(out, [0; 4]);
    Ok(())
}

#[test]
fn child_limit_clears_destination_without_consuming_children() -> Result<(), Error> {
    let l = limits_with_children(1)?;
    let mut bytes = [0; 2];
    let value = Destination::new(&mut bytes)?.encode::<4, 1>(NULL, Input::Empty, l)?;
    let children = [Child::field(0, &value), Child::field(0, &value)];
    let mut out = [0xaa; 6];
    let seq = NULL.sequence_of(0, 2)?;
    assert_eq!(
        Destination::new(&mut out)?
            .encode::<4, 3>(seq, Input::Children(&children), l)
            .err(),
        Some(Error::Framing(DerError::ChildLimit))
    );
    assert_eq!(out, [0; 6]);
    assert_eq!(value.0.expose(), &[5, 0]);
    Ok(())
}

#[test]
fn public_child_cannot_expand_the_binary_leaf_profile() -> Result<(), Error> {
    let l = limits()?;
    let text = Schema::primitive(BasicType::CharacterString(CharacterStringKind::Utf8));
    let mut slots = [Slot::EMPTY];
    let public = text.decode_exact::<4>(&[12, 1, b'A'], l, &mut slots)?;
    let children = [Child::public(0, &public)];
    let mut out = [0xaa; 5];
    let fields = [Field::required(text)];
    let seq = Schema::sequence(&fields)?;
    assert_eq!(
        Destination::new(&mut out)?
            .encode::<4, 2>(seq, Input::Children(&children), l)
            .err(),
        Some(Error::Schema)
    );
    assert_eq!(out, [0; 5]);
    assert_eq!(public.encoded(), &[12, 1, b'A']);
    Ok(())
}

#[test]
fn choice_rejects_children_and_primitive_inputs() -> Result<(), Error> {
    let l = limits()?;
    let choices = [INTEGER, NULL];
    let choice = Schema::choice(&choices)?;
    let mut raw = [0];
    let source = source(&mut raw, &[9])?;
    let mut bytes = [0; 2];
    let value = Destination::new(&mut bytes)?.encode::<4, 1>(NULL, Input::Empty, l)?;
    let children = [Child::field(0, &value)];
    for input in [Input::Children(&children), Input::Primitive(&source)] {
        let mut out = [0xaa; 3];
        assert_eq!(
            Destination::new(&mut out)?
                .encode::<4, 2>(choice, input, l)
                .err(),
            Some(Error::Tag)
        );
        assert_eq!(out, [0; 3]);
    }
    Ok(())
}

#[test]
fn selected_leaf_policy_survives_choice_and_implicit_tagging() -> Result<(), Error> {
    let mut data = [0; 1];
    let input = source(&mut data, &[1])?;
    let mut child = [0; 3];
    let tagged = INTEGER.implicit(TagClass::ContextSpecific, 2)?;
    let value = Destination::new(&mut child)?.encode::<4, 1>(
        tagged,
        Input::Primitive(&input),
        limits()?,
    )?;
    let mut output = [0xaa; 3];
    let bad =
        Schema::primitive(BasicType::VideotexString).implicit(TagClass::ContextSpecific, 2)?;
    let alternatives = [NULL, bad];
    let denied = Schema::choice(&alternatives)?;
    assert_eq!(
        Destination::new(&mut output)?
            .encode::<4, 1>(denied, Input::Choice(&value), limits()?)
            .err(),
        Some(Error::Schema)
    );
    assert_eq!(output, [0; 3]);
    let alternatives = [NULL, tagged];
    let allowed = Schema::choice(&alternatives)?;
    let encoded =
        Destination::new(&mut output)?.encode::<4, 1>(allowed, Input::Choice(&value), limits()?)?;
    assert_eq!(encoded.0.expose(), &[0x82, 1, 1]);
    Ok(())
}
