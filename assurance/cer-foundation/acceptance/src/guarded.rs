//! Fixed synthetic input, with no wire transcript from guarded storage.
use crate::{LIMITS, cer, regions};
use cer::{
    BasicType, EncodeError,
    schema::{
        Schema, Slot, Workspace,
        secret::{Destination, Input},
    },
};
use regions::SecretRegionInitialization;

#[cfg_attr(test, test)]
pub fn integer_handoff() {
    let mut source = [0; 3];
    let mut init = SecretRegionInitialization::begin(&mut source).unwrap();
    init.write(&[0, 0, 0x90]).unwrap();
    let owner = init.finish().unwrap();
    let mut contents = [0x55; 4];
    let trimmed = Input::unsigned_into(&owner, &mut contents).unwrap();
    let schema = Schema::basic(BasicType::Integer);
    let mut out = [0x55; 4];
    let encoded = Destination::new(&mut out)
        .unwrap()
        .encode::<6>(
            schema,
            Input::Primitive(&trimmed),
            LIMITS,
            Workspace::from_slots(&mut [Slot::EMPTY]),
        )
        .unwrap()
        .into_region();
    assert_eq!(encoded.expose(), &[2, 2, 0, 0x90]);
    drop(encoded);
    drop(trimmed);
    drop(owner);
    assert_eq!(source, [0; 3]);
    assert_eq!(contents, [0; 4]);
    assert_eq!(out, [0; 4]);
}

#[cfg_attr(test, test)]
pub fn late_failure_clears_workspaces() {
    let mut source = [0; 1001];
    let mut init = SecretRegionInitialization::begin(&mut source).unwrap();
    init.write(&[0x61; 1001]).unwrap();
    let owner = init.finish().unwrap();
    let mut out = [0x55; 1011];
    let mut scratch = [0x55; 999];
    let mut order = [7; 2];
    let result = Destination::new(&mut out).unwrap().encode::<6>(
        Schema::basic(BasicType::OctetString),
        Input::Primitive(&owner),
        LIMITS,
        Workspace {
            slots: &mut [Slot::EMPTY],
            scratch: &mut scratch,
            order: &mut order,
        },
    );
    assert_eq!(
        result.err(),
        Some(EncodeError::Validation(cer::DecodeError::Workspace))
    );
    assert_eq!(out, [0; 1011]);
    assert_eq!(scratch, [0; 999]);
    assert_eq!(order, [0; 2]);
    drop(owner);
    assert_eq!(source, [0; 1001]);
}
