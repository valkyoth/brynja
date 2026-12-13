//! Public example data, exercising the guard without a public writer.
use super::{LIMITS, Schema, ber, regions};
use ber::schema::secret::{Destination, Input};

#[cfg_attr(test, test)]
pub fn private_integer() {
    let mut source = [0; 2];
    let mut init = regions::SecretRegionInitialization::begin(&mut source).unwrap();
    init.write(&[0, 0x90]).unwrap();
    let value = init.finish().unwrap();
    let mut work = [0xaa; 3];
    let contents = Input::unsigned_into(&value, &mut work).unwrap();
    let input = Input::Primitive(&contents);
    let schema = Schema::basic(ber::BasicType::Integer);
    let mut dst = [0xbb; 4];
    let mut scratch = [0xcc; 8];
    assert_eq!(input.encoded_len::<6, 2>(schema, LIMITS).unwrap(), 4);
    let output = Destination::new(&mut dst)
        .unwrap()
        .encode::<6, 2>(schema, input, LIMITS, &mut scratch)
        .unwrap();
    let owner = output.into_region();
    assert_eq!(owner.expose(), b"\x02\x02\0\x90");
    assert_eq!(scratch, [0; 8]);
    drop(owner);
    assert_eq!(dst, [0; 4]);
    drop(contents);
    assert_eq!(work, [0; 3]);
    assert_eq!(value.expose(), [0, 0x90]);
    drop(value);
    assert_eq!(source, [0; 2]);
}

#[cfg_attr(test, test)]
pub fn guarded_segments() {
    let schema = Schema::basic(ber::BasicType::OctetString);
    let mut raw = [0; 1];
    let mut init = regions::SecretRegionInitialization::begin(&mut raw).unwrap();
    init.write(b"x").unwrap();
    let src = init.finish().unwrap();
    let mut scratch = [0xaa; 4];
    let mut bytes = [0; 3];
    let child = Destination::new(&mut bytes)
        .unwrap()
        .encode::<6, 2>(schema, Input::Primitive(&src), LIMITS, &mut scratch)
        .unwrap();
    let parts = [&child, &child];
    let input = || Input::Segments(ber::LengthForm::Indefinite, &parts);
    let mut out = [0xbb; 10];
    // Scratch fills up only after the first fragment; no complete or
    // partial output can escape the guard on this path.
    let failed = Destination::new(&mut out).unwrap().encode::<6, 2>(
        schema,
        input(),
        LIMITS,
        &mut scratch[..1],
    );
    assert_eq!(
        failed.err(),
        Some(ber::EncodeError::Validation(ber::DecodeError::Workspace))
    );
    assert_eq!(out, [0; 10]);
    assert_eq!(scratch[0], 0);
    scratch.fill(0xcc);
    let document = Destination::new(&mut out)
        .unwrap()
        .encode::<6, 2>(schema, input(), LIMITS, &mut scratch)
        .unwrap();
    assert_eq!(scratch, [0; 4]);
    assert_eq!(
        document.into_region().expose(),
        b"\x24\x80\x04\x01x\x04\x01x\0\0"
    );
    assert_eq!(out, [0; 10]);
    drop(child);
    assert_eq!(bytes, [0; 3]);
    drop(src);
    assert_eq!(raw, [0; 1]);
}
