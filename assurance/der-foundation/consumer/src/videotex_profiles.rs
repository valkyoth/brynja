//! Public APIs only. No local modules from the implementation under test.
use super::{DerLimits, registered_inventory::check_wire};
use brynja_encoding_der::{
    BasicError, BasicType::VideotexString, VideotexReentry, VideotexStringProfile as Profile,
};

pub(super) fn check(limits: DerLimits) {
    for (wire, valid) in [
        (b"\x1b%A \x87\x7f\x1b%@".as_slice(), true),
        (b"\x1b%A \x7f\x87\x1b%@", false),
        (b"\x1b%A\xa1\xe0\xaa\xc1\x10\x00\xc2\x1b%@", true),
        (b"\x1b%A\xa1\xe0\xaa\xc1\x10\x00\x1b%@", false),
        (b"\x1b%A\x19H\x1b\x11+B\x1b|\xe5\x1b%@", true),
        (b"\x1b%A\x19H\x1b\x11+B\x1b|\xe6\x1b%@", false),
        (b"\x1b%A\x1b\x00@!A\x1b\x12E\x1b.z\x19!\x1b%@", true),
        (b"\x1b%A\x1b\x00@!A\x1b\x12E\x1b.z\x19?\x1b%@", false),
    ] {
        check_wire(
            VideotexString,
            21,
            wire,
            limits,
            "IR 108 presentation",
            valid,
        );
    }
    let picture = b"\x15\x0e\x1b%A\x1b+BX\x19I\x1dY\x1b%@";
    let profile = Profile::new(0).with_presentation_sequences();
    let value = profile.decode_exact::<4>(picture, limits).unwrap();
    assert!(value.uses_agreement());
    let mut output = [0xa5; 16];
    value
        .plan::<4>(limits)
        .unwrap()
        .write_exact(&mut output)
        .unwrap();
    assert_eq!(&output, picture);
    assert!(VideotexString.decode_exact::<4>(picture, limits).is_err());
    // Shared child twice and then an intervening replacement.
    for (wire, valid) in [
        (
            b"\x1b%A\x80!\x19?\x19?\x80?X\x85\x1b.z\x19!\x1b%@".as_slice(),
            true,
        ),
        (
            b"\x1b%A\x80!\x19?\x80?X\x85\x1b.z\x19!\x80?\x85\x19!\x1b%@",
            false,
        ),
        (b"\x1b%A\x80!\x19?\x80?\x19!\x85\x1b.z\x19!\x1b%@", false),
        (b"\x1b%A\x81!\x1b.z\x19!\x85\x1b%@", true),
        (b"\x1b%A\x81!\x1b.z\x19!\x85\x19!\x1b%@", false),
        (
            b"\x1b%A\x80!\x19?\x0fB\x80?\x1bo!\x18\x0fA\x85\x1b.z\x19!\x7f\x1b%@",
            true,
        ),
    ] {
        check_wire(
            VideotexString,
            21,
            wire,
            limits,
            "IR 108 local calls",
            valid,
        );
    }

    let wire = b"\x15\x0b\x1b%A\x1b.z\x19!\x1b%@";
    let declarations = b"\x80!X\x85";
    let checked = Profile::new(5).with_definitions(declarations);
    let value = checked.decode_exact::<4>(wire, limits).unwrap();
    assert!(value.uses_agreement());
    assert_eq!(value.kind(), VideotexString);
    let mut output = [0xa5; 13];
    let plan = value.plan::<4>(limits).unwrap();
    assert!(plan.uses_agreement());
    plan.write_exact(&mut output).unwrap();
    assert_eq!(&output, wire);
    let mut short = [0xa5; 12];
    assert!(plan.write_exact(&mut short).is_err());
    assert_eq!(short, [0xa5; 12]);
    assert!(VideotexString.decode_exact::<4>(wire, limits).is_err());
    assert_eq!(
        Profile::new(4)
            .with_definitions(declarations)
            .decode_exact::<4>(wire, limits)
            .err(),
        Some(BasicError::MacroWorkLimit)
    );
    let second = b"\x1b%A\x80!A\x85\x1b%@X\x1b%A\x1b.z\x19!\x1b%@";
    let profile = Profile::new(1);
    assert!(profile.from_contents(second, second.len()).is_err());
    assert!(
        profile
            .with_reentry(VideotexReentry::Fresh)
            .from_contents(second, second.len())
            .is_err()
    );
    let retained = profile.with_reentry(VideotexReentry::Retain);
    assert!(
        retained
            .from_contents(second, second.len())
            .unwrap()
            .uses_agreement()
    );
    assert!(retained.from_contents(second, second.len() - 1).is_err());
}
