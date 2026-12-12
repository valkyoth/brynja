use crate::{
    BasicError, BasicType::VideotexString, VideotexReentry, VideotexStringProfile as Profile,
};

const CALL: &[u8] = b"\x1b.z\x19!";
const START: &[u8] = b"\x1b%A";
const END: &[u8] = b"\x1b%@";

fn check(profile: Profile<'_>, items: &[&[u8]]) -> Result<(), BasicError> {
    let wire = [START, &items.concat(), END].concat();
    let value = profile.from_contents(&wire, wire.len())?;
    assert_eq!(value.kind(), VideotexString);
    assert_eq!(value.contents(), wire);
    Ok(())
}

#[test]
fn all_96_names_can_nest_and_share_completed_transitions() {
    // Each level calls the next twice. Expanding this would take 2^95
    // characters. Only the 95 four-byte parents and one leaf need replay.
    let mut defs = b"".to_vec();
    for name in 0x20..0x7f {
        defs.extend([0x80, name, 0x19, name + 1, 0x19, name + 1]);
    }
    let leaf = b"\x80\x7fA\x85";
    let call = b"\x1b.z\x19\x20";
    let budget = 95 * 4 + 1;
    let items = [defs.as_slice(), leaf, call, b"\x19\x20"];
    assert_eq!(check(Profile::new(budget), &items), Ok(()));
    assert_eq!(
        check(Profile::new(budget - 1), &items),
        Err(BasicError::MacroWorkLimit)
    );
    // Last cell calls the first cell again. No output or state from an
    // incomplete call may enter the cache.
    for name in 0x20..=0x7f {
        assert_eq!(
            check(
                Profile::new(2048),
                &[&defs, &[0x80, 0x7f, 0x19, name, 0x85], call]
            ),
            Err(BasicError::UnsupportedRepertoire)
        );
    }
}

#[test]
fn cached_calls_follow_redefinitions_cancellations_and_domain_changes() {
    let p = Profile::new(1024);
    let linked = b"\x80!\x19?\x80?X\x85";
    assert!(check(p, &[linked, CALL, b"\x80?\x1bo!\x85\x19!\x7f"]).is_ok());
    for transition in [b"\x80?\x85".as_slice(), b"\x80?\x19!\x85", b"\xa0\xc0\xd0"] {
        assert!(check(p, &[linked, CALL, transition, b"\x19!"]).is_err());
    }
    let domain = b"\x80!\x19?\x80?\xaa\xc0\xc0\x85\xa1\xc0";
    assert!(check(p, &[domain, CALL, b"\x19!"]).is_ok());
    assert!(check(p, &[domain, CALL, b"\xa1\xc8\x19!"]).is_err());
    // CAN keeps changes before it, skips both the child's and parent's
    // suffix and resumes outside the top call. 7F is a valid mosaic cell.
    let stopped = b"\x80!\x19?\x0fB\x80?\x1bo!\x18\x0fA\x85";
    assert!(check(p, &[stopped, CALL, b"\x7f"]).is_ok());
    assert!(check(p, &[stopped, CALL, b"@"]).is_err());
    // Unlike CAN, a clear changes the dictionary and continues in the body.
    assert!(check(p, &[b"\x80!\xa0\xc0\xd0\x1bo!\x85", CALL, b"\x7f"]).is_ok());
    assert!(check(p, &[b"\x80!\xa0\xc0\xd0\x85", CALL, b"\x19!"]).is_err());
}

#[test]
fn replay_ceiling_uses_actual_sizes_once_per_value() {
    // Nine independent 7-octet segments reload one dictionary nine times.
    // 9 * 504 == 8 * (63 + 504). One more dictionary byte exceeds the
    // allowance by one, irrespective of either caller-supplied ceiling.
    let contents = b"\x1b%AX\x1b%@".repeat(9);
    let exact = [b"\x80!".as_slice(), &[b'A'; 501], b"\x85"].concat();
    let over = [b"\x80!".as_slice(), &[b'A'; 502], b"\x85"].concat();
    let unlimited = Profile::new(usize::MAX);
    assert!(
        unlimited
            .with_definitions(&exact)
            .from_contents(&contents, usize::MAX)
            .is_ok()
    );
    for profile in [
        unlimited.with_definitions(&over),
        Profile::new(9 * 504 - 1).with_definitions(&exact),
    ] {
        assert_eq!(
            profile.from_contents(&contents, usize::MAX).err(),
            Some(BasicError::MacroWorkLimit)
        );
    }
}

#[test]
fn the_dictionary_is_validated_scoped_and_charged_at_each_entry() {
    // Explicit, checked names; no device lookup, no inferred effect.
    let entry = b"\x80!A\x85";
    let p = Profile::new(5).with_definitions(entry);
    assert_eq!(check(p, &[CALL]), Ok(()));
    assert_eq!(
        check(Profile::new(5), &[CALL]),
        Err(BasicError::UnsupportedRepertoire)
    );
    for n in 0..5 {
        assert_eq!(
            check(Profile::new(n).with_definitions(entry), &[CALL]),
            Err(BasicError::MacroWorkLimit)
        );
    }
    for bad in [
        b"X".as_slice(),
        b"\x80!A",
        b"\x81!A\x85",
        b"\x83!A\x85",
        b"\x80!\x1b%@\x85",
        b"\x80!\x87\x85",
        b"\x80!\x85",
        b"\x80!A\x85X",
        b"\x80!X\x85\x80!\x85",
    ] {
        assert!(check(Profile::new(128).with_definitions(bad), &[CALL]).is_err());
    }
    let fresh = p.with_reentry(VideotexReentry::Fresh);
    let joined = [CALL, END, START, CALL];
    assert_eq!(check(fresh, &joined), Err(BasicError::MacroWorkLimit));
    assert_eq!(
        check(
            Profile::new(10)
                .with_definitions(entry)
                .with_reentry(VideotexReentry::Fresh),
            &joined
        ),
        Ok(())
    );
    assert!(check(p, &[b"\x80!\x85", CALL]).is_err());
    assert!(check(p, &[CALL]).is_ok()); // no deletion survives a separate value
    // External DEFT may be referenced, but isn't presented and costs no replay.
    assert!(
        check(
            Profile::new(7).with_definitions(b"\x1bB!\x1bo!\x85"),
            &[CALL, b"@"]
        )
        .is_ok()
    );
}

#[test]
fn standard_return_preserves_the_outer_decoder_not_an_implicit_session() {
    let strict = Profile::new(1024);
    let keep = strict.with_reentry(VideotexReentry::Retain);
    let fresh = strict.with_reentry(VideotexReentry::Fresh);
    let joined = [b"\x80!X\x85".as_slice(), END, b"Outer", START, CALL];
    assert!(check(keep, &joined).is_ok());
    assert!(check(fresh, &joined).is_err());
    assert!(check(strict, &joined).is_err());
    for (first, retained, initial) in [
        (b"\x1bo!".as_slice(), b"\x7f".as_slice(), b"@".as_slice()),
        (b"\xa1\xc0", b"\xaa\xc0\xc1", b"\xaa\xc0\xc1\xc2\xc3\xc4"),
        (b"\x1b.{\x19!", b"\x19@", b"\x19He"),
    ] {
        assert!(check(keep, &[first, END, START, retained]).is_ok());
        assert!(check(fresh, &[first, END, START, initial]).is_ok());
        assert!(check(strict, &[first, END, START, initial]).is_err());
        assert!(check(strict, &[first, END, START, b"\x1f@@", initial]).is_ok());
    }
    // A dependent body must be checked before its dictionary goes away.
    let delayed = [
        b"\x80!\xaa\xc0\xc0\x85".as_slice(),
        END,
        START,
        b"\xa1\xc0",
        CALL,
    ];
    assert!(check(keep, &delayed).is_ok());
    assert!(check(fresh, &delayed).is_err());
    assert!(check(keep, &[delayed[0]]).is_err());
}

#[test]
fn presented_definitions_hide_the_name_being_installed_but_no_other_name() {
    let p = Profile::new(1024);
    // Name ! is null only during DEFP !. A stale body would select
    // mosaic GL and reject '@'. The completed self-call is cyclic.
    let direct = b"\x80!\x1bo!\x81!\x1b.z\x19!\x85";
    assert!(check(p, &[direct, b"@"]).is_ok());
    assert!(check(p, &[direct, b"\x19!"]).is_err());
    let indirect = b"\x80?\x19!\x81!\x1b.z\x19?\x85";
    assert!(check(p, &[indirect, b"@"]).is_ok());
    assert!(check(p, &[indirect, b"\x19?"]).is_err());
    assert!(check(p, &[b"\x81!\x1b.z\x19?\x85"]).is_err());
    // An ordinary nested call within DEFP has a real presentation effect.
    let child = b"\x80?\x1bo!\x81!\x1b.z\x19?\x85";
    assert!(check(p, &[child, b"\x7f"]).is_ok());
    assert!(check(p, &[child, b"@"]).is_err());
}

#[test]
fn three_name_call_graphs_agree_with_reachability() {
    // All directed graphs including shared callees, self-calls, isolated
    // nodes and every transmit/present mask. After three edges on three
    // nodes, a fourth visit must repeat a name. A transmit
    // node ends execution regardless of the references stored inside.
    for edges in 0u16..512 {
        for transmit in 0u16..8 {
            let mut defs = b"".to_vec();
            for node in 0..3 {
                defs.extend([
                    if transmit & (1 << node) == 0 {
                        0x80
                    } else {
                        0x82
                    },
                    b'!' + node,
                    b'X',
                ]);
                for target in 0..3 {
                    if edges & (1 << (3 * node + target)) != 0 {
                        defs.extend([0x19, b'!' + target]);
                    }
                }
            }
            defs.push(0x85);
            for start in 0..3 {
                let mut live = 1u16 << start;
                for _ in 0..3 {
                    let mut next = 0;
                    for node in 0..3 {
                        if (live & !transmit) & (1 << node) != 0 {
                            next |= (edges >> (3 * node)) & 7;
                        }
                    }
                    live = next;
                }
                let actual = check(Profile::new(32), &[&defs, b"\x1b.z\x19", &[b'!' + start]]);
                assert_eq!(actual.is_ok(), live == 0, "{edges}/{transmit}/{start}");
            }
        }
    }
}
