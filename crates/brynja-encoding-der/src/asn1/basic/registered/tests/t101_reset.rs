use super::{BasicError, GeneralString, KINDS};

#[test]
fn ir135_terminal_reset_never_reuses_pre_reset_designations() {
    let ok = |wire: &[u8]| GeneralString.from_contents(wire, wire.len()).is_ok();
    for row in 0..=u8::MAX {
        assert!(!ok(&[27, 33, b'K', 31, row]));
        for col in 0..=u8::MAX {
            let expected = (64..128).contains(&row) && (64..128).contains(&col);
            assert_eq!(ok(&[27, 33, b'K', 31, row, col]), expected);
            assert_eq!(ok(&[27, 33, b'K', 7, 31, row, col]), expected);
        }
    }
    // G0 Katakana, G1 Latin-1, and C1 all differ from the initial state.
    let prefix = b"\x1b(I!\x1b-A\x1b~\xa1\x1b\"@\x89\x1b!K";
    let terminal = [prefix.as_slice(), b"\x1f@\x7f"].concat();
    for kind in KINDS {
        assert_eq!(
            kind.from_contents(&terminal, terminal.len()).is_ok(),
            kind == GeneralString
        );
        assert!(kind.from_contents(&terminal, terminal.len() - 1).is_err());
    }
    for b in 0..=u8::MAX {
        assert!(!ok(&[terminal.as_slice(), &[b]].concat()));
    }
    assert!(!ok(b"\x1b!K\x07\x1b(vB\x1f@@")); // cannot finish an accent
    assert!(ok(b"\x1b!I\x1f@@A")); // IR 132 can continue under the original registers
    assert!(ok(b"A")); // a new value starts independently
}

#[test]
fn ir134_address_does_not_infer_screen_size_from_remaining_input() {
    // 41 41 41 41 can mean (1,1) followed by AA, or (65,65).
    // No lookahead distinguishes the display formats. The alternate coding
    // switch is not ordinary text either, even if its suffix looks valid.
    for body in [&b"\x1fAA"[..], b"\x1fAAAA", b"\x1fAAAAA", b"\x1f\x21AA"] {
        for start in [&b"\x1b!J"[..], b"\x1b!J\x11X"] {
            let wire = [start, body].concat();
            assert_eq!(
                GeneralString.from_contents(&wire, wire.len()).err(),
                Some(BasicError::UnsupportedRepertoire)
            );
        }
    }
}
