use super::{GeneralString, GraphicString, KINDS, ObjectDescriptor};

#[test]
fn national_graphics_and_replacement_are_type_scoped() {
    // G0 finals for IR 4, 14, 15, 21, 69 in registration order.
    let finals = *b"AJYKf";
    for kind in KINDS {
        let admits = matches!(kind, GraphicString | ObjectDescriptor | GeneralString);
        for set in finals {
            for byte in 0..=u8::MAX {
                let first = [27, b'(', set, byte];
                assert_eq!(
                    kind.from_contents(&first, first.len()).is_ok(),
                    admits && (0x21..=0x7e).contains(&byte),
                    "{kind:?} {first:?}"
                );
            }
            for other in finals {
                let pair = [27, b'(', set, b'#', 27, b'(', other, b'#'];
                assert_eq!(
                    kind.from_contents(&pair, pair.len()).is_ok(),
                    admits && set != other
                );
            }
            // Same byte cells do not make a national alphabet IR 6, or
            // make it a valid base for the T.61 underline or acute accent.
            for mark in *b"LB" {
                let mixed = [27, b'(', b'v', mark, 27, b'(', set, b'e'];
                assert!(kind.from_contents(&mixed, mixed.len()).is_err());
            }
            for slot in *b")*+" {
                let not_lowest = [27, slot, set, b'#'];
                assert!(kind.from_contents(&not_lowest, not_lowest.len()).is_err());
            }
            let restore = [27, b'(', set, b'#', 27, b'(', b'B', b'#'];
            assert_eq!(kind.from_contents(&restore, restore.len()).is_ok(), admits);
        }
    }
}
