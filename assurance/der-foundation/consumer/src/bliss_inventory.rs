//! Compare the archived decoder and writer with the registration's Notes
//! column, independently of the library's row masks and exception lists.

use super::{DerLimits, registered_inventory::check_wire};
use brynja_encoding_der::BasicType::{GeneralString, GraphicString, ObjectDescriptor};

pub(super) fn check(limits: DerLimits) {
    let (mut bases, mut blank, mut prohibited, mut pairs) = (0, 0, 0, 0);
    for (offset, line) in include_str!("ir169-notes.txt").lines().enumerate() {
        let (row, entries) = line.split_once(": ").unwrap();
        let row: u8 = row.parse().unwrap();
        assert_eq!(usize::from(row), offset + 16);
        assert!(row <= 40);
        let entries = entries.split_ascii_whitespace();
        assert_eq!(entries.clone().count(), if row == 40 { 11 } else { 94 });
        for (col, notes) in (1u8..=94).zip(entries) {
            bases += 1;
            let mut allowed = [false; 19];
            match notes {
                "-" => blank += 1,
                "10" => prohibited += 1,
                _ => {
                    let mut notes = notes.split(',');
                    assert_eq!(notes.next(), Some("2"));
                    allowed.fill(true);
                    for note in notes {
                        let indicator = match note {
                            "3" => 6,
                            "4" => 1,
                            "5" => 4,
                            "6" => 11,
                            "7" => 17,
                            "8" => 5,
                            "9" => 19,
                            _ => panic!("unknown exclusion {note}"),
                        };
                        assert!(core::mem::replace(
                            allowed.get_mut(indicator - 1).unwrap(),
                            false
                        ));
                    }
                }
            }
            for (indicator, ok) in (1u8..=19).zip(allowed) {
                pairs += u32::from(ok);
                let body = [
                    27,
                    b'$',
                    b'(',
                    b'F',
                    32 + row,
                    32 + col,
                    b'#',
                    32 + indicator,
                ];
                for (kind, tag) in [
                    (GraphicString, 25),
                    (GeneralString, 27),
                    (ObjectDescriptor, 7),
                ] {
                    check_wire(kind, tag, &body, limits, "IR 169", ok);
                }
            }
        }
    }
    assert_eq!((bases, blank, prohibited, pairs), (2267, 671, 1, 30092));
}
