use super::{GraphicString, KINDS, TeletexString, VideotexString};

// Zero-based cell offsets. IR 171 sheets 3.736–749 group the symbols,
// radicals, graphic pictures of controls and common ideographs separately.
// The other sheets fill consecutive cells in row order, up to their totals.
fn plane_one_cell(offset: usize) -> bool {
    [
        0..234,
        3 * 94..4 * 94 + 80,
        5 * 94..5 * 94 + 30,
        6 * 94..6 * 94 + 213,
        33 * 94..33 * 94 + 33,
        35 * 94..35 * 94 + 5401,
    ]
    .iter()
    .any(|span| span.contains(&offset))
}

#[test]
fn cns_historical_charts_are_scoped_to_three_tags() {
    for (selector, total) in (b'G'..=b'M').zip([6085, 7650, 6148, 7298, 8603, 6388, 6539]) {
        let mut count = 0;
        let pairs = (1..=94).flat_map(|r| (1..=94).map(move |c| (r, c)));
        for (offset, (row, col)) in pairs.enumerate() {
            let charted = if selector == b'G' {
                plane_one_cell(offset)
            } else {
                offset < total
            };
            count += usize::from(charted);
            let first = [27, b'$', b'(', selector, 32 + row, 32 + col];
            let later = [27, b'$', b'(', selector, b'!', b'!', 32 + row, 32 + col];
            for kind in KINDS {
                let allowed = !matches!(kind, TeletexString | VideotexString) && charted;
                for body in [&first[..], &later] {
                    assert_eq!(
                        kind.from_contents(body, body.len()).is_ok(),
                        allowed,
                        "{kind:?} {body:?}"
                    );
                }
            }
        }
        assert_eq!(count, total);
    }
}

#[test]
fn cns_designations_require_complete_gl_pairs() {
    for selector in b'G'..=b'M' {
        for bad in [
            &[27, b'$', b'(', selector][..],
            &[27, b'$', b'(', selector, b'!'],
            &[27, b'$', b'(', selector, b'!', 27, b'(', b'B', b'A'],
            &[27, b'$', b')', selector, 14, b'!', b'!'],
            &[
                27, b'$', b'(', selector, b'!', b'!', 27, b'$', b'(', selector, b'!', b'!',
            ],
        ] {
            assert!(GraphicString.from_contents(bad, bad.len()).is_err());
        }
        for outside in (0..=u8::MAX).filter(|b| !(0x21..=0x7e).contains(b)) {
            for pair in [[outside, b'!'], [b'!', outside]] {
                let body = [27, b'$', b'(', selector, pair[0], pair[1]];
                assert!(GraphicString.from_contents(&body, body.len()).is_err());
            }
        }
    }
    // Same pair, different meaning: IR 183 row 68/48 is outside its chart,
    // even though it has a modern EUC-TW mapping. The preceding plane is
    // fully occupied at that coordinate; switching must take effect at once.
    for (end, ok) in [(b'H', true), (b'I', false)] {
        let body = [
            27, b'$', b'(', b'G', b'!', b'!', 27, b'$', b'(', end, 0x64, 0x50,
        ];
        assert_eq!(GraphicString.from_contents(&body, body.len()).is_ok(), ok);
    }
}
