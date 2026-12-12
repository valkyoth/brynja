use super::*;
use BasicType::{GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString};
use brynja_encoding_der::GeneralStringProfile;

const REGISTERED: [(u8, BasicType); 5] = [
    (7, ObjectDescriptor),
    (20, TeletexString),
    (21, VideotexString),
    (25, GraphicString),
    (27, GeneralString),
];
const UTF8: Schema<'static> =
    Schema::primitive(BasicType::CharacterString(CharacterStringKind::Utf8));
const PRINTABLE: Schema<'static> =
    Schema::primitive(BasicType::CharacterString(CharacterStringKind::Printable));

fn forbidden(choice: Schema<'_>, wire: &[u8]) {
    assert_eq!(read(choice, wire), Err(Error::Tag));
    assert_eq!(
        choice
            .prepare::<8>(
                Input::Choice(wire),
                limits(),
                &mut [0; 64],
                &mut [Slot::EMPTY; 8]
            )
            .err(),
        Some(Error::Tag)
    );
}

#[test]
fn registered_opt_in_is_field_local_even_after_tagging() {
    for implicit in [false, true] {
        let map = |tag: u8| if implicit { 128 + tag } else { tag };
        let strict = Schema::choice(&[UTF8, PRINTABLE]).unwrap();
        for tag in [12, 19] {
            let word = [tag, 1, b'A'];
            emit(strict, Input::Choice(&word), &word);
        }
        let wrapped_strict = strict.explicit(C, 0).unwrap();
        for (allowed, kind) in REGISTERED {
            let leaf = Schema::primitive(kind);
            let tagged = if implicit {
                leaf.implicit(C, u64::from(allowed)).unwrap()
            } else {
                leaf
            };
            let arms = [UTF8, PRINTABLE, tagged];
            let local = Schema::choice(&arms).unwrap();
            let wrapper = local.explicit(C, 0).unwrap();
            let word = [map(allowed), 1, b'A'];
            emit(local, Input::Choice(&word), &word);
            let boxed = [160, 3, map(allowed), 1, b'A'];
            emit(wrapper, Input::Children(&mut [Child::item(&word)]), &boxed);
            let fields = [Field::required(local), Field::required(strict)];
            let seq = Schema::sequence(&fields).unwrap();
            emit(
                seq,
                Input::Children(&mut [Child::field(0, &word), Child::field(1, b"\x0c\x01A")]),
                &[48, 6, map(allowed), 1, 65, 12, 1, 65],
            );
            assert!(read(seq, &[48, 6, map(allowed), 1, 65, map(allowed), 1, 65]).is_err());
            assert_eq!(
                reject_write(seq, &mut [Child::field(0, &word), Child::field(1, &word)]),
                Error::Tag
            );
            forbidden(local, &[map(allowed) | 32, 0]);
            for (tag, _) in REGISTERED {
                let wire = [map(tag), 1, 65];
                forbidden(strict, &wire);
                forbidden(strict, &[map(tag), 1, 27]);
                assert_eq!(
                    read(wrapped_strict, &[160, 3, map(tag), 1, 65]),
                    Err(Error::Tag)
                );
                assert_eq!(
                    reject_write(wrapped_strict, &mut [Child::item(&wire)]),
                    Error::Tag
                );
                if tag != allowed {
                    forbidden(local, &wire);
                    assert_eq!(read(wrapper, &[160, 3, map(tag), 1, 65]), Err(Error::Tag));
                    assert_eq!(reject_write(wrapper, &mut [Child::item(&wire)]), Error::Tag);
                }
            }
        }
    }
}

#[test]
fn agreements_are_not_inferred_by_open_types() {
    let vtx = Schema::videotex(VideotexStringProfile::new(5).with_definitions(b"\x80!X\x85"));
    let general = Schema::general(GeneralStringProfile::STANDARD.with_japan_marc_cex());
    for (codec, kind, wire) in [
        (vtx, VideotexString, &b"\x15\x0b\x1b%A\x1b.z\x19!\x1b%@"[..]),
        (
            general,
            GeneralString,
            b"\x1b\x11\x1b&@\x1b$B!!\x1b!F\x1cN!!\x1cO",
        ),
    ] {
        let entries = [(b"id".as_slice(), Bound::Required(codec))];
        let selector = Schema::primitive(OctetString);
        assert_eq!(
            Schema::bind_open_pair(selector, b"unknown", &entries).err(),
            Some(Error::Schema)
        );
        let pair = Schema::bind_open_pair(selector, b"id", &entries).unwrap();
        let bound = pair.schema().unwrap();
        let mut slots = [Slot::EMPTY; 3];
        let mut stage = [0; 64];
        let doc = bound
            .prepare::<8>(
                Input::Children(&mut [Child::field(0, b"\x04\x02id"), Child::field(1, wire)]),
                limits(),
                &mut stage,
                &mut slots,
            )
            .unwrap();
        let value = doc.node(2).unwrap().value().unwrap();
        assert_eq!(value.kind(), kind);
        assert!(value.uses_agreement());
        assert_eq!(doc.node(2).unwrap().element().encoded(), wire);
        read(bound, doc.encoded()).unwrap();
        emit(codec, Input::Primitive(value.contents()), wire);
        let ordinary = Schema::primitive(kind);
        assert!(matches!(read(ordinary, wire), Err(Error::Value(_))));
        assert!(matches!(
            ordinary.prepare::<8>(
                Input::Primitive(value.contents()),
                limits(),
                &mut [0; 64],
                &mut [Slot::EMPTY]
            ),
            Err(Error::Value(_))
        ));
    }
}
