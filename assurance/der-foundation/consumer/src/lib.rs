//! External probe for the compatibility reader and standalone DER codecs. Not a codec API.
#![no_std]
#![forbid(unsafe_code)]

use brynja_pki::{DerElement, DerError, DerEvent, DerLimits, Reader};

#[cfg(feature = "secret-output")]
pub mod secret;

/// Validate exactly one public basic value using only the standalone API.
pub fn decode_basic(
    kind: brynja_encoding_der::BasicType,
    wire: &[u8],
    limits: DerLimits,
) -> Result<brynja_encoding_der::BasicValue<'_>, brynja_encoding_der::BasicError> {
    kind.decode_exact::<4>(wire, limits)
}

/// Compile the public framing writer as an external no_std consumer on Cortex-M too.
pub fn write_sequence(
    contents: &[u8],
    output: &mut [u8],
    limits: DerLimits,
) -> Result<(), brynja_encoding_der::DerWriteError> {
    brynja_encoding_der::DerFramePlan::<4>::measure(
        brynja_pki::TagClass::Universal,
        16,
        true,
        contents.len(),
        limits,
    )?
    .write_exact(contents, output)
}

/// Frame the supplied bytes without exposing BER from PKI or DER.
pub fn ber_root(wire: &[u8], limits: brynja_encoding_ber::BerLimits)
    -> Result<brynja_encoding_ber::BerFrame, brynja_encoding_ber::BerError> {
    brynja_encoding_ber::decode_exact::<8>(wire, limits)
}

/// Compile the caller-storage typed decoder for no_std too.
pub fn ber_flag(
    wire: &[u8],
    limits: brynja_encoding_ber::DecodeLimits,
) -> Result<Option<bool>, brynja_encoding_ber::DecodeError> {
    use brynja_encoding_ber::{BasicType, schema::{Schema,Slot}};
    let mut slots=[Slot::EMPTY];
    let value=Schema::basic(BasicType::Boolean).decode_exact::<8>(wire,limits,&mut slots,&mut [])?;
    Ok(value.node(0).and_then(|n| n.value()?.boolean()))
}

#[cfg(test)]
mod isolation;
#[cfg(test)]
mod schema;
#[cfg(test)]
mod registered_controls;
#[cfg(test)]
mod japan_marc;
#[cfg(test)]
mod videotex_profiles;
#[cfg(test)]
mod registered_inventory;
#[cfg(test)]
mod bliss_inventory;
#[cfg(test)]
mod writer;

/// Cross the crate boundary in both input and output types, without conversion.
pub fn from_direct_reader<'a>(
    reader: &mut brynja_encoding_der::Reader<'a, 4>,
) -> Result<Option<brynja_pki::DerEvent<'a>>, brynja_pki::DerError> {
    let same_reader: &mut brynja_pki::Reader<'a, 4> = reader;
    same_reader.next_event()
}

/// The typed value decoder accepts framed elements from the PKI compatibility path.
pub fn typed_via_leaf(
    element: brynja_pki::DerElement<'_>,
) -> Result<brynja_pki::CanonicalValue<'_>, brynja_pki::Asn1Error> {
    brynja_encoding_der::CanonicalValue::decode_primitive(element)
}

/// Return the first element, not a fully validated document or typed value.
pub fn first(bytes: &[u8], limits: DerLimits) -> Result<Option<DerElement<'_>>, DerError> {
    let mut reader = Reader::<4>::new(bytes, limits)?;
    match reader.next_event()? {
        Some(DerEvent::Primitive(element) | DerEvent::ConstructedStart(element)) => {
            Ok(Some(element))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brynja_pki::{
        Asn1Error, CanonicalSequence, CanonicalSet, CanonicalSetOf, CanonicalValue as V,
        CharacterStringKind as S, DerLimitBuildError,
    };

    fn limits() -> Result<DerLimits, DerLimitBuildError> {
        DerLimits::builder()
            .input_bytes(128)?
            .depth(4)?
            .nodes(16)?
            .children(8)?
            .identifier_octets(3)?
            .length_octets(2)?
            .value_bytes(64)?
            .work(512)?
            .build()
    }

    #[test]
    fn basic_codecs_preserve_type_and_exact_public_bytes() -> Result<(), &'static str> {
        use brynja_encoding_der::BasicType::*;
        let l = limits().map_err(|_| "limits")?;
        super::registered_inventory::check(l);
        super::bliss_inventory::check(l);
        super::registered_controls::check(l);
        super::japan_marc::check(l);
        super::videotex_profiles::check(l);
        let mut staging = [0; 4];
        let positive =
            brynja_encoding_der::BasicValue::unsigned_integer(&[0xc3, 0x11, 0x22], 4, &mut staging)
                .map_err(|_| "unsigned INTEGER")?;
        let mut wire = [0; 6];
        positive
            .plan::<4>(l)
            .map_err(|_| "measure unsigned")?
            .write_exact(&mut wire)
            .map_err(|_| "write unsigned")?;
        assert_eq!(wire, [2, 4, 0, 0xc3, 0x11, 0x22]);
        let mut staging = [0; 6];
        let duration =
            brynja_encoding_der::BasicValue::duration_from_notation(b"P0DT0,50H", 9, &mut staging)
                .map_err(|_| "DURATION notation")?;
        assert_eq!(duration.contents(), b"T0.50H");
        let mut exercised = [false; 37];
        for (kind, wire) in [
            (Boolean, &[1, 1, 0xff][..]),
            (Integer, &[2, 2, 0, 0x80]),
            (Enumerated, &[10, 2, 0xff, 0x7f]),
            (Null, &[5, 0]),
            (BitString, &[3, 2, 2, 0xfc]),
            (OctetString, &[4, 2, 0, 0]),
            (ObjectIdentifier, &[6, 3, 0x88, 0x37, 3]),
            (RelativeOid, &[13, 3, 0x81, 0, 0]),
            (OidIri, b"\x1f\x23\x05/2/42"),
            (RelativeOidIri, b"\x1f\x24\x04\xe6\x97\xa5A"),
            (Real, b"\x09\x03\x80\xff\x01"),
            (Real, b"\x09\x08\x03375.E-3"),
            (Real, b"\x09\x01\x43"),
            (CharacterString(S::Utf8), b"\x0c\x02\xc2\xa3"),
            (CharacterString(S::Numeric), b"\x12\x01 "),
            (CharacterString(S::Printable), b"\x13\x01?"),
            (CharacterString(S::Ia5), b"\x16\x01\x7f"),
            (CharacterString(S::Visible), b"\x1a\x01~"),
            (CharacterString(S::Universal), b"\x1c\x04\x00\x10\xff\xfd"),
            (CharacterString(S::Bmp), b"\x1e\x02\x00A"),
            (CharacterString(S::Utf8), b"\x0c\x04\xf0\x9d\x84\x9e"),
            (CharacterString(S::Bmp), b"\x1e\x06\xfe\xff\0A\0B"),
            (CharacterString(S::Bmp), b"\x1e\x06\x01\x1b\0(\0B"),
            (UtcTime, b"\x17\x0d491231235959Z"),
            (GeneralizedTime, b"\x18\x1120000229000000.1Z"),
            (GeneralizedTime, b"\x18\x1220161231235960.25Z"),
            (Date, b"\x1f\x1f\x0820000229"),
            (TimeOfDay, b"\x1f\x20\x06240000"),
            (DateTime, b"\x1f\x21\x0e19850412101530"),
            (Duration, b"\x1f\x22\x0929MT0.00M"),
            (Time, b"\x0e\x0815:28+01"),
            (Time, b"\x0e\x03P1D"),
            (ObjectDescriptor, b"\x07\x05Jones"),
            (ObjectDescriptor, b"\x07\x04\x1b(A#"),
            (ObjectDescriptor, b"\x07\x06\x1b-C\x1b~\xa1"),
            (ObjectDescriptor, b"\x07\x06\x1b-G\x1b~\xc7"),
            (GraphicString, b"\x19\x0a\x1b-H\x1b~\xe0\x1b-^\xfd"),
            (GeneralString, b"\x1b\x09\x1b-T\x0e!\x1b-i$"),
            (GeneralString, b"\x1b\x0d\x1b-L\x0e0\x1b$B\x0f$\"\x0e1"),
            (TeletexString, b"\x14\x0d\x1b-L\x0e0\x0fA\x1b-S\x1b~\xe0"),
            (ObjectDescriptor, b"\x07\x06\x1b$(C$T"),
            (ObjectDescriptor, b"\x07\x05\x1b$@!!"),
            (GraphicString, b"\x19\x06\x1b$(D0!"),
            (GeneralString, b"\x1b\x0b\x1b$@!!\x1b$(D0!"),
            (GraphicString, b"\x19\x0b\x1b$AVP\x1b$(C0!"),
            (GraphicString, b"\x19\x0a\x1b-A\x1b~\xa4\x1b-b\xa4"),
            (GeneralString, b"\x1b\x07\x1b-f\x0e$\x0f!"),
            (GraphicString, b"\x19\x08\x1b(J\\\x1b(K["),
            // Same-chart overstrikes: keep the mark/base order on write.
            (GeneralString, b"\x1b\x09\x1b(@c\x08,'\x08e"),
            (GeneralString, b"\x1b\x09\x1b(R^\x08eE\x08'"),
            (GeneralString, b"\x1b\x06\x1b(wE\x08'"),
            (GeneralString, b"\x1b\x06\x1b(x\"\x08i"),
            (GeneralString, b"\x1b\x06\x1b(xE\x08'"),
            (GeneralString, b"\x1b\x06\x1b(w,\x08c"),
            (GeneralString, b"\x1b\x08\x1b(@z\x08'\x08^"),
            (GeneralString, b"\x1b\x09\x1b(@'\x08\x1b(BE"),
            // Dedicated cells remain available independently of overprints.
            (GeneralString, b"\x1b\x10\x1b(R\\{\x1b(w\\{\x1b(x\\^{"),
            (GeneralString, b"\x1b\x12\x1b(Y]\x1b(f{\x1b(t@ B\x1b(Bg"),
            (GraphicString, b"\x19\x0d\x1b(u!\x1b(lLB\x1b(@g"),
            (GraphicString, b"\x19\x09\x1b-R\x1b~\xc2g\xd5\xff"),
            (GraphicString, b"\x19\x07\x1b(S\x26\x22\x27a"),
            (ObjectDescriptor, b"\x07\x05\x1b(S\x23L"),
            (GeneralString, b"\x1b\x08\x1b(Xa^ a_"),
            (GraphicString, b"\x19\x08\x1b(Sa4 5a"),
            (ObjectDescriptor, b"\x07\x0a\x1b(Xa_\x1b(S5a"),
            (GraphicString, b"\x19\x07\x1b(X7A>T"),
            (GeneralString, b"\x1b\x16\x1b\"D\x95AA\x1b\"F\x82B\x1b(I!\x85x\x1b\"D\x95O"),
            (GeneralString, b"\x1b\x17\x1b!K\x1f@@\x80A\x1b\"D\x95AB\x98@X\x95O\x1b\"F\x85"),
            (GeneralString, b"\x1b\x0d\x1b\"F\x88\x1b(|B\x1b(Be\x87"),
            (GeneralString, b"\x1b\x02A\x10"),
            (VideotexString, b"\x15\x06\0\x01B\x10\x19Z"),
            (GeneralString, b"\x1b\x0a\x1b!A\x07\x1b-S\x1c\x60A"),
            (GeneralString, b"\x1b\x0b\x1b!K\x1f@@\x1b!E\x19!"),
            (GraphicString, b"\x19\x05\x1b(bC "),
            (GeneralString, b"\x1b\x06\x1b(lLA "),
            (ObjectDescriptor, b"\x07\x08\x1b-J\x1b~\xcc\xc4 "),
            (ObjectDescriptor, b"\x07\x08\x1b-Z\x1b~\xa0A\xb0"),
            (GraphicString, b"\x19\x07A\x1b-Z\x1b~\xb0"),
            (GeneralString, b"\x1b\x09\x1b-Z\x1b~\xa1\xb4\xa6\xb3"),
            (GeneralString, b"\x1b\x06\x1b-Z\x0e%2"),
            (GeneralString, b"\x1b\x08\x1b(OI\x1b(Ku"),
            (GraphicString, b"\x19\x08\x1b(OH\x1b(Ku"),
            (GeneralString, b"\x1b\x08\x1b(PI\x1b(@i"),
            (GraphicString, b"\x19\x08\x1b(PN\x1b(@a"),
            (ObjectDescriptor, b"\x07\x08\x1b(PO\x1b(@J"),
            (GeneralString, b"\x1b\x09\x1b(PEI\x1b(Bu"),
            (GraphicString, b"\x19\x0a\x1b(!Eig\x1b(BS"),
            (GeneralString, b"\x1b\x0b\x1b(OVIEB\x1b(K~"),
            (ObjectDescriptor, b"\x07\x0a\x1b(PB]VaE^q"),
            (GraphicString, b"\x19\x0c\x1b(!Ebksp!cl<"),
            (GeneralString, b"\x1b\x0b\x1b(!Ezq!a{y<"),
            (GeneralString, b"\x1b\x06\x1b(X\x2d\x2ax"),
            (ObjectDescriptor, b"\x07\x05\x1b(X\x2fi"),
            (GraphicString, b"\x19\x07\x1b(S\x24\x26\x27A"),
            (GeneralString, b"\x1b\x06\x1b(S\x23\x22l"),
            (GraphicString, b"\x19\x05\x1b(X|_"),
            (GeneralString, b"\x1b\x0c\x1b(XA\x1b-A\x0e!\x0f6Q"),
            (ObjectDescriptor, b"\x07\x0a\x1b(X5X\x1b(S5a"),
            (GraphicString, b"\x19\x09\x1b(!Eb\x1b(Be"),
            (GraphicString, b"\x19\x0a\x1b(!Ecr\x1b(Ba"),
            (GeneralString, b"\x1b\x08\x1b(!Ek%l<"),
            (GeneralString, b"\x1b\x0a\x1b(!Eks!lr1"),
            (ObjectDescriptor, b"\x07\x0a\x1b(!Ezp!{y1"),
            (GraphicString, b"\x19\x07\x1b(!E~r%"),
            (GraphicString, b"\x19\x10\x1b(O]\x1b(Ki\x1b(O^\x1b(Ka"),
            (GraphicString, b"\x19\x08\x1b(OB\x1b(Ke"), // IR 38 acute on IR 21 e
            (GeneralString, b"\x1b\x08\x1b(OH\x1b(Kt"), // trema on lowercase t
            (ObjectDescriptor, b"\x07\x08\x1b(OV\x1b(Ks"), // dot below
            (ObjectDescriptor, b"\x07\x10\x1b(P]\x1b(@n\x1b(P_\x1b(@g"),
            (GeneralString, b"\x1b\x07\x1b(P]f^v"),
            (GraphicString, b"\x19\x08\x1b(PH\x1b(@i"),
            (ObjectDescriptor, b"\x07\x08\x1b(PI\x1b(Bu"),
            (GeneralString, b"\x1b\x08\x1b(PP\x1b(@C"),
            (GeneralString, b"\x1b\x08\x1b(PN\x1b(@o"), // horn
            (ObjectDescriptor, b"\x07\x08\x1b(PR\x1b(BT"), // comma below
            (GraphicString, b"\x19\x08\x1b(P[\x1b(@n"), // circumflex below
            (GraphicString, b"\x19\x08\x1b(PO\x1b(@j"), // ǰ; uppercase is not in this profile
            (GraphicString, b"\x19\x09\x1b(PCV\x1b(@a"),
            (GraphicString, b"\x19\x09\x1b(PEH\x1b(@u"), // ǖ
            (ObjectDescriptor, b"\x07\x09\x1b(PHE\x1b(Bu"), // ṻ
            (GeneralString, b"\x1b\x09\x1b(PGO\x1b(BS"), // Ṧ
            (GeneralString, b"\x1b\x0a\x1b(!Eeh\x1b(Bu"), // ǖ
            (GraphicString, b"\x19\x0a\x1b(!Ehe\x1b(Bu"), // ṻ
            (ObjectDescriptor, b"\x07\x0a\x1b(!Egi\x1b(BS"), // Ṧ
            (GeneralString, b"\x1b\x09\x1b(PES\x1b(BO"),
            (ObjectDescriptor, b"\x07\x09\x1b(PBP\x1b(@c"),
            (ObjectDescriptor, b"\x07\x12\x1b(!Ez\x1b(Bn\x1b(!E{\x1b(Bg"),
            (GeneralString, b"\x1b\x11\x1b(SA\x1b-A\x0e!\x0f\x24\x27}\x1b(BA"),
            (GraphicString, b"\x19\x0c\x1b-j\x1b~\xfb\xfc\xdb\xdc\xdd\xfd\xfe"),
            (ObjectDescriptor, b"\x07\x07\x1b-j\x1b~\xddX"),
            (GeneralString, b"\x1b\x08\x1b-j\x0e\x5c\x60\x5d\x7b"),
            (GraphicString, b"\x19\x08\x1b-U\x1b~\xc8\xf1\xee"), // BEH, SHADDA, FATHA
            (GraphicString, b"\x19\x04\x1b(_A"), // single CODAR-U fatha with shadda on bar
            (ObjectDescriptor, b"\x07\x05\x1b(_`H"), // ba then unbarred fatha
            (GeneralString, b"\x1b\x08\x1b(_S\x1b(B!"), // standalone sign then ASCII
            (GraphicString, b"\x19\x09\x1b-Z\x1b~\xaf\xba\xbf\xc0"), // uppercase Ă with four direct tones
            (GraphicString, b"\x19\x06\x1b-X\x1b~\xb0"), // high ogonek alone
            (ObjectDescriptor, b"\x07\x07\x1b-X\x1b~\xa0\xb0"),
            (GeneralString, b"\x1b\x08\x1b-X\x0e 0\x0fX"), // 20 is the acute sign, not SPACE
            (ObjectDescriptor, b"\x07\x06\x1b-U\x1b~\xf2"), // isolated SUKUN
            (GeneralString, b"\x1b\x09\x1b-U\x0eHqn\x0fX"), // same Arabic cells in GL, then ASCII
            (GraphicString, b"\x19\x0f\x1b-J\x1b~\xcc\xc2\x1b(@g\xce \xcc\xd5"),
            (GeneralString, b"\x1b\x08\x1b-J\x0eLB\x0fe"),
            (GraphicString, b"\x19\x0d\x1b$B$\x22\x1b&@\x1b$Bt%"),
            (GraphicString, b"\x19\x15\x1b(!@A\x1b-S\x1b~\xe0\xfa\x1b(b@\x1b(!@i"),
            (TeletexString, b"\x14\x04\x1b(B~"),
            (TeletexString, b"\x14\x08\x1b$(EVP&\\"),
            (TeletexString, b"\x14\x07\x1b(v\x26\x28\x0d\x8c"),
            (TeletexString, b"\x14\x0a\x1b(vL\x8bB\x1b(ue"),
            (VideotexString, b"\x15\x02A "),
            (VideotexString, b"\x15\x05\x07\x1c\x1d\x1e\x1f"),
            (GeneralString, b"\x1b\x19A\x1b!E\x1a\x1b!@\x07\x1b!A\x0eX\x0f\x1d\x1b!C\x12a b\x18\x1f"),
            (GeneralString, b"\x1b\x0a\x1b!A\x0c\x1b(D[\x0bA"),
            (GeneralString, b"\x1b\x0c\x1b!C\x07\x0ctext\x0b\x1dX"),
            (VideotexString, b"\x15\x09X\x1b%A~\\\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\x1bo!\x1f\xa0\xff@\x1b%@"),
            (VideotexString, b"\x15\x11\x1b%A\x80!\x1b.z\x19\xc8\x85\x19He\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\x82!\x1b-z\xff\x85\x1b%@"),
            (VideotexString, b"\x15\x19\x1b(I!\x1b%A\x1bo!\x1b%@_\x1b%A\x1f@\x7fA\x1b%@_"),
            (VideotexString, b"\x15\x0d\x1b%A\x07\x18\x1a\xbd\xdc\xc0\xff\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\x1bo!\xa0\xc0\xff\x7f\x1b%@"),
            (VideotexString, b"\x15\x11\x1b%A\xa1\xc0\xaa\xc1\xc2\xb3\xc3\xc4\xb8\xc0\xc1\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\xa4\xc0\xff\xb1\xc8\xa8\xdc\x1b%@"),
            (VideotexString, b"\x15\x0f\x1b%A\xa1\xc0\xae\xc9\xc1\xb7\xc9\xc8\xc1\x1b%@"),
            (VideotexString, b"\x15\x10\x1b%A\xb9\xc7\xc1\xc2\xbb\xc9\xc0\xc0\xd0\xef\x1b%@"),
            (VideotexString, b"\x15\x0f\x1b%A\xa1\xc0\xa2\xd4\xed\xc1\xa3\xff\xc9\x1b%@"),
            (VideotexString, b"\x15\x15\x1b%A\x1b|\xff\x1b~\xbe\xc0\xc1\xbc\xff\xbf\xc2\xc0\xdf\xff\x1b%@"),
            (VideotexString, b"\x15\x10\x1b%A\xa1\xc1\xbf\xff\xc1\xdf\xc0\xff\xbe\xff\x1b%@"),
            (VideotexString, b"\x15\x0f\x1b%A\x0e=\\\xc1\x0fA\x1f\xff@\x1b%@"),
            (VideotexString, b"\x15\x0f\x1b%A\x1bo!\x1f!\xa0\x1f@\x07\x1b%@"),
            (VideotexString, b"\x15\x10\x1b%A\x80\xfftext\x85\x82\x7f\x85\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\x80!\x1bo!\x85@\x1b%@"),
            (VideotexString, b"\x15\x0e\x1b%A\x81!\x1bo!\x85\x7f\x87\x1b%@"),
            (VideotexString, b"\x15\x0e\x1b%A\x82!\x1bo!\x1bE@\x1b%@"),
            (VideotexString, b"\x15\x11\x1b%A\x1bA!ABC\x1bD\xc4\x1bE\x1b%@"),
            (VideotexString, b"\x15\x12\x1b%A\x1bm\xff\x1bk\xbc\x1bP\x1bC\xa0\x85\x1b%@"),
            (VideotexString, b"\x15\x11\x1b%A\x83\x7f\xa1\xc0\x83\xaa\xc1\xc2\x84A\x85\x1b%@"),
            (VideotexString, b"\x15\x0b\x1b%A\x83!A\x1bE\x1b%@"),
            (VideotexString, b"\x15\x10\x1b%A\x84A\x1b.{\x19\xff\x85\x19\xc8\x1b%@"),
            (VideotexString, b"\x15\x0f\x1b%A\x1b)B\xc1\x1b(|H\xe5\x1b%@"),
            (VideotexString, b"\x15\x0c\x1b%A\x1b.{\x19\xff\x87\x1b%@"),
            (VideotexString, b"\x15\x0b\x1b%A\x0c\x1c\x36\xff\x1e\x1b%@"),
            (
                VideotexString,
                b"\x15\x0f\x1b%A\x88A\x86\xffB\x87\x99\x8e\x9e\x1b%@",
            ),
            (VideotexString, b"\x15\x0c\x1b%A\x19He\x1d\x7f@\x1b%@"),
            (VideotexString, b"\x15\x0c\x1b%A\x19\xc8e\x1d\xff@\x1b%@"),
            (
                VideotexString,
                b"\x15\x0f\x1b%A\x1bo\x7f\x1b}\xc8\x0fe\xa1\x1b%@",
            ),
            (
                VideotexString,
                b"\x15\x0f\x1b%A\x1b}\xc8e\xa1\x1b|\xffA\x1b%@",
            ),
            (VideotexString, b"\x15\x0a\x1b(|@ B\x1b(ue"),
            (GeneralString, b"\x1b\x06\x1b\x22A\x81X\x89"),
            (GeneralString, b"\x1b\x13\x1b\x22A\x9b6AX\x1b\x22C\x9b01C\x9b;12H"),
            (GeneralString, b"\x1b\x15\x1b\x22C\x9bE\x9b2F\x9b007G\x9bI\x9b0Y\x9b3Z"),
            (GeneralString, b"\x1b\x12\x1b\x22C\x9b002J\x9b09P\x9b4 @\x9bX"),
            (GeneralString, b"\x1b\x15\x1b\x22C\x9b;2J\x9b0;1K\x9b2;N\x9b1;;O"),
            (GeneralString, b"\x1b\x11\x1b\x22C\x9b2U\x9b;03f\x9b01;2R"),
            (GeneralString, b"\x1b\x08\x1b\x22C\x9bW\x9b4g"),
            (GeneralString, b"\x1b\x18\x1b\x22C\x9b0;3;31m\x9b1;19h\x9b19l\x9b3Q"),
            (GeneralString, b"\x1b\x11\x1b\x22C\x9b6n\x9b7i\x9b9o\x9b000c"),
            (GeneralString, b"\x1b\x10\x1b\x22C\x9b2;100 B\x9b9; D"),
            (GeneralString, b"\x1b\x12\x1b\x22C\x9b12 C\x9b4 E\x9b1;2 G"),
            (GeneralString, b"\x1b\x0f\x1b\x22C\x9b4 F\x9b3 H\x9b4 I"),
            (GeneralString, b"\x1b\x0b\x1b\x22C\x85A\x9b0004b"),
            (GeneralString, b"\x1b\x11\x1b\"C\x90x\x09\x9c\x9d~\x9c\x9e\x0d\x9c\x9f \x9cA"),
            (GeneralString, b"\x1b\x0f\x1b\x22C\x93\x95\x86A B\x87\x96x\x97Y\x94"),
            (GeneralString, b"\x1b\x0b\x1b(I!\x1b\"B\x88!_\x89"),
            (GeneralString, b"\x1b\x0c\x1b$B$\x22\x1b\"E\x9e$\x22\x9f"),
            (GeneralString, b"\x1b\x0f\x1b&@\x1b\"B\x9e\x1b-J\x1b~\xc2e\x9f"),
            (GeneralString, b"\x1b\x0bfirst\x1b\"B\x87xy"),
            (GeneralString, b"\x1b\x0aA\x1b&@\x1b\"B\x9eBC"),
            (GeneralString, b"\x1b\x0c\x1b\"C\x96\x1b-A\x0e\x7f\x0fA\x97"),
            (GeneralString, b"\x1b\x0c\x1b\x22D\x8bE\x91G\x92O\x98\x7fX"),
            (GeneralString, b"\x1b\x14\x1b(I!\x1b-A\x1b~\xa1\x1b!K\x1f@@`\xa4\xc0A"),
            (GeneralString, b"\x1b\x08\x1b!K\x1f@\x90X\x87"), // interrupt with PRO; repeat X
            (GeneralString, b"\x1b\x0c\x1b!K\x1f@@\x19\xc8e\x1d\xff\x87"),
            (GeneralString, b"\x1b\x0c\x1b!K\x1f@@\xa1\xc0\xb2\xc0\xc1\xb8"),
            (GeneralString, b"\x1b\x0f\x1b!K\x1f@@\x1b|\xff\x0e=\\A\xff\x87"),
            (GeneralString, b"\x1b\x0e\x1b!K\x1f@@\xa1\xc3\xa0\xc0\xbe\xc1\xc2\xc3"),
            (GeneralString, b"\x1b\x0c\x1b!K\x1f@@\x1bnH\x0fe\x87"),
            (GeneralString, b"\x1b\x10\x1b!K\x1f@@\x80A\x1bo!\x82B@\x85@"),
            (GeneralString, b"\x1b\x0e\x1b!K\x1f@@\x81A\xa1\xc0\x85\xaa\xc0\xc1"),
            (GeneralString, b"\x1b\x0f\x1b!K\x1f@@\x83A\x83\xa4\xc0\x84D!\x85"),
            (GeneralString, b"\x1b\x13\x1b!K\x1f\xa0\xff\xa1\xc0\xaa\xc0\xc1\x1f@@\xaa\xc0\xc1\xc2\xc3"),
            (GeneralString, b"\x1b\x0b\x1b\x22D\x90H\x90_\x91C\x91F"),
            (GeneralString, b"\x1b\x0d\x1b\x22D\x95@ A\x95B\x7fB\x95O"),
            (GeneralString, b"\x1b\x0d\x1b-J\x1b~\xa0\x1b\"D\x98@\xc2e"),
            (GeneralString, b"\x1b\x0c\x1b$B$\"\x1b\"D\x98\x7f$\""),
            (GeneralString, b"\x1b\x0a\x1b\x22F\x90 \x86@ \x87\x9f"),
            (GeneralString, b"\x1b\x07\x1b\"F\x90A\x86@"),
            (GeneralString, b"\x1b\x11\x1b\"F\x90\x1b(|!\x86@\x1b-}\x1b~\xff\x87"),
            (GeneralString, b"\x1b\x0c\x1b\"F\x83\x7fA\x83B\x84CX\x85"),
            (GeneralString, b"\x1b\x12\x1b\x22F\x80 A\x85\x81\x7f\x85\x82Zok\x85\x84D\x85"),
            (GeneralString, b"\x1b\x0f\x1b\x22F\x80 A\x84D\x82Zok\x81\x7f\x85"),
            (GeneralString, b"\x1b\x0d\x1b\x22H\x8b2\x8c\x1b\x22A\x9b6AX"),
            (TeletexString, b"\x14\x08\x9b4mA\x9b2 L"),
            (TeletexString, b"\x14\x08\x9b3;4mA\x9bm"),
            (GeneralString, b"\x1b\x12\x1b\x22H\x9b10 J\x9b100;200 B"),
            (TeletexString, b"\x14\x07\x1b-L\x0e0\x0f!"),
            (VideotexString, b"\x15\x09\x1b-}\x0e\x7f\x0fA\x0e "),
            (VideotexString, b"\x15\x09\x9b1;24U\x9b2R"),
            (VideotexString, b"\x15\x09\x9b001;024U"),
            (GeneralString, b"\x1b\x0a\x1b\"A\x9b02;24V"),
            (VideotexString, b"\x15\x0b\x1b-}\x1b~\xa0A\x1b-L\xff"),
            (VideotexString, b"\x15\x0c\x1b(d@\x1b(kG\x1b(|e"),
            (VideotexString, b"\x15\x0c\x81\x1b(I1\x89_\x1b(ua\x9f"),
            (GeneralString, b"\x1b\x02A\x7f"),
            (Time, b"\x0e\x0bR2/12+02/13"),
            (Time, b"\x0e\x1408:58:00-15/08:59:60"),
            (Time, b"\x0e\x0b-0004-W01-1"),
        ] {
            let value = decode_basic(kind, wire, l).map_err(|_| "decode")?;
            let element = first(wire, l).map_err(|_| "framing")?.ok_or("element")?;
            let tag = usize::try_from(element.tag().number()).map_err(|_| "tag")?;
            let other = if kind == Integer { Enumerated } else { Integer };
            assert!(decode_basic(other, wire, l).is_err());
            assert_eq!(value.contents(), element.contents());
            let constructed = kind
                .from_contents(element.contents(), element.contents().len())
                .map_err(|_| "construct")?;
            for input in [value, constructed] {
                let plan = input.plan::<4>(l).map_err(|_| "plan")?;
                let mut out = [0x55; 32];
                assert!(plan.write_exact(&mut out).is_err());
                assert_eq!(out, [0x55; 32]);
                let target = out.get_mut(..wire.len()).ok_or("size")?;
                plan.write_exact(target).map_err(|_| "write")?;
                assert_eq!(target, wire);
            }
            *exercised.get_mut(tag).ok_or("unexpected tag")? = true;
        }
        let leap = first(b"\x18\x0f20161231235960Z", l).map_err(|_| "frame")?.ok_or("time")?;
        assert!(matches!(V::decode_primitive(leap), Err(Asn1Error::InvalidTime)));
        assert!(decode_basic(UtcTime, b"\x17\x0d161231235960Z", l).is_err());
        assert!(decode_basic(GeneralizedTime, b"\x18\x0f20161231235860Z", l).is_err());
        assert!(decode_basic(Time, b"\x0e\x1408:58:00-15/09:59:60", l).is_err());
        // Standalone transfer/repertoire rules are stricter than the PKI
        // compatibility decoder's scalar/width checks. Neither silently repairs.
        for (kind, wire) in [
            (S::Ia5, &b"\x16\x03\x1b(B"[..]),
            (S::Utf8, b"\x0c\x03\x1b%@"),
            (S::Utf8, b"\x0c\x04\xf0\x9f\x98\x80"),
            (S::Bmp, b"\x1e\x06\0\x1b\0(\0B"),
            (S::Universal, b"\x1c\x04\0\x10\xff\xff"),
            (S::Universal, b"\x1c\x04\0\x01\xf6\0"),
        ] {
            let element = first(wire, l).map_err(|_| "text frame")?.ok_or("text")?;
            assert!(V::decode_primitive(element).is_ok());
            assert!(decode_basic(CharacterString(kind), wire, l).is_err());
            assert!(CharacterString(kind).from_contents(element.contents(), 64).is_err());
        }
        // A presented child leaves Katakana selected. 'x' is not a
        // character in that chart; the nested grammar itself is supported.
        let wire = b"\x1b\x16\x1b\"D\x95AA\x1b\"F\x81B\x1b(I!\x85x\x1b\"D\x95O";
        let element = first(wire, l).map_err(|_| "framing")?.ok_or("element")?;
        let invalid = brynja_encoding_der::BasicError::Value(Asn1Error::InvalidCharacterString);
        assert_eq!(decode_basic(GeneralString, wire, l).err(), Some(invalid));
        assert_eq!(
            GeneralString.from_contents(element.contents(), element.contents().len()).err(),
            Some(invalid)
        );
        // Compare successful public pairs with milestone ownership, not the
        // narrower compatibility decoder's "primitive" column.
        for row in inventory_rows() {
            let mut cells = row.trim_matches('|').split('|').map(str::trim);
            let label = cells.next().ok_or("inventory tag")?;
            if label == "37+" {
                continue;
            }
            let tag = label.parse::<usize>().map_err(|_| "inventory number")?;
            let owner = cells.nth(2).ok_or("inventory milestone")?;
            assert_eq!(
                exercised.get(tag),
                Some(&matches!(owner, "0.34.2" | "0.34.3")),
                "paired fixture for universal tag {tag}"
            );
        }
        // These are framed strings, not validated values. In particular,
        // locating the IR 108 return switch does not validate its payload.
        for wire in [&b"\x1b\x0a\x1b!A\x0c\x1b(D[\x0b0"[..], b"\x1b\x08\x1b!C\x0ctext",
                     b"\x1b\x06A\x1b\"B\x87\x7f", b"\x1b\x07A\x1b\"B\x9eB\x07"] {
            let element = first(wire, l).map_err(|_| "framing")?.ok_or("element")?;
            assert_eq!(element.encoded(), wire);
            assert!(decode_basic(GeneralString, wire, l).is_err());
            assert!(GeneralString.from_contents(element.contents(), element.contents().len()).is_err());
        }
        for (kind, wire) in [
            (VideotexString, &b"\x15\x03\x1b%A"[..]),
            (VideotexString, b"\x15\x08\x1b%A\x1c\x36\x1b%@"),
            (VideotexString, b"\x15\x09\x1b%A\xbd\xdc\x07\x1b%@"),
            (VideotexString, b"\x15\x0a\x1b%A\xaa\xc1\xc2\xc3\x1b%@"),
            (VideotexString, b"\x15\x0a\x1b%A\xa1\xc0\xc1\xc2\x1b%@"),
            (VideotexString, b"\x15\x0b\x1b%A\xbb\xc0\xc0\xc0\xd0\x1b%@"),
            (VideotexString, b"\x15\x09\x1b%A\xb9\xc7\xc1\x1b%@"),
            (VideotexString, b"\x15\x0c\x1b%A\xa1\xc0\xa3\xff\xc9\xc9\x1b%@"),
            (VideotexString, b"\x15\x0a\x1b%A\xbe\xc0\xc1\xc2\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\xbf\xc1\xc2\xc3\xc4\xc5\xc6\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\x1b|\xff\x0e=\\\xff\x1b%@"),
            (VideotexString, b"\x15\x09\x1b%A\x1f@\x87\x1b%@"),
            (VideotexString, b"\x15\x0a\x1b%A\x1f\xff!\x87\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\x81!\x1b-z\xff\x85\x1b%@"),
            (VideotexString, b"\x15\x09\x1b%A\x80!A\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\x81!\x1bo!\x85@\x1b%@"),
            (VideotexString, b"\x15\x0e\x1b%A\x82!\x1bo!\x85\x7f\x87\x1b%@"),
            (VideotexString, b"\x15\x0c\x1b%A\x80!a\x84E\x85\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\x83!\x1bo!\x85@\x1b%@"),
            (VideotexString, b"\x15\x0d\x1b%A\x1b.W\x19\xbd\xdc\xff\x1b%@"),
            (VideotexString, b"\x15\x0b\x1b%A\x1b.}\x1d!\x1b%@"),
            (VideotexString, b"\x15\x10\x1b%A\x1b|\xff\x1b%@\x1b%AA\x1b%@"),
            (VideotexString, b"\x15\x0b\x1b%A\x1c@@\x86@\x1b%@"),
            (VideotexString, b"\x15\x09X\x1b%AA\x0e\x1b%@"),
            (VideotexString, b"\x15\x08\x1b%A\x1d@\x1b%@"),
            (VideotexString, b"\x15\x09\x1b%A\x19\xc8\xe5\x1b%@"),
            (VideotexString, b"\x15\x0a\x1b%A\x1bnHe\x1b%@"),
            // Unregistered G0 multibyte final; P is an admitted plane.
            (ObjectDescriptor, b"\x07\x06\x1b$(R!!"),
            (GraphicString, b"\x19\x06\x1b$(R!!"),
            (GeneralString, b"\x1b\x06\x1b$(R!!"),
            (GeneralString, b"\x1b\x06\x1b!G\x1b!@"),
            (GeneralString, b"\x1b\x06\x1b(R'\x08e"), // é has its own byte
            (GeneralString, b"\x1b\x06\x1b(R,\x08c"), // IR 25 also requires ç
            (GeneralString, b"\x1b\x05\x1b(@'\x08"), // missing right operand
            (GeneralString, b"\x1b\x07\x1b\x22C\x9b03K"),
            (GeneralString, b"\x1b\x08\x1b\"C\x9dA\x07B\x9c"),
            (GeneralString, b"\x1b\x06\x1b\"C\x90xy"),
            (GeneralString, b"\x1b\x09\x1b\x22C\x9b1;0;f"),
            (GeneralString, b"\x1b\x0a\x1b\x22C\x9b31;38m"),
            (GeneralString, b"\x1b\x08\x1b\x22C\x9b;2 G"),
            (GeneralString, b"\x1b\x05\x1b\x22C\x93\x94"),
            (GeneralString, b"\x1b\x06\x1b\"E\x9e\xa1\x9f"), // G1 not designated
            (GeneralString, b"\x1b\x07\x1b\"C\x86X\x87\x94"), // CCH follows an end marker
            (GeneralString, b"\x1b\x05\x1b\x22D\x92G"),
            (GeneralString, b"\x1b\x0e\x1b!K\x1f@@\xa1\xc0\x1f@@\xaa\xc0\xc1"), // second reset restores width three
            (GeneralString, b"\x1b\x09\x1b!K\x1f@@\x1b%@"), // no alternative coding system to leave
            (GeneralString, b"\x1b\x07\x1b!K\x1f@@\xc0"), // GR data without an opcode
            (GeneralString, b"\x1b\x09\x1b!K\x1f@@\x19\xc8\xe5"), // base letter is not in GL
            (GeneralString, b"\x1b\x08\x1b!K\x1f@@\x1d@"), // reserved mosaic cell
            (GeneralString, b"\x1b\x0d\x1b!K\x1f@@\xb6\xc0\xc0\xc0\xc0\xc0\xc0"), // missing vertex
            (GeneralString, b"\x1b\x0d\x1b!K\x1f@@\x1b|\xff\x0e=\\\xff"), // GR is mosaic, not WAIT data
            (GeneralString, b"\x1b\x0e\x1b!K\x1f@@\xa1\xc3\xa0\xc1\xbe\xc1\xc2\xc3"), // reset to one-byte addresses
            (GeneralString, b"\x1b\x09\x1b!K\x1f@@\x1bm\xff"), // alternative lock spelling
            (GeneralString, b"\x1b\x0e\x1b!K\x1f@@\x80A\xa1\xc0\x85\xaa\xc0\xc1"), // width change was stored, not presented
            (GeneralString, b"\x1b\x09\x1b!K\x1f@@\x84\xc1\x85"), // high-bit mask identifier
            (GeneralString, b"\x1b\x09\x1b!K\x1f@@X\x86\xc0"), // high-bit REP count
            (GeneralString, b"\x1b\x0a\x1b!K\x1f@@\x82A\x1bE"), // not a registered END
            (GeneralString, b"\x1b\x07\x1b\"F\x91\x92\x93\x94"),
            (VideotexString, b"\x15\x0c\x1b%A\x91\x1bR\x93\x1bT\x1b%@"),
            (GeneralString, b"\x1b\x15\x1b!K\x1f@@\x80A\x1b\"D\x95AB\x81\x95O\x1b\"F\x85"),
            (GeneralString, b"\x1b\x0c\x1b\"F\x83AA\x85\x1b-{\xc1\x87"),
            (GeneralString, b"\x1b\x07\x1b\"F\x88X\x91\x87"),
            (VideotexString, b"\x15\x09\x1b%AX\x94\x87\x1b%@"),
            (GeneralString, b"\x1b\x05\x1b!A\x1cA"),
            (GeneralString, b"\x1b\x08\x1b(tL\x1b(Ba"),
            (GraphicString, b"\x19\x08\x1b(|I\x1b(Ba"),
            (GraphicString, b"\x19\x07\x1b-Z\x1b~\xa1\xb2"),
            (GeneralString, b"\x1b\x08\x1b-Z\x1b~\xa5\xb4\xb2"),
            (GeneralString, b"\x1b\x0b\x1b(OVIEB\x1b(K@"),
            (ObjectDescriptor, b"\x07\x0a\x1b(PB]VaEVq"),
            (GraphicString, b"\x19\x0c\x1b(!Ebksp!c{<"),
            (GeneralString, b"\x1b\x0b\x1b(!Ezq!y{a<"),
            (GraphicString, b"\x19\x05\x1b(X\x2eG"),
            (ObjectDescriptor, b"\x07\x06\x1b(S\x26\x24a"),
            (GeneralString, b"\x1b\x05\x1b(S\x25Y"),
            (GraphicString, b"\x19\x05\x1b(X|^"),
            (GeneralString, b"\x1b\x05\x1b\x22D\x90G"),
            (GeneralString, b"\x1b\x07\x1b\x22D\x95!A!"),
            (GeneralString, b"\x1b\x08\x1b\x22D\x95@!\x95B"),
            (GeneralString, b"\x1b\x05\x1b\x22D\x98@"),
            (GeneralString, b"\x1b\x0c\x1b-J\x1b~\xa0\x1b\"D\x98@\xc2"),
            (GeneralString, b"\x1b\x07\x1b\"F\x90A\x86?"), // invalid count
            (GeneralString, b"\x1b\x07\x1b\"F\x84A\x83\x85"), // missing glyph name
            (GeneralString, b"\x1b\x09\x1b\"F\x90\x1b(I!\x87"), // wrong spacing set
            (GeneralString, b"\x1b\x09\x1b\x22F\x80 A\x84E\x85"),
            (GraphicString, b"\x19\x08\x1b(!Ek%{<"),
            (GraphicString, b"\x19\x0a\x1b(!Eks!{r1"),
            (GeneralString, b"\x1b\x0a\x1b(!Ezp!{y("),
            (GraphicString, b"\x19\x0a\x1b(O]a\x1b(P^q"),
            (GraphicString, b"\x19\x07\x1b-Z\x1b~\xa1\xb0"), // Ă + grave: use the direct AF
            (ObjectDescriptor, b"\x07\x08\x1b-Z\x1b~\xa0a\xb0"), // already encoded directly
            (ObjectDescriptor, b"\x07\x08\x1b(OB\x1b(Be"), // IR 6, not IR 21
            (GeneralString, b"\x1b\x08\x1b(PR\x1b(KT"), // wrong companion chart
            (GraphicString, b"\x19\x09\x1b(PVC\x1b(@a"),
            (GraphicString, b"\x19\x0a\x1b(!Erc\x1b(Ba"),
            (GeneralString, b"\x1b\x09\x1b(!Eb\x1b(Sa"),
            (TeletexString, b"\x14\x05\x9b0;4m"),
        ] {
            use brynja_encoding_der::BasicError::UnsupportedRepertoire;
            let element = first(wire, l).map_err(|_| "framing")?.ok_or("element")?;
            assert_eq!(element.encoded(), wire);
            assert_eq!(
                decode_basic(kind, wire, l).err(),
                Some(UnsupportedRepertoire),
                "repertoire mismatch for {kind:?}: {wire:02x?}"
            );
            assert_eq!(
                kind.from_contents(element.contents(), element.contents().len())
                    .err(),
                Some(UnsupportedRepertoire)
            );
        }
        Ok(())
    }

    #[test]
    fn primitive_dispatch_inventory() {
        let limits = limits().unwrap();
        // Empty contents distinguish unsupported tags from known but malformed values.
        // 37 is the sentinel just beyond the named universal tags in this inventory.
        for n in 0u8..=37 {
            let short = [n, 0];
            let high = [0x1f, n, 0];
            let bytes: &[u8] = if n < 31 { &short } else { &high };
            let frame = first(bytes, limits);
            if n == 0 {
                assert!(matches!(frame, Err(DerError::EndOfContents)));
                continue;
            }
            let element = frame.unwrap().unwrap();
            assert_eq!(element.tag().number(), u64::from(n));
            assert_eq!(element.encoded(), bytes);
            assert_eq!(element.encoded().as_ptr(), bytes.as_ptr());
            let decoded = V::decode_primitive(element);
            let expected = match n {
                1 => Err(Asn1Error::InvalidBoolean),
                2 => Err(Asn1Error::InvalidInteger),
                3 => Err(Asn1Error::InvalidBitString),
                4 => Ok(None),
                6 => Err(Asn1Error::InvalidObjectIdentifier),
                12 => Ok(Some(S::Utf8)),
                18 => Ok(Some(S::Numeric)),
                19 => Ok(Some(S::Printable)),
                22 => Ok(Some(S::Ia5)),
                23 | 24 => Err(Asn1Error::InvalidTime),
                26 => Ok(Some(S::Visible)),
                28 => Ok(Some(S::Universal)),
                30 => Ok(Some(S::Bmp)),
                _ => Err(Asn1Error::UnsupportedType),
            };
            let actual = decoded.map(|v| match v {
                V::OctetString(_) => None,
                V::CharacterString(s) => Some(s.kind()),
                _ => panic!("unexpected typed result for universal tag {n}"),
            });
            assert_eq!(actual, expected, "universal tag {n}");
        }
    }

    fn inventory_rows() -> impl Iterator<Item = &'static str> {
        include_str!("universal-tags.md")
            .lines()
            .skip_while(|line| !line.starts_with("| Tag |"))
            .skip(2)
            .take_while(|line| !line.is_empty())
    }

    fn check_rows<'a>(mut rows: impl Iterator<Item = &'a str>) {
        let limits = limits().unwrap();
        for n in 0u8..=37 {
            let mut cells = rows
                .next()
                .expect("universal tag omitted")
                .strip_prefix('|')
                .unwrap()
                .strip_suffix('|')
                .unwrap()
                .split('|')
                .map(str::trim);
            let tag = cells.next().unwrap();
            if n == 37 {
                assert_eq!(tag, "37+");
            } else {
                assert_eq!(tag.parse::<u8>(), Ok(n), "missing or reordered tag");
            }
            assert!(!cells.next().unwrap().is_empty(), "missing ASN.1 type");
            let status = cells.next().unwrap();
            let owner = cells.next().unwrap();
            let clauses = cells.next().unwrap();
            assert!(cells.next().is_none());
            assert_eq!(
                owner,
                match n {
                    0 | 15 | 37 => "none",
                    1..=6 | 10 | 13 => "0.34.2",
                    8 | 11 | 16 | 17 | 29 => "0.34.4",
                    _ => "0.34.3",
                }
            );
            if matches!(n, 15 | 37) {
                assert_eq!(clauses, "—");
            } else {
                assert!(clauses.split(", ").all(|clause| {
                    clause
                        .split('.')
                        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                }));
            }
            let short = [n, 0];
            let high = [0x1f, n, 0];
            let frame = first(if n < 31 { &short } else { &high }, limits);
            if n == 0 {
                assert!(matches!(frame, Err(DerError::EndOfContents)));
                assert_eq!(status, "forbidden");
                continue;
            }
            let decoded = typed_via_leaf(frame.unwrap().unwrap());
            let observed = match decoded {
                Err(Asn1Error::UnsupportedType) => match n {
                    16 | 17 => {
                        let bytes = [0x20 | n, 0];
                        let element = first(&bytes, limits).unwrap().unwrap();
                        if n == 16 {
                            assert!(CanonicalSequence::decode::<4>(element, limits).is_ok());
                        } else {
                            assert!(CanonicalSet::decode::<4>(element, limits).is_ok());
                            assert!(CanonicalSetOf::decode::<4>(element, limits).is_ok());
                        }
                        "container"
                    }
                    15 | 37 => "unassigned",
                    _ => "unsupported",
                },
                Ok(_)
                | Err(
                    Asn1Error::InvalidBoolean
                    | Asn1Error::InvalidInteger
                    | Asn1Error::InvalidBitString
                    | Asn1Error::InvalidObjectIdentifier
                    | Asn1Error::InvalidTime,
                ) => "primitive",
                Err(other) => panic!("unexpected empty-value result for tag {n}: {other:?}"),
            };
            assert_eq!(observed, status, "universal tag {n}");
        }
        assert!(rows.next().is_none(), "unexpected extra inventory row");
    }

    #[test]
    fn documented_inventory_matches_the_packaged_reader() {
        check_rows(inventory_rows());
    }

    #[test]
    #[should_panic(expected = "missing or reordered tag")]
    fn inventory_rejects_an_omitted_reserved_tag() {
        check_rows(inventory_rows().filter(|row| !row.starts_with("| 15 |")));
    }

    #[test]
    #[should_panic(expected = "universal tag 5")]
    fn inventory_rejects_claiming_an_unsupported_type() {
        check_rows(inventory_rows().map(|row| {
            if row.starts_with("| 5 |") {
                "| 5 | NULL | primitive | 0.34.2 | 8.8 |"
            } else {
                row
            }
        }));
    }

    #[test]
    fn fixed_width_strings_validate_every_unit_and_reject_partial_tails() {
        let limits = limits().unwrap();
        let check = |bytes: &[u8], kind: S, accepted: bool| {
            let element = first(bytes, limits).unwrap().unwrap();
            let decoded = typed_via_leaf(element).map(|value| match value {
                V::CharacterString(s) => (s.kind(), s.as_bytes()),
                _ => panic!("expected character string"),
            });
            let expected = if accepted {
                Ok((kind, &bytes[2..]))
            } else {
                Err(Asn1Error::InvalidCharacterString)
            };
            assert_eq!(decoded, expected);
        };
        for scalar in 0..=u16::MAX {
            let [hi, lo] = scalar.to_be_bytes();
            check(
                &[30, 4, 0, 65, hi, lo],
                S::Bmp,
                char::from_u32(u32::from(scalar)).is_some(),
            );
        }
        for (scalar, accepted) in [
            (0u32, true),
            (0xd7ff, true),
            (0xd800, false),
            (0xdfff, false),
            (0xe000, true),
            (0x10000, true),
            (0x10ffff, true),
            (0x110000, false),
            (u32::MAX, false),
        ] {
            let [a, b, c, d] = scalar.to_be_bytes();
            check(&[28, 8, 0, 0, 0, 65, a, b, c, d], S::Universal, accepted);
        }
        check(&[30, 3, 0, 65, 0], S::Bmp, false);
        for size in 5u8..=7 {
            let bytes = [28, size, 0, 0, 0, 65, 0, 0, 0];
            check(&bytes[..2 + usize::from(size)], S::Universal, false);
        }
    }

    #[test]
    fn framing_does_not_promote_opaque_contents() {
        let limits = limits().unwrap();
        // Valid outer framing, noncanonical inner BOOLEAN TRUE.
        let bytes = [0x30, 3, 1, 1, 1];
        let element = first(&bytes, limits).unwrap().unwrap();
        let seq = CanonicalSequence::decode::<4>(element, limits).unwrap();
        assert_eq!(seq.encoded(), bytes);
        assert_eq!(seq.encoded().as_ptr(), bytes.as_ptr());
        let child = first(seq.contents(), limits).unwrap().unwrap();
        assert!(matches!(
            V::decode_primitive(child),
            Err(Asn1Error::InvalidBoolean)
        ));
        // Non-universal context framing does not authorize an implicit type.
        let opaque = first(&[0x81, 1, 0xff], limits).unwrap().unwrap();
        assert!(matches!(
            V::decode_primitive(opaque),
            Err(Asn1Error::NonUniversalTag)
        ));
        // The same tag encodes SET and SET OF: schema, not framing, picks the rule.
        let repeated = first(&[0x31, 6, 2, 1, 1, 2, 1, 2], limits)
            .unwrap()
            .unwrap();
        assert!(matches!(
            CanonicalSet::decode::<4>(repeated, limits),
            Err(Asn1Error::InvalidSetOrder)
        ));
        assert!(CanonicalSetOf::decode::<4>(repeated, limits).is_ok());
    }
}
