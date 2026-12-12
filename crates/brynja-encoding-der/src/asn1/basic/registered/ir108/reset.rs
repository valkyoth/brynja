//! Registered GeneralString continuation after an IR 135 non-selective reset.
use super::super::{BasicError, BasicType, Pending, c0, c1, definition};
use super::{Body, Controls, Domain, Previous, Registers, after_control, after_reset_address};

// An IR 135 control in GeneralString did not enter the alternative coding
// system. Do not recognize its return delimiter, alternate locks or escapes.
// A live reset owns the rest of the value. In a stored definition only the
// local state changes: give the original decoder its suffix back at the
// first raw delimiter, after validating all intervening items.
pub(in super::super) fn ir135_suffix(
    rest: &[u8],
    scope: Option<definition::ResetBody>,
    profile: Option<super::super::GeneralStringProfile>,
) -> Result<&[u8], BasicError> {
    run_suffix(
        after_reset_address(rest)?,
        scope,
        Registers::INITIAL,
        c1::Set::Ir136,
        c0::Set::ir135(profile),
    )
}

pub(in super::super) fn after_presented_photo(
    rest: &[u8],
    registers: Registers,
    primary: c0::Set,
) -> Result<&[u8], BasicError> {
    run_suffix(rest, None, registers, c1::Set::Ir133, primary)
}

fn run_suffix(
    mut body: &[u8],
    scope: Option<definition::ResetBody>,
    mut registers: Registers,
    mut c1: c1::Set,
    mut primary: c0::Set,
) -> Result<&[u8], BasicError> {
    use definition::ResetBody;
    let mut domain = Domain::INITIAL;
    let mut previous = Previous::Control;
    let (mut mode, outer_end) = match scope {
        None => (Body::Segment, None),
        Some(ResetBody::Stored {
            remaining_at_delimiter,
        }) => (Body::Segment, Some(remaining_at_delimiter)),
        Some(ResetBody::Presented) => (Body::PresentedMacro, None),
        Some(ResetBody::Glyph) => (Body::Glyph, None),
        Some(ResetBody::Texture) => (Body::Texture, None),
    };
    let mut stored_end = outer_end;
    let mut area = c1::Area::OUTSIDE;
    while let [byte, tail @ ..] = body {
        // A stored (not presented) macro does not execute its designations.
        // Require collection under the entry C1 and validation under the
        // body's selected C1 to agree on the first possible delimiter.
        if stored_end
            .is_some_and(|end| body.len() < end || (body.len() == end && c1 != c1::Set::Ir136))
        {
            return Err(BasicError::UnsupportedRepertoire);
        }
        let graphics = c1::GraphicContext::AfterReset(registers);
        if area.delimiter(
            (c1, primary),
            *byte,
            tail,
            Pending::None,
            graphics,
            previous.adjacent(),
        )? {
            previous = Previous::Control;
            body = tail;
            continue;
        }
        if let [0x1b, b'!', rest @ ..] = body {
            (primary, body) = primary.replace_for_replay(rest)?;
            // Designation itself doesn't consume the operand of BS or RPT.
            continue;
        }
        if let [0x1b, intermediate, rest @ ..] = body
            && let Some((new, tail)) = c1::Set::designation(*intermediate, rest)?
        {
            (c1, body) = c1.replace(new, tail, BasicType::GeneralString, Pending::None)?;
            if !body.first().is_some_and(|&b| c1.filing_operand(b)) {
                previous = Previous::Control;
            }
            continue;
        }
        if c1.c1_shift(*byte) {
            let (adjacent, end) = registers.c1_shift(*byte, tail, primary, previous.adjacent())?;
            previous = Previous::Registered(adjacent);
            body = end;
            continue;
        }
        let next = match byte {
            0x80..=0x85 if c1 == c1::Set::Ir136 => {
                if outer_end == Some(body.len()) {
                    // END belongs to the old definition. A chained introducer
                    // (including its name) belongs to the restored outer state.
                    return Ok(if *byte == 0x85 { tail } else { body });
                }
                // Every recognized boundary has C1=IR 136 and no open
                // area; only the primary control set needs an extra snapshot.
                let rest = mode.boundary(
                    Controls::Ir136,
                    *byte,
                    tail,
                    &mut registers,
                    &mut domain,
                    &mut primary,
                )?;
                stored_end = if matches!(mode, Body::Stored(..)) {
                    // Scan once per stored body; a valid boundary starts the
                    // next scan after its name, never inside this payload.
                    let n = rest
                        .iter()
                        .position(|b| (0x80..=0x85).contains(b))
                        .ok_or(BasicError::UnsupportedRepertoire)?;
                    Some(rest.split_at(n).1.len())
                } else {
                    None
                };
                rest
            }
            // The post-reset registers aren't the ordinary G0/G1 pair:
            // never guess a graphic operand for a foreign C1 command.
            0x95 if c1 == c1::Set::Ir133 => {
                let mut local = graphics;
                let rest = match definition::read(*byte, tail, &mut local, &mut primary)? {
                    definition::Exit::Closed(rest) => rest,
                    definition::Exit::PresentedPhotoReset(_, rest) => {
                        domain = Domain::INITIAL;
                        rest
                    }
                    definition::Exit::Reset(..) => {
                        return Err(BasicError::UnsupportedRepertoire);
                    }
                };
                if let c1::GraphicContext::AfterReset(next) = local {
                    registers = next;
                }
                rest
            }
            0x80..=0x9f if c1 != c1::Set::Ir136 => c1.consume(
                *byte,
                tail,
                Pending::None,
                graphics,
                previous.adjacent(),
                primary,
            )?,
            0x1f if primary.is_ir135() => {
                registers = Registers::INITIAL;
                domain = Domain::INITIAL;
                c1 = c1::Set::Ir136;
                after_reset_address(tail)?
            }
            // T.101 §D.4.4: DELETE only when a 94-cell set is in GL.
            0x7f if registers.left().has_space_delete() => tail,
            _ if matches!(byte, 0x1b | 0x20..=0x7f | 0xa0..=0xff)
                || (primary.locking_shifts() && matches!(byte, 0x0e | 0x0f))
                || primary.single_shift(*byte).is_some() =>
            {
                (previous, body) =
                    registers.registered_item(body, Some(&mut domain), previous, primary)?;
                // A picture opcode can look like graphic data but is not
                // a character inside a filing/selection span or after CUS.
                if area.active() && !previous.adjacent().is_graphic() {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                continue;
            }
            0x80..=0x9f => after_control(Controls::Ir136, body, previous)
                .ok_or(BasicError::UnsupportedRepertoire)?,
            _ => {
                let rest = primary.consume(*byte, tail, Pending::None, previous.adjacent())?;
                if primary.is_backspace(*byte) {
                    let adjacent = previous.adjacent().backspace(primary, rest)?;
                    previous = Previous::Registered(adjacent);
                    body = rest;
                    continue;
                }
                rest
            }
        };
        previous = Previous::Control;
        body = next;
    }
    if outer_end.is_none() && mode == Body::Segment && area.may_finish(previous.adjacent()) {
        Ok(body)
    } else {
        Err(BasicError::UnsupportedRepertoire)
    }
}
