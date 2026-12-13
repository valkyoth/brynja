//! IR 135 supplies four implicit registers, not the IR 108 alternative
//! coding system. Share its operand grammar, never its seven-bit aliases.
use super::super::{Adjacent, RegisteredError, c0};
use super::{Controls, Domain, Previous, Registers, after_supplementary};

#[derive(Clone, Copy)]
pub(in super::super) struct Format(Domain);

impl Format {
    pub(in super::super) const INITIAL: Self = Self(Domain::INITIAL);

    // Data syntax I photo text and marked character areas cannot consume
    // picture instructions. A nested data syntax III body owns its own
    // interpretation until it closes.
    pub(in super::super) fn item<'a>(
        &mut self,
        registers: &mut Registers,
        primary: c0::Set,
        previous: Adjacent,
        bytes: &'a [u8],
        text_only: bool,
    ) -> Result<(Adjacent, &'a [u8]), RegisteredError> {
        if text_only {
            return registers.macro_graphic_change(bytes, primary, previous);
        }
        if registers.left().has_space_delete()
            && let [0x7f, tail @ ..] = bytes
        {
            return Ok((Adjacent::OTHER, tail));
        }
        let (effect, tail) = registers.registered_item(
            bytes,
            Some(&mut self.0),
            Previous::Registered(previous),
            primary,
        )?;
        Ok((effect.adjacent(), tail))
    }
}

pub(in super::super) fn registered_control(
    code: u8,
    data: &[u8],
    previous: Adjacent,
) -> Result<&[u8], RegisteredError> {
    after_supplementary(Controls::Ir136, code, data, previous)
        .ok_or(RegisteredError::UnsupportedRepertoire)
}
