//! JIS C 6225 Annex 2: validate following data without interpreting it.
//! One state per logical value, including the saved state of a definition.
use super::super::jis::{Agreement, Operation, pattern_bytes};
use super::{G0, Graphics, RegisteredError, c1::GraphicContext};
use RegisteredError::UnsupportedRepertoire as Invalid;

#[derive(Clone, Copy)]
pub(super) struct State {
    code_bytes: usize,
    representation: u8,
    pattern: Option<usize>,
}

impl State {
    pub(super) const BASIC: Self = Self {
        code_bytes: 2,
        representation: 0,
        pattern: None,
    };

    pub(super) fn consume<'a>(
        &mut self,
        agreement: Agreement,
        graphics: GraphicContext<impl Graphics>,
        bytes: &'a [u8],
    ) -> Result<&'a [u8], RegisteredError> {
        let (op, rest) = agreement.parse(graphics.invokes_registered_g0(G0::IR_168), bytes)?;
        match op {
            Operation::Ordinary => {}
            Operation::Code {
                representation,
                bytes,
            } => {
                self.representation = representation;
                self.code_bytes = bytes;
            }
            Operation::Pattern(bytes) => self.pattern = Some(bytes),
            Operation::Reset => *self = Self::BASIC,
            Operation::External => return self.external(graphics, rest),
            Operation::Transfer { external } => {
                let data = if external {
                    self.external(graphics, rest)?
                } else {
                    internal_id(graphics, rest)?
                };
                let count = match (self.pattern, agreement) {
                    (Some(n), _) => n,
                    (None, Agreement::Jis(Some((w, h)))) => {
                        pattern_bytes(w.into(), h.into(), false)
                    }
                    _ => return Err(Invalid), // no device-dependent guess
                };
                let (pattern, tail) = data.split_at_checked(count).ok_or(Invalid)?;
                // Annex 2 (72): even in a multibyte GL these are individual
                // column-3 nibbles, not independent text characters.
                if !pattern.iter().all(|b| matches!(b, 0x30..=0x3f)) {
                    return Err(Invalid);
                }
                return Ok(tail);
            }
            Operation::Command => {
                // §2(18): SCM, one or more graphics, ECM. No nested escape
                // language and no search past an intervening control.
                let mut tail = graphic(graphics, rest)?;
                loop {
                    if let Some(after) = tail.strip_prefix(b"\x1c\x5b") {
                        return Ok(after);
                    }
                    tail = graphic(graphics, tail)?;
                }
            }
            Operation::EndCommand => return Err(Invalid),
            Operation::Repeat(count) => {
                let data = rest.get(..count).ok_or(Invalid)?;
                string(graphics, data)?;
            }
            Operation::Half => {
                graphic(graphics, rest)?;
            }
            Operation::Compound => {
                graphic(graphics, graphic(graphics, rest)?)?;
            }
        }
        // RCH, HSS and CCS point at following text. Leave it for normal
        // adjacency and graphic processing, as for IR 133 RPC.
        Ok(rest)
    }

    fn external(
        self,
        graphics: GraphicContext<impl Graphics>,
        rest: &[u8],
    ) -> Result<&[u8], RegisteredError> {
        let (id, tail) = rest.split_at_checked(self.code_bytes).ok_or(Invalid)?;
        match self.representation {
            0 => string(graphics, id)?,
            1 if id.iter().all(|b| matches!(b, 0x21..=0x7e)) => {}
            2 if id.len().is_multiple_of(2) && id.iter().all(|b| matches!(b, 0x21..=0x7e)) => {}
            _ => return Err(Invalid),
        }
        Ok(tail)
    }
}

// §2(31–32), Annex 2 (72): an internal or quasi-internal identifier
// addresses a cell, including a hole in the JIS X 0201/0208 code table.
// This exception belongs to CPT, never to the ordinary graphic decoder.
fn internal_id(g: GraphicContext<impl Graphics>, data: &[u8]) -> Result<&[u8], RegisteredError> {
    match data {
        [0x21..=0x7e, tail @ ..] if g.invokes_registered_g0(G0::IR_13) => Ok(tail),
        [0x21..=0x7e, 0x21..=0x7e, tail @ ..]
            if [G0::IR_42, G0::IR_87, G0::IR_168]
                .into_iter()
                .any(|chart| g.invokes_registered_g0(chart)) =>
        {
            Ok(tail)
        }
        _ => graphic(g, data),
    }
}

fn graphic(g: GraphicContext<impl Graphics>, data: &[u8]) -> Result<&[u8], RegisteredError> {
    if let [b' ', tail @ ..] = data {
        let large = match g {
            GraphicContext::Ordinary(state) => state.delete_is_graphic(),
            GraphicContext::AfterReset(state) => state.graphic_at_delete(),
        };
        if !large {
            return Ok(tail);
        }
    }
    g.rpc_operand(data)
        .filter(|tail| tail.len() < data.len())
        .ok_or(Invalid)
}

fn string(g: GraphicContext<impl Graphics>, mut data: &[u8]) -> Result<(), RegisteredError> {
    if data.is_empty() {
        return Err(Invalid);
    }
    while !data.is_empty() {
        data = graphic(g, data)?;
    }
    Ok(())
}
