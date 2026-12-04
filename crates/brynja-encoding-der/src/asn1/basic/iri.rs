//! DER OID-IRI lexical validation, not URL parsing or OID tree resolution.

use super::Asn1Error;

mod repertoire;
#[cfg(test)]
mod tests;

fn allowed(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~');
    }
    let n = u32::from(c);
    let i = repertoire::RANGES.partition_point(|&(_, end)| end < n);
    repertoire::RANGES
        .get(i)
        .is_some_and(|&(start, _)| start <= n)
}

fn label(s: &str) -> Result<bool, Asn1Error> {
    if s.is_empty() || s.starts_with('-') || s.ends_with('-') {
        return Err(Asn1Error::InvalidOidIri);
    }
    let mut numeric = true;
    let mut third_hyphen = false;
    for (i, c) in s.chars().enumerate() {
        if !allowed(c) || (i == 3 && third_hyphen && c == '-') {
            return Err(Asn1Error::InvalidOidIri);
        }
        third_hyphen |= i == 2 && c == '-';
        numeric &= c.is_ascii_digit();
    }
    if numeric && s.starts_with('0') && s.len() > 1 {
        return Err(Asn1Error::InvalidOidIri);
    }
    Ok(numeric)
}

pub(super) fn validate(contents: &[u8], absolute: bool) -> Result<(), Asn1Error> {
    let invalid = Asn1Error::InvalidOidIri;
    let text = core::str::from_utf8(contents).map_err(|_| invalid)?;
    let labels = if absolute {
        text.strip_prefix('/').ok_or(invalid)?
    } else {
        text
    };
    let mut arcs = labels.split('/');
    let first = arcs.next().ok_or(invalid)?;
    let numeric = label(first)?;
    if absolute && numeric && !matches!(first, "0" | "1" | "2") {
        return Err(invalid);
    }
    // Apply X.660 §7.6 where the root is explicitly numeric. Named and long
    // arcs are not resolved here. Compare decimal text without narrowing it.
    if let Some(second) = arcs.next()
        && label(second)?
        && absolute
        && matches!(first, "0" | "1")
        && (second.len() > 2 || (second.len() == 2 && second > "39"))
    {
        return Err(invalid);
    }
    for arc in arcs {
        label(arc)?;
    }
    Ok(())
}
