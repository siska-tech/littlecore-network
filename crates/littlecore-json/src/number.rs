//! Conversions from number tokens.
//!
//! RFC 8259 leaves number range and precision to implementations (§6). These
//! helpers make the choice explicit: exact integers, exact fixed-point
//! decimals, or IEEE-754 `f64` (round-to-nearest, `core` implementation).

use crate::decoder::is_valid_number;

/// Number conversion failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NumberError {
    /// Not a single RFC 8259 number.
    Invalid,
    /// Has a fraction or exponent where an integer literal was required.
    NotInteger,
    /// Out of range for the target type.
    Overflow,
    /// Would need rounding at the requested scale.
    Inexact,
}

struct Parts<'a> {
    negative: bool,
    int: &'a [u8],
    frac: &'a [u8],
    exp: i32,
}

fn split(tok: &[u8]) -> Result<Parts<'_>, NumberError> {
    if !is_valid_number(tok) {
        return Err(NumberError::Invalid);
    }
    let (negative, rest) = match tok.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, tok),
    };
    let int_end = rest.iter().position(|b| !b.is_ascii_digit()).unwrap_or(rest.len());
    let (int, mut rest) = rest.split_at_checked(int_end).ok_or(NumberError::Invalid)?;
    let mut frac: &[u8] = &[];
    if let Some((b'.', r)) = rest.split_first() {
        let end = r.iter().position(|b| !b.is_ascii_digit()).unwrap_or(r.len());
        let (f, r2) = r.split_at_checked(end).ok_or(NumberError::Invalid)?;
        frac = f;
        rest = r2;
    }
    let mut exp = 0i32;
    if let Some((_, r)) = rest.split_first() {
        let (neg, digits) = match r.split_first() {
            Some((b'-', d)) => (true, d),
            Some((b'+', d)) => (false, d),
            _ => (false, r),
        };
        for &d in digits {
            // Saturate far beyond any representable scale.
            exp = exp.saturating_mul(10).saturating_add(i32::from(d - b'0')).min(1_000_000);
        }
        if neg {
            exp = -exp;
        }
    }
    Ok(Parts { negative, int, frac, exp })
}

fn apply_sign(negative: bool, magnitude: u64) -> Result<i64, NumberError> {
    if negative {
        if magnitude == 1u64 << 63 {
            Ok(i64::MIN)
        } else {
            i64::try_from(magnitude).map(|m| -m).map_err(|_| NumberError::Overflow)
        }
    } else {
        i64::try_from(magnitude).map_err(|_| NumberError::Overflow)
    }
}

fn accumulate<'a>(digits: impl Iterator<Item = &'a u8>) -> Result<u64, NumberError> {
    let mut v = 0u64;
    for &d in digits {
        v = v
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(d - b'0')))
            .ok_or(NumberError::Overflow)?;
    }
    Ok(v)
}

/// Parse an integer literal (no fraction or exponent) as `u64`.
pub fn parse_u64(tok: &[u8]) -> Result<u64, NumberError> {
    let p = split(tok)?;
    if !p.frac.is_empty() || p.exp != 0 || tok.iter().any(|b| matches!(b, b'e' | b'E' | b'.')) {
        return Err(NumberError::NotInteger);
    }
    if p.negative {
        // "-0" is zero; any other negative value is out of range.
        return if p.int.iter().all(|&d| d == b'0') { Ok(0) } else { Err(NumberError::Overflow) };
    }
    accumulate(p.int.iter())
}

/// Parse an integer literal (no fraction or exponent) as `i64`.
pub fn parse_i64(tok: &[u8]) -> Result<i64, NumberError> {
    let p = split(tok)?;
    if !p.frac.is_empty() || tok.iter().any(|b| matches!(b, b'e' | b'E' | b'.')) {
        return Err(NumberError::NotInteger);
    }
    apply_sign(p.negative, accumulate(p.int.iter())?)
}

/// Exact fixed-point value: returns `v × 10^scale` as `i64`, accepting any
/// number syntax (fraction and exponent) as long as the result is an exact
/// integer. `parse_decimal(b"24.5", 1) == Ok(245)`,
/// `parse_decimal(b"2.45e1", 2) == Ok(2450)`, `parse_decimal(b"0.125", 2)`
/// is [`NumberError::Inexact`].
pub fn parse_decimal(tok: &[u8], scale: u8) -> Result<i64, NumberError> {
    let p = split(tok)?;
    let digits_len = p.int.len().saturating_add(p.frac.len());
    let frac_len = i32::try_from(p.frac.len()).unwrap_or(i32::MAX);
    let e = p.exp.saturating_sub(frac_len).saturating_add(i32::from(scale));
    let all = p.int.iter().chain(p.frac.iter());
    if all.clone().all(|&d| d == b'0') {
        return Ok(0);
    }
    let magnitude = if e >= 0 {
        let base = accumulate(all)?;
        let mut v = base;
        for _ in 0..e {
            v = v.checked_mul(10).ok_or(NumberError::Overflow)?;
        }
        v
    } else {
        let drop = usize::try_from(e.unsigned_abs()).unwrap_or(usize::MAX);
        if drop >= digits_len {
            return Err(NumberError::Inexact);
        }
        let keep = digits_len - drop;
        if all.clone().skip(keep).any(|&d| d != b'0') {
            return Err(NumberError::Inexact);
        }
        accumulate(all.take(keep))?
    };
    apply_sign(p.negative, magnitude)
}

/// IEEE-754 double, correctly rounded (`core::str::parse`). Values beyond
/// `f64::MAX` are [`NumberError::Overflow`] rather than infinity.
pub fn parse_f64(tok: &[u8]) -> Result<f64, NumberError> {
    if !is_valid_number(tok) {
        return Err(NumberError::Invalid);
    }
    let s = core::str::from_utf8(tok).map_err(|_| NumberError::Invalid)?;
    let v: f64 = s.parse().map_err(|_| NumberError::Invalid)?;
    if v.is_finite() { Ok(v) } else { Err(NumberError::Overflow) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers() {
        assert_eq!(parse_u64(b"0"), Ok(0));
        assert_eq!(parse_u64(b"-0"), Ok(0));
        assert_eq!(parse_u64(b"18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_u64(b"18446744073709551616"), Err(NumberError::Overflow));
        assert_eq!(parse_u64(b"-1"), Err(NumberError::Overflow));
        assert_eq!(parse_u64(b"1.0"), Err(NumberError::NotInteger));
        assert_eq!(parse_u64(b"1e0"), Err(NumberError::NotInteger));
        assert_eq!(parse_u64(b"01"), Err(NumberError::Invalid));
        assert_eq!(parse_i64(b"-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(parse_i64(b"9223372036854775807"), Ok(i64::MAX));
        assert_eq!(parse_i64(b"9223372036854775808"), Err(NumberError::Overflow));
        assert_eq!(parse_i64(b"-9223372036854775809"), Err(NumberError::Overflow));
    }

    #[test]
    fn decimals_are_exact_or_rejected() {
        assert_eq!(parse_decimal(b"24.5", 1), Ok(245));
        assert_eq!(parse_decimal(b"-24.50", 1), Ok(-245));
        assert_eq!(parse_decimal(b"2.45e1", 2), Ok(2450));
        assert_eq!(parse_decimal(b"1e3", 0), Ok(1000));
        assert_eq!(parse_decimal(b"1000e-3", 0), Ok(1));
        assert_eq!(parse_decimal(b"1500e-3", 0), Err(NumberError::Inexact));
        assert_eq!(parse_decimal(b"0.125", 2), Err(NumberError::Inexact));
        assert_eq!(parse_decimal(b"1e-1", 0), Err(NumberError::Inexact));
        assert_eq!(parse_decimal(b"0e999999999", 0), Ok(0));
        assert_eq!(parse_decimal(b"-0.0", 3), Ok(0));
        assert_eq!(parse_decimal(b"1e19", 0), Err(NumberError::Overflow));
        assert_eq!(parse_decimal(b"1e999999999999", 0), Err(NumberError::Overflow));
        assert_eq!(parse_decimal(b"1e-999999999999", 0), Err(NumberError::Inexact));
        assert_eq!(parse_decimal(b"9.223372036854775807e18", 0), Ok(i64::MAX));
    }

    #[test]
    fn floats() {
        assert_eq!(parse_f64(b"-2.5e-3"), Ok(-0.0025));
        assert_eq!(parse_f64(b"1e400"), Err(NumberError::Overflow));
        assert_eq!(parse_f64(b"1e-400"), Ok(0.0));
        assert_eq!(parse_f64(b".5"), Err(NumberError::Invalid));
        assert_eq!(parse_f64(b"NaN"), Err(NumberError::Invalid));
    }
}
