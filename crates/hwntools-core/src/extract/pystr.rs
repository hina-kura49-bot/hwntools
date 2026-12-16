//! Python's text conventions, so that file names and messages come out the way the Python
//! extractor wrote them: `repr()` of names, `%g`, `int(s, 16)`, UTF-8 with
//! `surrogateescape`, and the cp437 code page of ZIP names.

/// One character of a Python `str` decoded from bytes with `surrogateescape`: a real
/// character, or a byte that was not valid UTF-8 (U+DC80..U+DCFF in Python).
#[derive(Clone, Copy)]
enum PyChar {
    Char(char),
    Escaped(u8),
}

fn decode_escape(bytes: &[u8]) -> Vec<PyChar> {
    let mut out = Vec::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.extend(chunk.valid().chars().map(PyChar::Char));
        out.extend(chunk.invalid().iter().map(|&b| PyChar::Escaped(b)));
    }
    out
}

/// Python's `str.isprintable()` for one character, closely enough for file names: control,
/// format, separator (other than the space), private-use and non-characters are not printable.
fn printable(c: char) -> bool {
    let n = c as u32;
    if n < 0x80 {
        return (0x20..0x7f).contains(&n);
    }
    !matches!(n,
        0x80..=0xa0 | 0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x890..=0x891 | 0x8e2
        | 0x1680 | 0x180e | 0x2000..=0x200f | 0x2028..=0x202f | 0x205f..=0x2064
        | 0x2066..=0x206f | 0x3000 | 0xd800..=0xf8ff | 0xfdd0..=0xfdef | 0xfeff
        | 0xfff9..=0xfffb | 0xfffe..=0xffff | 0x110bd | 0x110cd | 0x13430..=0x1343f
        | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a | 0xe0001 | 0xe0020..=0xe007f
        | 0xf0000..=0x10ffff)
        && (n & 0xfffe) != 0xfffe
}

fn quote_for(has_single: bool, has_double: bool) -> char {
    if has_single && !has_double {
        '"'
    } else {
        '\''
    }
}

/// `repr()` of the `str` that Python gets from `bytes` with UTF-8 and `surrogateescape`
/// (what `tarfile` does with member names; plain UTF-8 names come out unchanged).
pub fn repr_name(bytes: &[u8]) -> String {
    let chars = decode_escape(bytes);
    let has = |q: char| {
        chars
            .iter()
            .any(|c| matches!(c, PyChar::Char(x) if *x == q))
    };
    let quote = quote_for(has('\''), has('"'));
    let mut out = String::with_capacity(bytes.len() + 2);
    out.push(quote);
    for c in chars {
        match c {
            PyChar::Escaped(b) => out.push_str(&format!("\\udc{b:02x}")),
            PyChar::Char(c) => push_escaped(&mut out, c, quote),
        }
    }
    out.push(quote);
    out
}

/// `repr()` of a Python `str`.
pub fn repr_str(s: &str) -> String {
    repr_name(s.as_bytes())
}

fn push_escaped(out: &mut String, c: char, quote: char) {
    match c {
        '\\' => out.push_str("\\\\"),
        '\t' => out.push_str("\\t"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        c if c == quote => {
            out.push('\\');
            out.push(c);
        }
        c if printable(c) => out.push(c),
        c if (c as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", c as u32)),
        c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
        c => out.push_str(&format!("\\U{:08x}", c as u32)),
    }
}

/// `repr()` of a Python `bytes` object.
pub fn repr_bytes(bytes: &[u8]) -> String {
    let quote = quote_for(bytes.contains(&b'\''), bytes.contains(&b'"')) as u8;
    let mut out = String::with_capacity(bytes.len() + 3);
    out.push('b');
    out.push(quote as char);
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b if b == quote => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7e => out.push(b as char),
            b => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push(quote as char);
    out
}

/// Python's `bytes.decode("utf-8", "replace")`, encoded back to UTF-8.
pub fn utf8_replace(bytes: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(bytes).into_owned().into_bytes()
}

/// Python's `bytes.decode("latin-1")`.
pub fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

const CP437_HIGH: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', 'É', 'æ', 'Æ',
    'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', 'á', 'í', 'ó', 'ú', 'ñ', 'Ñ',
    'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»', '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕',
    '╣', '║', '╗', '╝', '╜', '╛', '┐', '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦',
    '╠', '═', '╬', '╧', '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐',
    '▀', 'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩', '≡', '±',
    '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{a0}',
];

/// Python's `bytes.decode("cp437")` (the historical encoding of ZIP member names).
pub fn cp437(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if b < 0x80 {
                b as char
            } else {
                CP437_HIGH[usize::from(b - 0x80)]
            }
        })
        .collect()
}

pub fn is_space(b: u8, text: bool) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) || (text && (0x1c..=0x1f).contains(&b))
}

/// Python's `int(s, base)` for ASCII input: surrounding whitespace, a sign, an optional
/// `0x`/`0o`/`0b` prefix matching `base` and single underscores between digits are accepted.
/// `text`: *s* is a `str` (whose whitespace includes `\x1c`..`\x1f`), not `bytes`.
pub fn py_int(field: &[u8], base: u32, text: bool) -> Option<i128> {
    let start = field.iter().position(|&b| !is_space(b, text))?;
    let end = field.iter().rposition(|&b| !is_space(b, text))? + 1;
    let mut s = &field[start..end];
    let mut negative = false;
    if let Some((&sign, rest)) = s.split_first() {
        if sign == b'+' || sign == b'-' {
            negative = sign == b'-';
            s = rest;
        }
    }
    let marker = match base {
        16 => Some(b'x'),
        8 => Some(b'o'),
        2 => Some(b'b'),
        _ => None,
    };
    let mut prefixed = false;
    if let Some(m) = marker {
        if s.len() >= 2 && s[0] == b'0' && s[1].to_ascii_lowercase() == m {
            s = &s[2..];
            prefixed = true;
        }
    }
    if s.is_empty() {
        return None;
    }
    let mut value: i128 = 0;
    let mut last_underscore = !prefixed; // "0x_1" is valid, "_1" is not
    let mut digits = 0;
    for &b in s {
        if b == b'_' {
            if last_underscore {
                return None;
            }
            last_underscore = true;
            continue;
        }
        let digit = (b as char).to_digit(base)?;
        value = value
            .checked_mul(i128::from(base))?
            .checked_add(i128::from(digit))?;
        last_underscore = false;
        digits += 1;
    }
    if last_underscore || digits == 0 {
        return None;
    }
    Some(if negative { -value } else { value })
}

/// Python's `int(field, 16)` for a `bytes` field.
pub fn int_hex(field: &[u8]) -> Option<i64> {
    py_int(field, 16, false).and_then(|v| i64::try_from(v).ok())
}

/// Python's `format(x, "g")`.
pub fn fmt_g(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if x == 0.0 {
        return if x.is_sign_negative() {
            "-0".into()
        } else {
            "0".into()
        };
    }
    let sci = format!("{x:.5e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let strip = |s: &str| -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s.to_string()
        }
    };
    if !(-4..6).contains(&exp) {
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{}e{}{:02}", strip(mantissa), sign, exp.abs())
    } else {
        let decimals = usize::try_from(5 - exp).unwrap_or(0);
        strip(&format!("{x:.decimals$}"))
    }
}

/// Python's `str.strip()` (whitespace by `str.isspace()`).
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\x1c'..='\x1f' | '\u{85}'))
}

/// The last `n` characters of `s` (Python's `s[-n:]`).
pub fn last_chars(s: &str, n: usize) -> &str {
    let count = s.chars().count();
    if count <= n {
        return s;
    }
    let skip = count - n;
    let at = s.char_indices().nth(skip).map_or(s.len(), |(i, _)| i);
    &s[at..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reprs_match_python() {
        assert_eq!(repr_name(b"../x"), "'../x'");
        assert_eq!(repr_name(b"it's"), "\"it's\"");
        assert_eq!(repr_name(b"a'\"b"), "'a\\'\"b'");
        assert_eq!(repr_name(b"a\x00b\n\\"), "'a\\x00b\\n\\\\'");
        assert_eq!(repr_name(b"\xff\xc3\xa9"), "'\\udcffé'");
        assert_eq!(repr_name("\u{a0}\u{7f}".as_bytes()), "'\\xa0\\x7f'");
        assert_eq!(repr_bytes(b"ab\x00'"), "b\"ab\\x00'\"");
        assert_eq!(repr_bytes(b"x\x80"), "b'x\\x80'");
    }

    #[test]
    fn int_hex_like_python() {
        assert_eq!(int_hex(b"0000001f"), Some(31));
        assert_eq!(int_hex(b" 0x1f   "), Some(31));
        assert_eq!(int_hex(b"-0000010"), Some(-16));
        assert_eq!(int_hex(b"0000_1_f"), Some(31));
        assert_eq!(int_hex(b"0x_1f"), Some(31));
        assert_eq!(int_hex(b"_1f"), None);
        assert_eq!(int_hex(b"1__f"), None);
        assert_eq!(int_hex(b"1f_"), None);
        assert_eq!(int_hex(b"        "), None);
        assert_eq!(int_hex(b"0000001g"), None);
    }

    #[test]
    fn fmt_g_like_python() {
        assert_eq!(fmt_g(0.0), "0");
        assert_eq!(fmt_g(600.0), "600");
        assert_eq!(fmt_g(0.5), "0.5");
        assert_eq!(fmt_g(1e-5), "1e-05");
        assert_eq!(fmt_g(1234567.0), "1.23457e+06");
        assert_eq!(fmt_g(0.0001), "0.0001");
        assert_eq!(fmt_g(f64::INFINITY), "inf");
    }

    #[test]
    fn cp437_and_tail() {
        assert_eq!(cp437(b"a\x80\xff"), "aÇ\u{a0}");
        assert_eq!(last_chars("héllo", 3), "llo");
        assert_eq!(py_strip("  x \n"), "x");
    }
}
