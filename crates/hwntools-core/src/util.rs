//! Byte helpers behind `hwntools.util`: De Bruijn sequences, hexdump, xor, printable ratio
//! and terminal-safe text, plus the whitespace rules of Python's `str` and `bytes` that the
//! console parsers need to behave exactly like the Python code they replace.

use std::fmt::Write as _;

// ---------------------------------------------------------------------- Python's whitespace

/// Python's `str.isspace()` (and so `str.split()` / `str.strip()` with no argument): the
/// characters of bidirectional type WS, B or S, or category Zs.
pub fn py_isspace(c: char) -> bool {
    matches!(
        c,
        '\t'..='\r'
            | '\x1c'..='\x20'
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// Python's `str.split()` with no argument.
pub fn py_split(s: &str) -> impl Iterator<Item = &str> {
    s.split(py_isspace).filter(|w| !w.is_empty())
}

/// Python's `str.strip()` with no argument.
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(py_isspace)
}

/// Python's `bytes.isspace()` for one byte (what `bytes.strip()` / `bytes.split()` remove).
pub fn py_bytes_isspace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c')
}

/// Python's `bytes.strip()` with no argument.
pub fn py_bytes_strip(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&c| !py_bytes_isspace(c));
    match start {
        None => &[],
        Some(s) => {
            let end = b.iter().rposition(|&c| !py_bytes_isspace(c)).unwrap_or(s);
            &b[s..=end]
        }
    }
}

// ---------------------------------------------------------------------- De Bruijn

/// Calls `emit` with each index (into an alphabet of `k` symbols) of the De Bruijn sequence
/// B(k, n), in the order of the classic recursive FKM algorithm (concatenated Lyndon words in
/// lexicographic order), until `emit` returns `false`. `k` and `n` must be at least 1.
fn de_bruijn(k: usize, n: usize, mut emit: impl FnMut(usize) -> bool) {
    debug_assert!(k >= 1 && n >= 1);
    // Duval's iterative generation of the Lyndon words of length <= n.
    let mut w: Vec<usize> = Vec::with_capacity(n);
    w.push(0);
    loop {
        let m = w.len();
        if n.is_multiple_of(m) {
            for &i in &w {
                if !emit(i) {
                    return;
                }
            }
        }
        while w.len() < n {
            let v = w[w.len() - m];
            w.push(v);
        }
        while w.last() == Some(&(k - 1)) {
            w.pop();
        }
        match w.last_mut() {
            Some(last) => *last += 1,
            None => return,
        }
    }
}

/// Why [`cyclic`] or [`cyclic_find`] refused its arguments.
#[derive(Debug, PartialEq, Eq)]
pub enum CyclicError {
    /// `n` is below 1.
    BadN,
    /// `length` is larger than the whole sequence (`maximum` bytes).
    TooLong { length: u128, maximum: u128 },
}

/// `len(alphabet) ** n`, saturated at `u128::MAX` (0 for an empty alphabet).
fn sequence_len(k: usize, n: usize) -> u128 {
    let mut total: u128 = 1;
    for _ in 0..n {
        total = total.saturating_mul(k as u128);
        if total == u128::MAX {
            break;
        }
    }
    total
}

/// The first `length` bytes (all of them for `None`) of the De Bruijn sequence over
/// `alphabet` in which every `n`-byte window is unique. A negative length gives no bytes, and
/// so does an empty alphabet.
pub fn cyclic(length: Option<i128>, alphabet: &[u8], n: usize) -> Result<Vec<u8>, CyclicError> {
    if n < 1 {
        return Err(CyclicError::BadN);
    }
    let maximum = sequence_len(alphabet.len(), n);
    let want = match length {
        None => maximum,
        Some(l) if l <= 0 => return Ok(Vec::new()),
        Some(l) => {
            let l = l as u128;
            if l > maximum {
                return Err(CyclicError::TooLong { length: l, maximum });
            }
            l
        }
    };
    let want = usize::try_from(want).unwrap_or(usize::MAX);
    let mut out = Vec::with_capacity(want.min(1 << 24));
    if want == 0 || alphabet.is_empty() {
        return Ok(out);
    }
    de_bruijn(alphabet.len(), n, |i| {
        out.push(alphabet[i]);
        out.len() < want
    });
    Ok(out)
}

/// Offset of `subseq` in [`cyclic`]`(None, alphabet, n)`, or `-1` (only the first `n` bytes
/// of `subseq` are used; a shorter one is never found).
pub fn cyclic_find(subseq: &[u8], alphabet: &[u8], n: usize) -> Result<i128, CyclicError> {
    if n < 1 {
        return Err(CyclicError::BadN);
    }
    let needle = &subseq[..subseq.len().min(n)];
    // Shortcuts for windows that cannot occur: the full scan would find nothing either.
    if needle.len() != n || needle.iter().any(|b| !alphabet.contains(b)) {
        return Ok(-1);
    }
    let mut window: Vec<u8> = Vec::with_capacity(2 * n);
    let mut pos: i128 = -1;
    let mut found = -1;
    de_bruijn(alphabet.len(), n, |i| {
        pos += 1;
        if window.len() == 2 * n {
            window.drain(..n);
        }
        window.push(alphabet[i]);
        if window.len() >= n && window[window.len() - n..] == *needle {
            found = pos - n as i128 + 1;
            return false;
        }
        true
    });
    Ok(found)
}

// ---------------------------------------------------------------------- hexdump

/// `format(v, f"0{width}x")` as Python does it (the sign counts toward the width).
fn py_hex(v: i128, width: usize) -> String {
    let digits = format!("{:x}", v.unsigned_abs());
    if v < 0 {
        format!("-{digits:0>w$}", w = width.saturating_sub(1))
    } else {
        format!("{digits:0>width$}")
    }
}

/// The `xxd`-like hexdump of `hwntools.util.hexdump`. `width` must be at least 1.
pub fn hexdump(data: &[u8], base: i128, width: usize, skip_repeats: bool) -> String {
    debug_assert!(width >= 1);
    let end = base.saturating_add(data.len() as i128);
    let addr_width = 8.max(py_hex(end, 0).len());
    let pad = width * 3 + usize::from(width > 8) - 1;
    let mut out = String::with_capacity((data.len() / width + 2) * (addr_width + pad + width + 8));
    let mut prev: Option<&[u8]> = None;
    let mut starred = false;
    for (idx, row) in data.chunks(width).enumerate() {
        if skip_repeats && prev == Some(row) && row.len() == width {
            if !starred {
                out.push_str("*\n");
                starred = true;
            }
            continue;
        }
        starred = false;
        prev = Some(row);
        let mut hexpart = String::with_capacity(pad);
        let half = width / 2;
        for (i, b) in row.iter().enumerate() {
            if i > 0 {
                hexpart.push(' ');
                if width > 8 && i == half {
                    hexpart.push(' ');
                }
            }
            let _ = write!(hexpart, "{b:02x}");
        }
        if width > 8 && row.len() <= half {
            // The two-space group separator stays even when the row ends before it.
            hexpart.push_str("  ");
        }
        let off = base.saturating_add((idx * width) as i128);
        out.push_str(&py_hex(off, addr_width));
        out.push_str("  ");
        out.push_str(&hexpart);
        for _ in hexpart.len()..pad {
            out.push(' ');
        }
        out.push_str("  |");
        out.extend(row.iter().map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        }));
        out.push_str("|\n");
    }
    out.push_str(&py_hex(end, addr_width));
    out
}

// ---------------------------------------------------------------------- xor

/// How [`xor`] picks the output length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    Max,
    Min,
    Left,
    Right,
}

impl Cut {
    pub fn parse(s: &str) -> Option<Cut> {
        match s {
            "max" => Some(Cut::Max),
            "min" => Some(Cut::Min),
            "left" => Some(Cut::Left),
            "right" => Some(Cut::Right),
            _ => None,
        }
    }
}

/// XOR the non-empty `parts` together, repeating the shorter ones. `None` when `parts` is
/// empty or one of them is.
pub fn xor(parts: &[&[u8]], cut: Cut) -> Option<Vec<u8>> {
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let lengths = parts.iter().map(|p| p.len());
    let size = match cut {
        Cut::Max => lengths.max()?,
        Cut::Min => lengths.min()?,
        Cut::Left => parts[0].len(),
        Cut::Right => parts[parts.len() - 1].len(),
    };
    let mut out = vec![0u8; size];
    for p in parts {
        for (o, k) in out.iter_mut().zip(p.iter().cycle()) {
            *o ^= k;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------- text checks

/// Printable ASCII or tab / LF / CR.
pub fn is_printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || matches!(b, 0x09 | 0x0a | 0x0d)
}

/// Share of printable ASCII and common whitespace bytes (0.0 for no data).
pub fn printable_ratio(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let good = data.iter().filter(|&&b| is_printable(b)).count();
    good as f64 / data.len() as f64
}

/// Code points of a string encoded by Python as `text.encode("utf-8", "surrogatepass")`
/// (UTF-8 that may also hold lone surrogates), each with its encoded bytes.
fn code_points(s: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    let mut i = 0;
    std::iter::from_fn(move || {
        let lead = *s.get(i)?;
        let len = match lead {
            0x00..=0x7f => 1,
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            _ => 4,
        }
        .min(s.len() - i);
        let bytes = &s[i..i + len];
        let mut cp = match len {
            1 => u32::from(lead),
            2 => u32::from(lead & 0x1f),
            3 => u32::from(lead & 0x0f),
            _ => u32::from(lead & 0x07),
        };
        for &b in &bytes[1..] {
            cp = (cp << 6) | u32::from(b & 0x3f);
        }
        i += len;
        Some((cp, bytes))
    })
}

fn unsafe_code_point(cp: u32) -> bool {
    matches!(
        cp,
        0x00..=0x1f
            | 0x7f..=0x9f
            | 0x200e
            | 0x200f
            | 0x202a..=0x202e
            | 0x2066..=0x2069
            | 0xd800..=0xdfff
    )
}

/// `hwntools.util.safe_text` on `text` and `keep` encoded with `surrogatepass`; returns the
/// result in the same encoding. Control characters become `\xNN`, bidirectional overrides and
/// lone surrogates `\uNNNN`, except the characters in `keep`.
pub fn safe_text(text: &[u8], keep: &[u8]) -> Vec<u8> {
    let kept: Vec<u32> = code_points(keep).map(|(cp, _)| cp).collect();
    let mut out = Vec::with_capacity(text.len());
    for (cp, bytes) in code_points(text) {
        if unsafe_code_point(cp) && !kept.contains(&cp) {
            if cp < 0x100 {
                let _ = write!(VecWriter(&mut out), "\\x{cp:02x}");
            } else {
                let _ = write!(VecWriter(&mut out), "\\u{cp:04x}");
            }
        } else {
            out.extend_from_slice(bytes);
        }
    }
    out
}

struct VecWriter<'a>(&'a mut Vec<u8>);

impl std::fmt::Write for VecWriter<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn de_bruijn_small() {
        assert_eq!(cyclic(None, b"ab", 2).unwrap(), b"aabb");
        assert_eq!(cyclic(None, b"ab", 3).unwrap(), b"aaababbb");
        assert_eq!(cyclic(Some(8), b"abcd", 4).unwrap(), b"aaaabaaa");
        assert_eq!(cyclic(None, b"a", 4).unwrap(), b"a");
        assert_eq!(cyclic(Some(-3), b"ab", 2).unwrap(), b"");
        assert_eq!(cyclic(Some(0), b"ab", 2).unwrap(), b"");
        assert_eq!(cyclic(None, b"", 2).unwrap(), b"");
        assert_eq!(
            cyclic(Some(1), b"", 2),
            Err(CyclicError::TooLong {
                length: 1,
                maximum: 0
            })
        );
        assert_eq!(cyclic(Some(1), b"ab", 0), Err(CyclicError::BadN));
        assert_eq!(
            cyclic(Some(5), b"ab", 2),
            Err(CyclicError::TooLong {
                length: 5,
                maximum: 4
            })
        );
    }

    #[test]
    fn every_window_is_unique() {
        let seq = cyclic(None, b"abc", 3).unwrap();
        assert_eq!(seq.len(), 27);
        let mut seen = std::collections::HashSet::new();
        for w in seq.windows(3) {
            assert!(seen.insert(w.to_vec()));
        }
    }

    #[test]
    fn find_matches_position() {
        let seq = cyclic(None, b"abcdefghijklmnopqrstuvwxyz", 4).unwrap();
        for pos in [0usize, 1, 100, 5000, seq.len() - 4] {
            assert_eq!(
                cyclic_find(&seq[pos..pos + 4], b"abcdefghijklmnopqrstuvwxyz", 4).unwrap(),
                pos as i128
            );
        }
        assert_eq!(
            cyclic_find(b"zzzy", b"abcdefghijklmnopqrstuvwxyz", 4).unwrap(),
            456957
        );
        assert_eq!(cyclic_find(b"A", b"abc", 1).unwrap(), -1);
        assert_eq!(cyclic_find(b"a", b"", 1).unwrap(), -1);
        assert_eq!(cyclic_find(b"ab", b"abc", 3).unwrap(), -1);
        assert_eq!(cyclic_find(b"abcd", b"abc", 2).unwrap(), 1);
    }

    #[test]
    fn hexdump_layout() {
        assert_eq!(
            hexdump(b"ABC", 0, 16, true),
            "00000000  41 42 43                                          |ABC|\n00000003"
        );
        assert_eq!(
            hexdump(&[0u8; 48], 0x10, 16, true),
            "00000010  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|\n*\n00000040"
        );
        assert_eq!(hexdump(b"", -1, 4, true), "-0000001");
        assert_eq!(
            hexdump(b"ab", 0, 4, true),
            "00000000  61 62        |ab|\n00000002"
        );
    }

    #[test]
    fn xor_cuts() {
        assert_eq!(
            xor(&[b"\x01\x02\x03", b"\x01"], Cut::Max).unwrap(),
            b"\x00\x03\x02"
        );
        assert_eq!(xor(&[b"\x01\x02\x03", b"\x01"], Cut::Min).unwrap(), b"\x00");
        assert_eq!(xor(&[b"\x01", b"\x01\x02"], Cut::Left).unwrap(), b"\x00");
        assert_eq!(xor(&[b"\x01", b""], Cut::Max), None);
        assert_eq!(xor(&[], Cut::Max), None);
    }

    #[test]
    fn safe_text_escapes() {
        assert_eq!(safe_text(b"a\x1b[2Jb", b""), b"a\\x1b[2Jb");
        assert_eq!(safe_text(b"a\nb", b"\n"), b"a\nb");
        assert_eq!(
            safe_text("x\u{202e}y\u{e9}".as_bytes(), b""),
            b"x\\u202ey\xc3\xa9"
        );
        // A lone surrogate, as Python's surrogatepass encodes it.
        assert_eq!(safe_text(b"\xed\xa0\x80", b""), b"\\ud800");
        assert_eq!(safe_text("\u{85}".as_bytes(), b""), b"\\x85");
    }

    #[test]
    fn whitespace_rules() {
        assert_eq!(
            py_split(" a\x1cb\u{3000}c ").collect::<Vec<_>>(),
            ["a", "b", "c"]
        );
        assert_eq!(py_strip("\u{85} x \u{a0}"), "x");
        assert_eq!(py_bytes_strip(b"\x0b x \x0c"), b"x");
        assert_eq!(py_bytes_strip(b" \t "), b"");
        assert!((printable_ratio(b"ab\x00\x01") - 0.5).abs() < 1e-12);
        assert_eq!(printable_ratio(b""), 0.0);
    }
}
