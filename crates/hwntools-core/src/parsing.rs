//! Parsers for device console output (U-Boot `md.b` and `printenv`).

/// Lines of a byte string split like Python's ``bytes.splitlines()`` (`\n`, `\r`, `\r\n`).
fn byte_lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        match rest.iter().position(|&b| b == b'\n' || b == b'\r') {
            Some(i) => {
                let line = &rest[..i];
                let skip = if rest[i] == b'\r' && rest.get(i + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
                rest = &rest[i + skip..];
                Some(line)
            }
            None => {
                let line = rest;
                rest = &[];
                Some(line)
            }
        }
    })
}

/// Python's ``\s`` in a bytes regex.
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c')
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `^\s*([0-9a-fA-F]{8,16}):((?: [0-9a-fA-F]{2})+)` on one line: the address and the bytes.
fn md_line(line: &[u8]) -> Option<(u64, Vec<u8>)> {
    let mut i = line.iter().position(|&b| !is_space(b))?;
    let start = i;
    while i < line.len() && hex_val(line[i]).is_some() {
        i += 1;
    }
    let digits = i - start;
    if !(8..=16).contains(&digits) || line.get(i) != Some(&b':') {
        return None;
    }
    let mut addr = 0u64;
    for &b in &line[start..i] {
        addr = (addr << 4) | u64::from(hex_val(b)?);
    }
    i += 1;
    let mut bytes = Vec::new();
    while let (Some(b' '), Some(h), Some(l)) = (line.get(i), line.get(i + 1), line.get(i + 2)) {
        match (hex_val(*h), hex_val(*l)) {
            (Some(h), Some(l)) => bytes.push((h << 4) | l),
            _ => break,
        }
        i += 3;
    }
    if bytes.is_empty() {
        return None;
    }
    Some((addr, bytes))
}

/// Parse U-Boot `md.b` output into `length` bytes starting at address `start`.
///
/// Line addresses must be contiguous from `start`. Only as many hex tokens as expected for
/// each line are used, so hex-looking text in the ASCII column is ignored. The error is the
/// message for a ``ParseError``.
pub fn parse_md_b(text: &[u8], start: u64, length: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(length.min(1 << 24));
    let mut expected = start;
    for raw in byte_lines(text) {
        let Some((addr, tokens)) = md_line(raw) else {
            continue;
        };
        if addr != expected {
            if addr < expected && out.len() == length {
                break;
            }
            return Err(format!(
                "md.b address jump: expected {expected:#x}, got {addr:#x}"
            ));
        }
        let want = 16usize.min(length.saturating_sub(out.len()));
        if want == 0 {
            break;
        }
        if tokens.len() < want {
            return Err(format!(
                "md.b line at {addr:#x} has {} bytes, expected {want}",
                tokens.len()
            ));
        }
        out.extend_from_slice(&tokens[..want]);
        expected = expected.wrapping_add(want as u64);
        if out.len() >= length {
            break;
        }
    }
    if out.len() != length {
        return Err(format!(
            "md.b output has {} bytes, expected {length}",
            out.len()
        ));
    }
    Ok(out)
}

/// Lines of a string split like Python's ``str.splitlines()``.
fn str_lines(text: &str) -> impl Iterator<Item = &str> {
    const BREAKS: [char; 10] = [
        '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
    ];
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        match rest.char_indices().find(|&(_, c)| BREAKS.contains(&c)) {
            Some((i, c)) => {
                let line = &rest[..i];
                let mut next = i + c.len_utf8();
                if c == '\r' && rest[next..].starts_with('\n') {
                    next += 1;
                }
                rest = &rest[next..];
                Some(line)
            }
            None => {
                let line = rest;
                rest = "";
                Some(line)
            }
        }
    })
}

/// Parse `printenv` output into `(name, value)` pairs in order (later duplicates win when
/// turned into a dict). The trailing size line, `## ` messages and malformed lines are skipped.
pub fn parse_env(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in str_lines(text) {
        let line = line.trim_end_matches('\r');
        if line.is_empty()
            || line.starts_with("Environment size")
            || line.starts_with("## ")
            || !line.contains('=')
        {
            continue;
        }
        let (key, value) = line.split_once('=').expect("contains '='");
        if key.is_empty() || key.contains(' ') {
            continue;
        }
        out.push((key.to_string(), value.to_string()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md_b() {
        let text = b"=> md.b 80000000 14\r\n80000000: 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f    ................\r\n80000010: 10 11 12 13                                      ....\r\n=> ";
        assert_eq!(
            parse_md_b(text, 0x8000_0000, 0x14).unwrap(),
            (0..0x14).collect::<Vec<u8>>()
        );
        assert!(parse_md_b(text, 0x8000_0000, 0x15)
            .unwrap_err()
            .contains("has 4 bytes, expected 5"));
        assert!(parse_md_b(text, 0x9000_0000, 4)
            .unwrap_err()
            .contains("address jump"));
        // Hex-looking ASCII column after the expected bytes is ignored.
        let t = b"80000000: 41 42  ab cd 12 34";
        assert_eq!(parse_md_b(t, 0x8000_0000, 2).unwrap(), b"AB");
    }

    #[test]
    fn env() {
        let e = parse_env("bootcmd=run x\nbootdelay=3\n## Error\nbad line\nfoo bar=1\n=x\nEnvironment size: 1/2\n");
        assert_eq!(
            e,
            vec![
                ("bootcmd".into(), "run x".into()),
                ("bootdelay".into(), "3".into())
            ]
        );
    }
}
