//! Minimal JSONC support: strips `//` and `/* */` comments and trailing commas
//! so that VS Code style `mcp.json` files can be parsed by `serde_json`.
//!
//! Comments are replaced by spaces (newlines are kept) so byte offsets and line
//! numbers of the remaining content are preserved.

/// Return `input` with comments blanked out and trailing commas removed.
///
/// The output has exactly the length of the input: every byte of a comment becomes a space
/// (newlines stay) and a trailing comma becomes a space. Both passes work on the bytes of the
/// text, so memory stays at about twice the input.
pub fn strip(input: &str) -> String {
    let mut bytes = input.as_bytes().to_vec();
    blank_comments(&mut bytes);
    blank_trailing_commas(&mut bytes);
    // Only whole comments and ASCII commas were replaced by ASCII spaces, so the bytes
    // are still valid UTF-8; `from_utf8_lossy` keeps this panic-free regardless.
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// Index just past the string literal that opens at `start` (a `"`).
fn skip_string(b: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    b.len()
}

fn blank_comments(b: &mut [u8]) {
    let mut i = 0;
    while i < b.len() {
        match (b[i], b.get(i + 1).copied()) {
            (b'"', _) => i = skip_string(b, i),
            (b'/', Some(b'/')) => {
                while i < b.len() && b[i] != b'\n' {
                    b[i] = b' ';
                    i += 1;
                }
            }
            (b'/', Some(b'*')) => {
                b[i] = b' ';
                b[i + 1] = b' ';
                i += 2;
                while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                    if b[i] != b'\n' {
                        b[i] = b' ';
                    }
                    i += 1;
                }
                if i < b.len() {
                    b[i] = b' ';
                    b[i + 1] = b' ';
                    i += 2;
                }
            }
            _ => i += 1,
        }
    }
}

fn blank_trailing_commas(b: &mut [u8]) {
    let mut i = 0;
    // Position of a comma that has only been followed by whitespace so far.
    let mut pending: Option<usize> = None;
    while i < b.len() {
        match b[i] {
            b'"' => {
                pending = None;
                i = skip_string(b, i);
                continue;
            }
            b',' => pending = Some(i),
            b'}' | b']' => {
                if let Some(comma) = pending.take() {
                    b[comma] = b' ';
                }
            }
            c if c.is_ascii_whitespace() => {}
            _ => pending = None,
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::strip;

    #[test]
    fn removes_line_and_block_comments() {
        let src = "{\n  // comment\n  \"a\": 1, /* inline */ \"b\": \"//not a comment\"\n}";
        let v: serde_json::Value = serde_json::from_str(&strip(src)).unwrap();
        assert_eq!(v["a"], 1);
        assert_eq!(v["b"], "//not a comment");
    }

    #[test]
    fn removes_trailing_commas() {
        let src = r#"{"a": [1, 2,], "b": {"c": 1,},}"#;
        let v: serde_json::Value = serde_json::from_str(&strip(src)).unwrap();
        assert_eq!(v["a"][1], 2);
    }

    #[test]
    fn keeps_line_numbers() {
        let src = "/* a\nb */\n{}";
        assert_eq!(strip(src).lines().count(), src.lines().count());
    }

    #[test]
    fn keeps_length_with_multibyte_text_and_unterminated_input() {
        for src in [
            "/* é漢😀 */ {\"a\": \"é\", // ü\n}",
            "{\"a\": 1, /* never closed é",
            "{\"a\": \"never closed \\",
            "[1, 2 , \n ] // x",
            "/",
            "",
        ] {
            assert_eq!(strip(src).len(), src.len(), "{src:?}");
        }
        assert_eq!(strip("[1, 2 , \n ]"), "[1, 2   \n ]");
    }

    #[test]
    fn handles_escaped_quotes() {
        let src = r#"{"a": "x\"//y", "b": 2}"#;
        let v: serde_json::Value = serde_json::from_str(&strip(src)).unwrap();
        assert_eq!(v["a"], "x\"//y");
    }
}
