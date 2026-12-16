//! Small helpers shared by the checks.

use sha2::{Digest, Sha256};

/// Heuristic: treat data as text if the first 8 KiB contain no NUL byte.
pub fn is_text(data: &[u8]) -> bool {
    let head = &data[..data.len().min(8192)];
    !head.contains(&0)
}

pub fn is_elf(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..4] == b"\x7fELF"
}

/// Iterate over `(1-based line number, line)` of a text buffer.
pub fn numbered_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines().enumerate().map(|(i, l)| (i + 1, l))
}

/// Strip a shell-style comment (`# ...`) unless the `#` is inside quotes.
pub fn strip_shell_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev = ' ';
    for (i, c) in line.char_indices() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double && (prev.is_whitespace() || i == 0) => {
                return &line[..i];
            }
            _ => {}
        }
        prev = c;
    }
    line
}

/// Return the file name component of a firmware path.
pub fn file_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

/// Lower-case extension (without the dot), if any.
pub fn extension(rel: &str) -> Option<String> {
    let name = file_name(rel);
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

/// Does this look like a shell script or init/config file worth reading as text?
pub fn is_script_like(rel: &str, data: &[u8]) -> bool {
    if data.starts_with(b"#!") {
        return true;
    }
    if let Some(ext) = extension(rel) {
        if matches!(
            ext.as_str(),
            "sh" | "ash" | "bash" | "rc" | "init" | "service" | "socket" | "conf" | "cfg" | "lua"
        ) {
            return true;
        }
    }
    rel.starts_with("/etc/init.d/")
        || rel.starts_with("/etc/rc")
        || rel.contains("/init.d/")
        || rel.contains("/rc.d/")
        || rel == "/etc/inittab"
        || rel == "/etc/inetd.conf"
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Shannon entropy in bits per byte (0.0 ..= 8.0).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Parse a dotted version into numeric components, ignoring suffixes
/// (`1.0.2k` -> `[1, 0, 2]`, `7.4p1` -> `[7, 4]`, `2019.78` -> `[2019, 78]`).
pub fn version_key(v: &str) -> Vec<u64> {
    let mut out = Vec::new();
    for part in v.split(['.', '_', '-']) {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        out.push(digits.parse().unwrap_or(0));
        if digits.len() != part.len() {
            break;
        }
    }
    out
}

/// `a < b` comparing numeric version components (missing parts count as 0).
pub fn version_lt(a: &str, b: &str) -> bool {
    let (ka, kb) = (version_key(a), version_key(b));
    let n = ka.len().max(kb.len());
    for i in 0..n {
        let x = ka.get(i).copied().unwrap_or(0);
        let y = kb.get(i).copied().unwrap_or(0);
        if x != y {
            return x < y;
        }
    }
    false
}

/// Render a string from the firmware for a terminal or log: C0 controls (ESC, newline,
/// tab...), DEL and C1 controls become `\xNN`, so that file names and file contents can
/// neither drive the terminal nor forge extra report lines. Everything else is kept.
pub fn escape_control(s: &str) -> std::borrow::Cow<'_, str> {
    use std::fmt::Write as _;
    let is_control = |c: char| c < '\u{20}' || ('\u{7f}'..='\u{9f}').contains(&c);
    if !s.chars().any(is_control) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if is_control(c) {
            let _ = write!(out, "\\x{:02x}", c as u32);
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Percent-encode one path segment for a URI (RFC 3986 unreserved characters are kept).
pub fn uri_encode_segment(segment: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comment_stripping_respects_quotes() {
        assert_eq!(strip_shell_comment("telnetd # start"), "telnetd ");
        assert_eq!(strip_shell_comment("# all comment"), "");
        assert_eq!(strip_shell_comment("echo 'a # b'"), "echo 'a # b'");
        assert_eq!(strip_shell_comment("x=a#b"), "x=a#b");
    }

    #[test]
    fn version_comparison() {
        assert!(version_lt("1.0.2k", "1.1.1"));
        assert!(version_lt("7.4p1", "9.0"));
        assert!(!version_lt("2022.83", "2022.83"));
        assert!(version_lt("2019.78", "2022.83"));
        assert!(!version_lt("3.5.1", "3.5.0"));
        assert_eq!(version_key("1.36.1"), vec![1, 36, 1]);
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[0u8; 100]), 0.0);
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn extension_and_name() {
        assert_eq!(extension("/a/model.TFLite").as_deref(), Some("tflite"));
        assert_eq!(extension("/a/.profile"), None);
        assert_eq!(file_name("/etc/shadow"), "shadow");
    }

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(escape_control("plain / path é"), "plain / path é");
        assert_eq!(
            escape_control("a\x1b[2J\nb\tc\x7f\u{9b}d\0"),
            "a\\x1b[2J\\x0ab\\x09c\\x7f\\x9bd\\x00"
        );
    }

    #[test]
    fn uri_segments_are_percent_encoded() {
        assert_eq!(uri_encode_segment("lib-1.0_x~"), "lib-1.0_x~");
        assert_eq!(
            uri_encode_segment("a b#c?%2e\né"),
            "a%20b%23c%3F%252e%0A%C3%A9"
        );
    }
}
