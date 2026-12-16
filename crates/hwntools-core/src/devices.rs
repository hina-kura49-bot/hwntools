//! The pure parts of the device helpers: U-Boot, Linux shell, OpenOCD, flashrom, autobaud and
//! the interactive console. The helpers themselves stay in Python because they drive a tube
//! (which may be a simulator written in Python); everything here works on text they already
//! hold.

use std::fmt::Write as _;

use memchr::memmem;

use crate::util::{is_printable, py_bytes_isspace, py_bytes_strip, py_isspace, py_split, py_strip};

// ---------------------------------------------------------------------- U-Boot

/// Remove the echoed command line from the output of a U-Boot command and drop every CR.
pub fn uboot_strip_echo(data: &[u8], cmd: &[u8]) -> Vec<u8> {
    let data: Vec<u8> = data.iter().copied().filter(|&b| b != b'\r').collect();
    match memchr::memchr(b'\n', &data) {
        Some(i) => {
            if py_bytes_strip(&data[..i]) == py_bytes_strip(cmd) {
                data[i + 1..].to_vec()
            } else {
                data
            }
        }
        None => Vec::new(),
    }
}

/// Whether `data` holds an autoboot banner ("Hit any key", "autoboot in", ...), ignoring
/// ASCII case.
pub fn uboot_autoboot_banner(data: &[u8]) -> bool {
    let lower = data.to_ascii_lowercase();
    [
        &b"hit any key"[..],
        b"press any key",
        b"autoboot in",
        b"stop autoboot",
    ]
    .iter()
    .any(|k| memmem::find(&lower, k).is_some())
}

/// `bootargs` with the words of `extra` appended (each once). With `replace_init` and an
/// `init=` in `extra`, the existing `init=` words are dropped first.
pub fn uboot_merge_bootargs(current: &str, extra: &str, replace_init: bool) -> String {
    let mut args: Vec<&str> = py_split(current).collect();
    let new_args: Vec<&str> = py_split(extra).collect();
    if replace_init && new_args.iter().any(|a| a.starts_with("init=")) {
        args.retain(|a| !a.starts_with("init="));
    }
    for a in new_args {
        if !args.contains(&a) {
            args.push(a);
        }
    }
    args.join(" ")
}

/// Why [`uboot_setenv_command`] refused its arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetenvError {
    /// The name is not `[A-Za-z0-9_.-]+`.
    BadName,
    /// The value has a line break.
    MultiLine,
}

/// The U-Boot command that sets (or with `None` deletes) `name`; quoted so that `;` in a
/// value is stored instead of run.
pub fn uboot_setenv_command(name: &str, value: Option<&str>) -> Result<String, SetenvError> {
    let valid = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if !valid {
        return Err(SetenvError::BadName);
    }
    let Some(value) = value else {
        return Ok(format!("setenv {name}"));
    };
    if value.contains(['\n', '\r']) {
        return Err(SetenvError::MultiLine);
    }
    Ok(if value.contains('\'') {
        format!("setenv {name} \"{value}\"")
    } else {
        format!("setenv {name} '{value}'")
    })
}

// ---------------------------------------------------------------------- Linux shell

/// What the end of console output looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellState {
    Root,
    User,
    Login,
    Password,
    Unknown,
}

impl ShellState {
    pub fn as_str(self) -> &'static str {
        match self {
            ShellState::Root => "root",
            ShellState::User => "user",
            ShellState::Login => "login",
            ShellState::Password => "password",
            ShellState::Unknown => "unknown",
        }
    }
}

/// Remove ANSI CSI sequences (`ESC [ [0-9;?]* letter`).
fn strip_ansi(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == 0x1b && data.get(i + 1) == Some(&b'[') {
            let mut j = i + 2;
            while j < data.len() && (data[j].is_ascii_digit() || matches!(data[j], b';' | b'?')) {
                j += 1;
            }
            if j < data.len() && data[j].is_ascii_alphabetic() {
                i = j + 1;
                continue;
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

fn trim_end_space(b: &[u8]) -> &[u8] {
    let end = b
        .iter()
        .rposition(|&c| !py_bytes_isspace(c))
        .map_or(0, |i| i + 1);
    &b[..end]
}

/// `(?i)(?:word1|word2...)\s*:\s*$` on one line.
fn ends_with_field(line: &[u8], words: &[&[u8]]) -> bool {
    let Some(rest) = trim_end_space(line).strip_suffix(b":") else {
        return false;
    };
    let rest = trim_end_space(rest);
    words
        .iter()
        .any(|w| rest.len() >= w.len() && rest[rest.len() - w.len()..].eq_ignore_ascii_case(w))
}

/// `[chars]\s?$` on one line.
fn ends_with_sigil(line: &[u8], chars: &[u8]) -> bool {
    match line {
        [.., c] if chars.contains(c) => true,
        [.., c, s] if chars.contains(c) && py_bytes_isspace(*s) => true,
        _ => false,
    }
}

/// Classify the last line of console output as a prompt.
pub fn shell_classify(output: &[u8]) -> ShellState {
    let mut text = strip_ansi(output);
    text.retain(|&b| b != b'\r');
    let end = text.iter().rposition(|&b| b != b'\n').map_or(0, |i| i + 1);
    let tail = &text[..end];
    let last = match memchr::memrchr(b'\n', tail) {
        Some(i) => &tail[i + 1..],
        None => tail,
    };
    if ends_with_field(last, &[b"password"]) {
        ShellState::Password
    } else if ends_with_field(last, &[b"login", b"username"]) {
        ShellState::Login
    } else if ends_with_sigil(last, b"#") {
        ShellState::Root
    } else if ends_with_sigil(last, b"$>%") {
        ShellState::User
    } else {
        ShellState::Unknown
    }
}

/// The command line that runs `cmd` between two markers made from `tag`, and the markers.
///
/// The markers are split with `''` so that the echoed command line never contains them; the
/// end marker is followed by the exit status.
pub fn shell_marker_command(tag: &str, cmd: &str) -> (String, String, String) {
    let start = format!("HWN{tag}S");
    let end = format!("HWN{tag}E");
    let (a, b) = start.split_at(4.min(start.len()));
    let (c, d) = end.split_at(4.min(end.len()));
    let line = format!("echo {a}''{b}; {cmd}; echo \"{c}\"''\"{d}$?\"");
    (line, start, end)
}

/// The output of a framed command: what follows the last start marker in `blob` (everything
/// before the end marker), without CRs and without the line break after the marker. `None`
/// when the start marker is missing.
pub fn shell_marked_output(blob: &[u8], start: &[u8]) -> Option<Vec<u8>> {
    let idx = memmem::rfind(blob, start)?;
    let mut body: Vec<u8> = blob[idx + start.len()..]
        .iter()
        .copied()
        .filter(|&b| b != b'\r')
        .collect();
    if body.first() == Some(&b'\n') {
        body.remove(0);
    }
    Some(body)
}

/// `data` as `printf` octal escapes (`\101\102`).
pub fn shell_printf_escape(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 4);
    for b in data {
        let _ = write!(out, "\\{b:03o}");
    }
    out
}

// ---------------------------------------------------------------------- OpenOCD

/// Quote one argument for OpenOCD's Tcl: plain words stay as they are, the rest goes in
/// braces with `\`, `{` and `}` escaped.
pub fn tcl_quote(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:-+".contains(&b));
    if plain {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('{');
    for c in arg.chars() {
        if matches!(c, '\\' | '{' | '}') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('}');
    out
}

/// `command` wrapped in `catch`, so that a failure comes back as `"<code> <message>"`.
pub fn openocd_catch_command(command: &str) -> String {
    format!("set _hwn_rc [catch {{{command}}} _hwn_res]; set _hwn_o \"$_hwn_rc $_hwn_res\"")
}

/// The reply to [`openocd_catch_command`]: the result, or the stripped error message.
pub fn openocd_catch_reply(reply: &str) -> Result<&str, &str> {
    let (code, result) = reply.split_once(' ').unwrap_or((reply, ""));
    if py_strip(code) == "0" {
        Ok(result)
    } else {
        Err(py_strip(result))
    }
}

/// The hex digits of the first `0x...` number after the last `:` of a `reg` reply.
pub fn openocd_reg_value(out: &str) -> Option<&str> {
    let part = out.rsplit(':').next().unwrap_or(out);
    let b = part.as_bytes();
    let mut from = 0;
    while let Some(i) = memmem::find(&b[from..], b"0x") {
        let s = from + i + 2;
        let n = b[s..].iter().take_while(|c| c.is_ascii_hexdigit()).count();
        if n > 0 {
            return Some(&part[s..s + n]);
        }
        from = s - 1;
    }
    None
}

/// Why a number in an OpenOCD reply was refused (the Python exception it maps to).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NumberError {
    /// Not an integer literal (`ValueError`).
    Invalid(String),
    /// Negative (`OverflowError`).
    Negative,
    /// Does not fit in the access width (`OverflowError`).
    TooBig,
    /// `mem2array` left out this index (`KeyError`).
    Missing(usize),
}

/// The digits of `s` in `radix` with Python's underscore rule: single underscores between
/// digits, and with `after_prefix` also one before the first digit (`0x_ff`). `None` if
/// malformed.
fn py_digits(s: &str, radix: u32, after_prefix: bool) -> Option<Vec<u32>> {
    let mut out = Vec::with_capacity(s.len());
    let mut after_us = false;
    for (i, c) in s.chars().enumerate() {
        if c == '_' {
            if after_us || (i == 0 && !after_prefix) {
                return None;
            }
            after_us = true;
            continue;
        }
        out.push(c.to_digit(radix)?);
        after_us = false;
    }
    if out.is_empty() || after_us {
        return None;
    }
    Some(out)
}

/// The value of `digits` if it fits in `bytes` bytes.
fn fit(digits: &[u32], radix: u32, bytes: usize) -> Result<u64, NumberError> {
    let mut v: u128 = 0;
    for &d in digits {
        v = v * u128::from(radix) + u128::from(d);
        if v > u128::from(u64::MAX) {
            return Err(NumberError::TooBig);
        }
    }
    if bytes < 8 && v >> (8 * bytes) != 0 {
        return Err(NumberError::TooBig);
    }
    Ok(v as u64)
}

/// Python's `int(word, 0)` for ASCII literals: `(negative, radix, digits)`.
fn py_int0(word: &str) -> Result<(bool, u32, Vec<u32>), NumberError> {
    let invalid = || NumberError::Invalid(word.to_owned());
    let (neg, body) = match word.as_bytes().first() {
        Some(b'-') => (true, &word[1..]),
        Some(b'+') => (false, &word[1..]),
        _ => (false, word),
    };
    let lower = body.get(..2).map(str::to_ascii_lowercase);
    let (radix, digits) = match lower.as_deref() {
        Some("0x") => (16, py_digits(&body[2..], 16, true)),
        Some("0o") => (8, py_digits(&body[2..], 8, true)),
        Some("0b") => (2, py_digits(&body[2..], 2, true)),
        _ => {
            let d = py_digits(body, 10, false);
            // Base 0 refuses leading zeros in a non-zero decimal ("010").
            if let Some(d) = &d {
                if d.len() > 1 && d[0] == 0 && d.iter().any(|&x| x != 0) {
                    return Err(invalid());
                }
            }
            (10, d)
        }
    };
    Ok((neg, radix, digits.ok_or_else(invalid)?))
}

/// The bytes of a `read_memory` reply: whitespace-separated integers of `step` bytes each,
/// little-endian. Like the Python code it replaces, every word is parsed before any is
/// converted, so a malformed word wins over a value that does not fit.
pub fn openocd_read_memory(out: &str, step: usize) -> Result<Vec<u8>, NumberError> {
    let words = py_split(out).map(py_int0).collect::<Result<Vec<_>, _>>()?;
    let mut data = Vec::with_capacity(words.len() * step);
    for (neg, radix, digits) in words {
        if neg && digits.iter().any(|&d| d != 0) {
            return Err(NumberError::Negative);
        }
        let v = fit(&digits, radix, step)?;
        data.extend_from_slice(&v.to_le_bytes()[..step]);
    }
    Ok(data)
}

/// The bytes of a `mem2array` reply (`{index value}` pairs) for indices `0..count`.
pub fn openocd_mem2array(out: &str, step: usize, count: usize) -> Result<Vec<u8>, NumberError> {
    let b = out.as_bytes();
    let digits_at = |i: usize| b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
    let mut vals: Vec<Option<(usize, usize)>> = vec![None; count];
    let mut i = 0;
    while i < b.len() {
        // `\{?(\d+) (\d+)\}?`
        let s = if b[i] == b'{' { i + 1 } else { i };
        let n1 = digits_at(s);
        if n1 == 0 {
            i += 1;
            continue;
        }
        let sp = s + n1;
        let n2 = if b.get(sp) == Some(&b' ') {
            digits_at(sp + 1)
        } else {
            0
        };
        if n2 == 0 {
            // No match can start anywhere inside this run of digits either.
            i = sp;
            continue;
        }
        let end = sp + 1 + n2;
        let index = &out[s..sp];
        let idx = index.trim_start_matches('0');
        if idx.len() <= 19 {
            let k: u64 = if idx.is_empty() {
                0
            } else {
                idx.parse().unwrap_or(u64::MAX)
            };
            if let Ok(k) = usize::try_from(k) {
                if k < count {
                    vals[k] = Some((sp + 1, end));
                }
            }
        }
        i = if b.get(end) == Some(&b'}') {
            end + 1
        } else {
            end
        };
    }
    let mut data = Vec::with_capacity(count * step);
    for (k, v) in vals.iter().enumerate() {
        let (s, e) = v.ok_or(NumberError::Missing(k))?;
        let digits: Vec<u32> = b[s..e].iter().map(|c| u32::from(c - b'0')).collect();
        let v = fit(&digits, 10, step)?;
        data.extend_from_slice(&v.to_le_bytes()[..step]);
    }
    Ok(data)
}

/// `format(v, "#x")` as Python does it.
fn py_hex_prefixed(v: i128) -> String {
    if v < 0 {
        format!("-{:#x}", v.unsigned_abs())
    } else {
        format!("{v:#x}")
    }
}

/// The `write_memory` commands that store `data` at `address` with `width`-bit accesses, 256
/// values per command. `None` for a bad width or a length that is not a multiple of it.
pub fn openocd_write_memory(address: i128, data: &[u8], width: u32) -> Option<Vec<String>> {
    if !matches!(width, 8 | 16 | 32 | 64) {
        return None;
    }
    let step = (width / 8) as usize;
    if !data.len().is_multiple_of(step) {
        return None;
    }
    let values: Vec<u64> = data
        .chunks(step)
        .map(|c| {
            let mut v = [0u8; 8];
            v[..step].copy_from_slice(c);
            u64::from_le_bytes(v)
        })
        .collect();
    let mut cmds = Vec::with_capacity(values.len().div_ceil(256));
    for (n, part) in values.chunks(256).enumerate() {
        let addr = address.saturating_add((n * 256 * step) as i128);
        let mut cmd = format!("write_memory {} {width} {{", py_hex_prefixed(addr));
        for (i, v) in part.iter().enumerate() {
            if i > 0 {
                cmd.push(' ');
            }
            let _ = write!(cmd, "{v:#x}");
        }
        cmd.push('}');
        cmds.push(cmd);
    }
    Some(cmds)
}

// ---------------------------------------------------------------------- flashrom

/// One `Found <vendor> flash chip "<name>" (<size> kB, <bus>)` line: vendor (stripped),
/// name, size in kB as written (ASCII digits), bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundChip<'a> {
    pub vendor: &'a str,
    pub name: &'a str,
    pub size_kb: &'a str,
    pub bus: &'a str,
}

/// Python's `\w` for a vendor name: ASCII letters, digits and `_`, and other alphanumeric
/// characters.
fn vendor_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || py_isspace(c) || "/().-".contains(c)
}

fn found_at(text: &str, at: usize) -> Option<(FoundChip<'_>, usize)> {
    const MID: &str = " flash chip \"";
    let v0 = at + "Found ".len();
    let q = v0 + text[v0..].find('"')?;
    let v1 = q.checked_sub(MID.len() - 1)?;
    if v1 <= v0 || !text.is_char_boundary(v1) || &text[v1..=q] != MID {
        return None;
    }
    let vendor = &text[v0..v1];
    if !vendor.chars().all(vendor_char) {
        return None;
    }
    let n0 = q + 1;
    let n1 = n0 + text[n0..].find('"')?;
    if n1 == n0 {
        return None;
    }
    let rest = text[n1 + 1..].strip_prefix(" (")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let after = rest[digits..].strip_prefix(" kB, ")?;
    let b1 = after.find(')')?;
    if b1 == 0 {
        return None;
    }
    let end = text.len() - after.len() + b1 + 1;
    Some((
        FoundChip {
            vendor: py_strip(vendor),
            name: &text[n0..n1],
            size_kb: &rest[..digits],
            bus: &after[..b1],
        },
        end,
    ))
}

/// Every chip that flashrom reports as found.
pub fn flashrom_chips(text: &str) -> Vec<FoundChip<'_>> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find("Found ") {
        let at = from + i;
        match found_at(text, at) {
            Some((chip, end)) => {
                out.push(chip);
                from = end;
            }
            None => from = at + 1,
        }
    }
    out
}

// ---------------------------------------------------------------------- autobaud

const KEYWORDS: [&[u8]; 14] = [
    b"U-Boot",
    b"Linux",
    b"login",
    b"BusyBox",
    b"kernel",
    b"boot",
    b"root",
    b"Starting",
    b"Hit any key",
    b"DRAM",
    b"CPU",
    b"=>",
    b"#",
    b"version",
];

/// Python's `round(x, 4)` (correctly rounded, ties to even on the exact binary value).
fn py_round4(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    format!("{x:.4}").parse().unwrap_or(x)
}

/// How much `data` looks like a text console (0.0 .. about 1.2): printable and letter
/// ratios, a bonus for real lines and for typical boot-log words, damped for short samples.
pub fn score_output(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let len = data.len() as f64;
    let printable = data.iter().filter(|&&b| is_printable(b)).count();
    let ratio = printable as f64 / len;
    let letters = data
        .iter()
        .filter(|&&b| b.is_ascii_alphabetic() || b == b' ')
        .count();
    let letter_ratio = letters as f64 / len;
    let lines = memchr::memchr_iter(b'\n', data).count();
    let line_bonus = if lines > 0 && len / (lines as f64) < 200.0 {
        0.05
    } else {
        0.0
    };
    let kw = KEYWORDS
        .iter()
        .filter(|k| memmem::find(data, k).is_some())
        .count();
    let kw_bonus = f64::min(0.15, 0.03 * kw as f64);
    let weight = f64::min(1.0, len / 32.0);
    py_round4((0.6 * ratio + 0.4 * letter_ratio) * weight + line_bonus + kw_bonus)
}

/// Whether `data` is unambiguously clean console text: at least `min_bytes` bytes, at least
/// `min_printable` of them printable, a line break and at least three letters.
pub fn looks_like_console(data: &[u8], min_bytes: usize, min_printable: f64) -> bool {
    if data.len() < min_bytes || data.is_empty() {
        return false;
    }
    let printable = data.iter().filter(|&&b| is_printable(b)).count();
    if (printable as f64 / data.len() as f64) < min_printable {
        return false;
    }
    if !data.iter().any(|&b| b == b'\n' || b == b'\r') {
        return false;
    }
    data.iter().filter(|b| b.is_ascii_alphabetic()).count() >= 3
}

// ---------------------------------------------------------------------- console

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Received bytes as the console's hex view (`"41 42 "`, a line break after 16 bytes);
/// `col` is the column the previous call ended on. Returns the text and the new column.
pub fn console_hex_view(data: &[u8], mut col: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(data.len() * 3 + data.len() / 16 * 2);
    for b in data {
        out.extend_from_slice(&[HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)], b' ']);
        col += 1;
        if col == 16 {
            out.extend_from_slice(b"\r\n");
            col = 0;
        }
    }
    (out, col)
}

/// `data` for the session log with `[stamp] ` at the start of every line; `bol` says whether
/// the previous call ended a line. Lines end like Python's `bytes.splitlines()` (LF, CR, or
/// CRLF), but only an LF counts as ending one for the next call, as before.
pub fn console_timestamp_lines(data: &[u8], stamp: &[u8], mut bol: bool) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(data.len() + 32);
    let mut rest = data;
    while !rest.is_empty() {
        let cut = match rest.iter().position(|&b| b == b'\n' || b == b'\r') {
            Some(i) if rest[i] == b'\r' && rest.get(i + 1) == Some(&b'\n') => i + 2,
            Some(i) => i + 1,
            None => rest.len(),
        };
        let (line, tail) = rest.split_at(cut);
        if bol {
            out.push(b'[');
            out.extend_from_slice(stamp);
            out.extend_from_slice(b"] ");
        }
        out.extend_from_slice(line);
        bol = line.ends_with(b"\n");
        rest = tail;
    }
    (out, bol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uboot_helpers() {
        assert_eq!(
            uboot_strip_echo(b"printenv\r\nfoo=1\r\n", b"printenv"),
            b"foo=1\n"
        );
        assert_eq!(
            uboot_strip_echo(b"other\r\nfoo\r\n", b"printenv"),
            b"other\nfoo\n"
        );
        assert_eq!(uboot_strip_echo(b"no newline", b"x"), b"");
        assert_eq!(uboot_strip_echo(b" x\x0b\nrest", b"x "), b"rest");
        assert!(uboot_autoboot_banner(b"...HIT ANY KEY to stop"));
        assert!(!uboot_autoboot_banner(b"hit no key"));
        assert_eq!(
            uboot_merge_bootargs("console=ttyS0 init=/sbin/init", "init=/bin/sh quiet", true),
            "console=ttyS0 init=/bin/sh quiet"
        );
        assert_eq!(
            uboot_merge_bootargs("a init=/x", "init=/y a", false),
            "a init=/x init=/y"
        );
        assert_eq!(
            uboot_setenv_command("x", Some("a;b")).unwrap(),
            "setenv x 'a;b'"
        );
        assert_eq!(
            uboot_setenv_command("x", Some("it's")).unwrap(),
            "setenv x \"it's\""
        );
        assert_eq!(uboot_setenv_command("x", None).unwrap(), "setenv x");
        assert_eq!(uboot_setenv_command("a b", None), Err(SetenvError::BadName));
        assert_eq!(uboot_setenv_command("", None), Err(SetenvError::BadName));
        assert_eq!(
            uboot_setenv_command("x", Some("a\nb")),
            Err(SetenvError::MultiLine)
        );
    }

    #[test]
    fn shell_helpers() {
        assert_eq!(shell_classify(b"Password: "), ShellState::Password);
        assert_eq!(shell_classify(b"router login: "), ShellState::Login);
        assert_eq!(
            shell_classify(b"\x1b[1;32mroot@x:~# \x1b[0m"),
            ShellState::Root
        );
        assert_eq!(shell_classify(b"$ \r\n\r\n"), ShellState::User);
        assert_eq!(shell_classify(b"booting..."), ShellState::Unknown);
        let (line, s, e) = shell_marker_command("abcd1234", "id");
        assert_eq!(
            line,
            "echo HWNa''bcd1234S; id; echo \"HWNa\"''\"bcd1234E$?\""
        );
        assert_eq!((s.as_str(), e.as_str()), ("HWNabcd1234S", "HWNabcd1234E"));
        assert_eq!(
            shell_marked_output(b"echo..\r\nMS\r\nout\r\n", b"MS").unwrap(),
            b"out\n"
        );
        assert_eq!(shell_marked_output(b"none", b"MS"), None);
        assert_eq!(shell_printf_escape(b"A\n\xff"), "\\101\\012\\377");
    }

    #[test]
    fn openocd_helpers() {
        assert_eq!(tcl_quote("/tmp/x.bin"), "/tmp/x.bin");
        assert_eq!(tcl_quote("a b{c}"), "{a b\\{c\\}}");
        assert_eq!(tcl_quote(""), "{}");
        assert_eq!(openocd_catch_reply("0 ok"), Ok("ok"));
        assert_eq!(openocd_catch_reply("1 bad thing "), Err("bad thing"));
        assert_eq!(openocd_reg_value("pc (/32): 0x08000abc"), Some("08000abc"));
        assert_eq!(openocd_reg_value("nothing"), None);
        assert_eq!(
            openocd_read_memory("0x01 2 0o3 0b100", 1).unwrap(),
            [1, 2, 3, 4]
        );
        assert_eq!(openocd_read_memory("0x1234", 2).unwrap(), [0x34, 0x12]);
        assert_eq!(openocd_read_memory("0x100", 1), Err(NumberError::TooBig));
        assert_eq!(openocd_read_memory("-1", 1), Err(NumberError::Negative));
        assert_eq!(
            openocd_read_memory("010", 1),
            Err(NumberError::Invalid("010".into()))
        );
        assert_eq!(openocd_read_memory("0_0 1_0 0x_f", 1).unwrap(), [0, 10, 15]);
        assert_eq!(openocd_mem2array("{0 65} {1 66}", 1, 2).unwrap(), b"AB");
        assert_eq!(openocd_mem2array("1 66 0 65", 1, 2).unwrap(), b"AB");
        assert_eq!(
            openocd_mem2array("{0 65}", 1, 2),
            Err(NumberError::Missing(1))
        );
        assert_eq!(openocd_mem2array("{0 256}", 1, 1), Err(NumberError::TooBig));
        assert_eq!(
            openocd_write_memory(0x10, &[1, 0, 2, 0], 16).unwrap(),
            ["write_memory 0x10 16 {0x1 0x2}"]
        );
        assert_eq!(openocd_write_memory(0, &[1], 16), None);
        assert_eq!(openocd_write_memory(0, &[0; 600], 8).unwrap().len(), 3);
    }

    #[test]
    fn flashrom_found_lines() {
        let out = "Found Winbond flash chip \"W25Q128.V\" (16384 kB, SPI) on ch341a_spi.\n\
                   Found GigaDevice flash chip \"GD25Q64\" (8192 kB, SPI).\n";
        let chips = flashrom_chips(out);
        assert_eq!(chips.len(), 2);
        assert_eq!(chips[0].vendor, "Winbond");
        assert_eq!(chips[0].name, "W25Q128.V");
        assert_eq!(chips[0].size_kb, "16384");
        assert_eq!(chips[1].bus, "SPI");
        assert!(flashrom_chips("Found x\" flash chip \"y\" (1 kB, SPI)").is_empty());
    }

    #[test]
    fn autobaud_scores() {
        assert_eq!(score_output(b""), 0.0);
        assert!(score_output(b"U-Boot 2020.04\r\nHit any key to stop autoboot\r\n") > 0.9);
        assert!(looks_like_console(
            b"U-Boot 2020.04-00123 (Jan 01 2020)\r\n=> ",
            12,
            0.97
        ));
        assert!(!looks_like_console(b"=> ", 12, 0.97));
        assert_eq!(py_round4(0.03125), 0.0312);
        assert_eq!(py_round4(0.21875), 0.2188);
    }

    #[test]
    fn console_rendering() {
        let (hex, col) = console_hex_view(&[0x41; 17], 0);
        assert_eq!(col, 1);
        assert!(hex.starts_with(b"41 41 "));
        assert_eq!(&hex[48..50], b"\r\n");
        let (log, bol) = console_timestamp_lines(b"a\r\nb", b"T", true);
        assert_eq!(log, b"[T] a\r\n[T] b");
        assert!(!bol);
        let (log, bol) = console_timestamp_lines(b"c\n", b"T", false);
        assert_eq!(log, b"c\n");
        assert!(bol);
    }
}
