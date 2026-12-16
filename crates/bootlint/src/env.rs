//! U-Boot environment parsing (text and binary) and checks.

use crate::cmdline;
use crate::finding::{Finding, Severity};
use anyhow::{Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

/// Common environment sizes (CONFIG_ENV_SIZE) tried during auto-detection.
pub const COMMON_SIZES: &[usize] = &[
    0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000,
];

/// A parsed environment: ordered variables plus provenance details.
#[derive(Debug, Clone, Default)]
pub struct Env {
    pub vars: BTreeMap<String, String>,
    /// Human-readable notes about how the environment was decoded.
    pub notes: Vec<String>,
    /// Findings produced while decoding (CRC problems etc).
    pub decode_findings: Vec<Finding>,
}

impl Env {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.vars.get(k).map(|s| s.as_str())
    }
}

/// Parse `fw_printenv` output, uEnv.txt or `setenv` style scripts.
pub fn parse_text(text: &str) -> Env {
    let mut env = Env::default();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let set = trimmed
            .strip_prefix("setenv ")
            .or_else(|| trimmed.strip_prefix("env set "));
        if let Some(rest) = set {
            let rest = rest.trim_start();
            let (k, v) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            env.vars
                .insert(k.to_string(), unquote(v.trim()).to_string());
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && is_var_name(k)
        {
            env.vars.insert(k.to_string(), v.to_string());
        }
    }
    env.notes
        .push(format!("text environment, {} variables", env.vars.len()));
    env
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(s)
}

fn is_var_name(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 128
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-:/#@+".contains(&b))
}

/// Returns true if text looks like an environment dump (`name=value` lines).
pub fn looks_like_text_env(text: &str) -> bool {
    let mut good = 0;
    let mut bad = 0;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.starts_with('#') {
            continue;
        }
        let is_kv = line.split_once('=').is_some_and(|(k, _)| is_var_name(k));
        if is_kv || line.starts_with("setenv ") {
            good += 1;
        } else {
            bad += 1;
        }
    }
    good > 0 && good >= bad * 2
}

/// Decode the `name=value\0...\0\0` payload of a binary environment.
fn parse_entries(data: &[u8]) -> Option<BTreeMap<String, String>> {
    let mut vars = BTreeMap::new();
    let mut i = 0;
    while i < data.len() {
        let end = data[i..].iter().position(|b| *b == 0).map(|p| i + p)?;
        if end == i {
            break; // double NUL terminates the list
        }
        let entry = &data[i..end];
        let s = std::str::from_utf8(entry).ok()?;
        let (k, v) = s.split_once('=')?;
        if !is_var_name(k) {
            return None;
        }
        vars.insert(k.to_string(), v.to_string());
        i = end + 1;
    }
    if vars.is_empty() { None } else { Some(vars) }
}

#[derive(Debug, Clone)]
struct Copy {
    vars: BTreeMap<String, String>,
    flag: Option<u8>,
    big_endian: bool,
}

fn try_copy(data: &[u8], size: usize, redundant: bool) -> Option<Copy> {
    let block = data.get(..size)?;
    let hdr = if redundant { 5 } else { 4 };
    if block.len() <= hdr {
        return None;
    }
    let stored: [u8; 4] = block[..4].try_into().ok()?;
    let crc = crc32fast::hash(&block[hdr..]);
    let big_endian = if u32::from_le_bytes(stored) == crc {
        false
    } else if u32::from_be_bytes(stored) == crc {
        true
    } else {
        return None;
    };
    let vars = parse_entries(&block[hdr..])?;
    Some(Copy {
        vars,
        flag: redundant.then(|| block[4]),
        big_endian,
    })
}

/// Options for binary environment decoding.
#[derive(Debug, Clone, Copy, Default)]
pub struct BinOptions {
    /// Force a specific CONFIG_ENV_SIZE.
    pub size: Option<usize>,
    /// Byte offset of the environment inside the file.
    pub offset: usize,
}

/// Returns true if `newer` flag wins over `older` (U-Boot redundant env rules).
fn flag_newer(a: u8, b: u8) -> bool {
    match (a, b) {
        (0, 0xff) => true,
        (0xff, 0) => false,
        _ => a > b,
    }
}

/// Decode a binary environment blob, auto-detecting size and layout.
pub fn parse_binary(data: &[u8], opts: BinOptions) -> Result<Env> {
    let Some(data) = data.get(opts.offset..) else {
        bail!("offset {:#x} is beyond the end of the file", opts.offset);
    };
    let mut sizes: Vec<usize> = match opts.size {
        Some(s) => vec![s],
        None => {
            let mut v = vec![data.len()];
            if data.len().is_multiple_of(2) {
                v.push(data.len() / 2);
            }
            v.extend(COMMON_SIZES.iter().copied().filter(|s| *s <= data.len()));
            v
        }
    };
    sizes.dedup();

    for &size in &sizes {
        for redundant in [false, true] {
            let Some(first) = try_copy(data, size, redundant) else {
                continue;
            };
            let mut env = Env::default();
            let endian = if first.big_endian { "big" } else { "little" };
            env.notes.push(format!(
                "binary environment: size {size:#x}, {} header, {endian}-endian CRC32 OK",
                if redundant {
                    "redundant (CRC + flag)"
                } else {
                    "single (CRC)"
                }
            ));
            let mut active = first.clone();
            if let Some(second) = data.get(size..).and_then(|d| try_copy(d, size, redundant)) {
                env.notes
                    .push(format!("second environment copy found at offset {size:#x}"));
                if let (Some(a), Some(b)) = (first.flag, second.flag) {
                    env.notes
                        .push(format!("flags: copy0={a:#04x} copy1={b:#04x}"));
                    if flag_newer(b, a) {
                        active = second.clone();
                        env.notes.push("copy1 is active".to_string());
                    } else {
                        env.notes.push("copy0 is active".to_string());
                    }
                }
                if first.vars != second.vars {
                    let changed: Vec<&String> = first
                        .vars
                        .keys()
                        .chain(second.vars.keys())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .filter(|k| first.vars.get(*k) != second.vars.get(*k))
                        .collect();
                    env.decode_findings.push(
                        Finding::new(
                            "BL-ENV-012",
                            "environment",
                            format!("{} variables differ between copies.", changed.len()),
                        )
                        .evidence(
                            changed
                                .iter()
                                .map(|s| s.as_str())
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                    );
                }
            } else if let Some(flag) = first.flag {
                env.notes.push(format!("flag byte {flag:#04x}"));
            }
            env.vars = active.vars;
            return Ok(env);
        }
    }

    // No CRC match: fall back to a heuristic decode so the content can still be audited.
    for hdr in [4usize, 5] {
        if let Some(vars) = data.get(hdr..).and_then(parse_entries)
            && vars.len() >= 2
        {
            let mut env = Env::default();
            env.notes.push(format!(
                "binary environment with invalid CRC (decoded heuristically, {hdr}-byte header)"
            ));
            env.decode_findings.push(Finding::new(
                "BL-ENV-010",
                "environment",
                "No tried size produced a matching CRC32. U-Boot would reject this copy; results reflect the stored (inactive) content.",
            ));
            env.vars = vars;
            return Ok(env);
        }
    }
    bail!(
        "not a recognizable U-Boot environment (no CRC match for sizes tried; use --env-size/--env-offset)"
    )
}

/// Longest result of expanding one value.
pub const MAX_EXPANDED_LEN: usize = 64 * 1024;
/// Variable substitutions performed while expanding one value.
pub const MAX_EXPANSION_STEPS: usize = 4096;
/// Bytes produced by expansion for one whole environment.
pub const MAX_EXPANDED_TOTAL: usize = 16 * 1024 * 1024;

/// Limits for expanding one value. Nested references multiply: eight levels that each
/// mention the next variable forty times would produce 40^8 copies without them.
struct Expansion {
    out: String,
    steps: usize,
    truncated: bool,
}

/// Longest variable name looked up by `${...}` (names in an environment are at most 128
/// bytes); bounds the search for the closing brace.
const MAX_REF_NAME: usize = 256;

impl Expansion {
    fn run(&mut self, s: &str, vars: &BTreeMap<String, String>, depth: usize) {
        if depth == 0 {
            self.push(s);
            return;
        }
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if self.truncated {
                return;
            }
            if b[i] == b'$' {
                let (name, next) = if b.get(i + 1) == Some(&b'{') {
                    let window = &b[i + 2..b.len().min(i + 2 + MAX_REF_NAME)];
                    match window.iter().position(|c| *c == b'}') {
                        // The name ends before an ASCII `}`, so the slice is valid UTF-8.
                        Some(end) => (s.get(i + 2..i + 2 + end).unwrap_or(""), i + 3 + end),
                        None => ("", i + 1),
                    }
                } else {
                    let end = b[i + 1..]
                        .iter()
                        .position(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
                        .map(|e| i + 1 + e)
                        .unwrap_or(b.len());
                    (&s[i + 1..end], end)
                };
                if let Some(v) = vars.get(name).filter(|_| !name.is_empty()) {
                    if self.steps == 0 {
                        self.truncated = true;
                        return;
                    }
                    self.steps -= 1;
                    self.run(v, vars, depth - 1);
                    i = next;
                    continue;
                }
                if !name.is_empty() {
                    self.push(&s[i..next]);
                    i = next;
                    continue;
                }
            }
            // Copy the literal run up to the next `$`, looking no further than what
            // still fits: the work per substitution stays bounded by the output limit.
            let room = MAX_EXPANDED_LEN.saturating_sub(self.out.len());
            let limit = b.len().min(i + 1 + room);
            match b[i + 1..limit].iter().position(|c| *c == b'$') {
                Some(e) => {
                    self.push(&s[i..i + 1 + e]);
                    i += 1 + e;
                }
                None => {
                    self.push_lossy(&b[i..limit]);
                    if limit < b.len() {
                        self.truncated = true;
                    }
                    return;
                }
            }
        }
    }

    fn push(&mut self, s: &str) {
        self.push_lossy(s.as_bytes());
    }

    /// Append as much as fits. `bytes` is UTF-8 that may end inside a character when the
    /// caller cut it at the size limit; an incomplete tail is dropped.
    fn push_lossy(&mut self, bytes: &[u8]) {
        let room = MAX_EXPANDED_LEN.saturating_sub(self.out.len());
        let take = &bytes[..bytes.len().min(room)];
        if take.len() < bytes.len() {
            self.truncated = true;
        }
        let valid = match std::str::from_utf8(take) {
            Ok(v) => v,
            Err(e) => std::str::from_utf8(&take[..e.valid_up_to()]).unwrap_or(""),
        };
        self.out.push_str(valid);
    }
}

/// Expand `${name}` and `$name` references using the environment. Returns the expanded
/// value and whether it was cut short by [`MAX_EXPANDED_LEN`] / [`MAX_EXPANSION_STEPS`].
pub fn expand_bounded(s: &str, vars: &BTreeMap<String, String>, depth: usize) -> (String, bool) {
    let mut e = Expansion {
        out: String::with_capacity(s.len().min(MAX_EXPANDED_LEN)),
        steps: MAX_EXPANSION_STEPS,
        truncated: false,
    };
    e.run(s, vars, depth);
    (e.out, e.truncated)
}

/// Expand `${name}` and `$name` references using the environment (bounded, see
/// [`expand_bounded`]).
pub fn expand(s: &str, vars: &BTreeMap<String, String>, depth: usize) -> String {
    expand_bounded(s, vars, depth).0
}

/// Split a hush script into simple commands (word lists).
pub fn commands(script: &str) -> Vec<Vec<String>> {
    let normalized = script
        .replace("&&", ";")
        .replace("||", ";")
        .replace(['\n', '\r'], ";");
    let mut out = Vec::new();
    for part in normalized.split(';') {
        let mut words: Vec<String> = part
            .split_whitespace()
            .map(|w| unquote(w).to_string())
            .collect();
        let keywords = words
            .iter()
            .take_while(|w| {
                matches!(
                    w.as_str(),
                    "if" | "then"
                        | "else"
                        | "elif"
                        | "do"
                        | "while"
                        | "until"
                        | "!"
                        | "fi"
                        | "done"
                )
            })
            .count();
        words.drain(..keywords);
        if words.first().is_some_and(|w| w == "for") || words.is_empty() {
            continue;
        }
        out.push(words);
    }
    out
}

/// Names referenced via `run` or `$var` from a value. Names ending in `*` are prefixes.
fn references(value: &str) -> Vec<String> {
    let mut refs = Vec::new();
    for cmd in commands(value) {
        if cmd[0] == "run" {
            for w in &cmd[1..] {
                match w.find('$') {
                    Some(0) => {}
                    Some(p) => refs.push(format!("{}*", &w[..p])),
                    None => refs.push(w.clone()),
                }
            }
        }
    }
    let b = value.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            let start = if b.get(i + 1) == Some(&b'{') {
                i + 2
            } else {
                i + 1
            };
            let end = value[start..]
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map(|e| start + e)
                .unwrap_or(value.len());
            if end > start {
                refs.push(value[start..end].to_string());
            }
            i = end.max(i + 1);
        } else {
            i += 1;
        }
    }
    refs
}

/// Variables reachable from the boot entry points (bootcmd, preboot, altbootcmd).
pub fn reachable(vars: &BTreeMap<String, String>) -> Option<BTreeSet<String>> {
    let roots = ["bootcmd", "preboot", "altbootcmd", "bootargs"];
    if !vars.contains_key("bootcmd") {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut work: Vec<String> = roots
        .iter()
        .filter(|r| vars.contains_key(**r))
        .map(|r| r.to_string())
        .collect();
    // Variables not queued yet. A name leaves this set when it is queued, so every
    // variable is queued once however often (or by however many prefixes) it is named.
    let mut pending: BTreeSet<&str> = vars.keys().map(String::as_str).collect();
    while let Some(name) = work.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        pending.remove(name.as_str());
        let Some(value) = vars.get(&name) else {
            continue;
        };
        for r in references(value) {
            if let Some(prefix) = r.strip_suffix('*') {
                let hits: Vec<&str> = pending
                    .range::<str, _>((Bound::Included(prefix), Bound::Unbounded))
                    .take_while(|k| k.starts_with(prefix))
                    .copied()
                    .collect();
                for k in hits {
                    pending.remove(k);
                    work.push(k.to_string());
                }
            } else if pending.remove(r.as_str()) {
                work.push(r);
            }
        }
    }
    Some(seen)
}

const STOP_KEYS: &[&str] = &[
    "bootstopkey",
    "bootstopkey2",
    "bootstopkeysha256",
    "bootdelaykey",
    "bootdelaykey2",
];

const NET_CMDS: &[&str] = &[
    "tftp", "tftpboot", "dhcp", "bootp", "pxe", "nfs", "wget", "rarpboot", "tftpput",
];
const RAW_BOOT_CMDS: &[&str] = &["bootz", "booti", "go", "bootelf", "bootvx", "bootu"];
const GADGET_CMDS: &[&str] = &["fastboot", "dfu", "ums", "rockusb", "thor"];
const SECURE_HINT_VARS: &[&str] = &[
    "secureboot",
    "secure_boot",
    "secure-boot",
    "sec_boot",
    "secboot",
    "hab_enabled",
    "verified_boot",
    "vboot",
    "authenticate",
    "auth_enabled",
    "avb_enable",
];

fn truthy(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "y" | "yes" | "true" | "on" | "enable" | "enabled" => Some(true),
        "0" | "n" | "no" | "false" | "off" | "disable" | "disabled" => Some(false),
        _ => None,
    }
}

/// Run all environment checks.
pub fn analyze(env: &Env) -> Vec<Finding> {
    analyze_with_notes(env).0
}

/// Run all environment checks. The second value lists what limited the analysis
/// (variable expansion that was cut short).
pub fn analyze_with_notes(env: &Env) -> (Vec<Finding>, Vec<String>) {
    let vars = &env.vars;
    let mut notes = Vec::new();
    let mut expanded_total = 0usize;
    let mut truncated: Vec<&str> = Vec::new();
    let mut unexpanded = 0usize;
    let mut out: Vec<Finding> = env.decode_findings.clone();
    let reach = reachable(vars);
    let is_reachable = |k: &str| reach.as_ref().is_none_or(|r| r.contains(k));
    let unreachable_note = "(variable is not referenced from bootcmd/preboot, severity lowered)";
    let full_env = vars.contains_key("bootcmd")
        && (vars.contains_key("bootdelay") || vars.contains_key("baudrate"));

    // --- autoboot / console interruption
    let stop_key = STOP_KEYS.iter().find(|k| vars.contains_key(**k));
    match vars.get("bootdelay").map(|v| v.trim()) {
        Some(v) => match v.parse::<i64>() {
            Ok(-1) => out.push(
                Finding::new(
                    "BL-ENV-002",
                    "bootdelay",
                    "Autoboot is disabled; the device stops at the U-Boot prompt.",
                )
                .evidence("bootdelay=-1"),
            ),
            Ok(d) if d >= 0 && stop_key.is_none() => {
                let (sev, msg) = if d == 0 {
                    (
                        Severity::Medium,
                        "bootdelay=0 still polls the console once for a keypress (spam a key during reset). Use bootdelay=-2 or a stop key.".to_string(),
                    )
                } else {
                    (
                        Severity::High,
                        format!("Any key on the UART within {d} s stops autoboot and opens the U-Boot shell."),
                    )
                };
                out.push(
                    Finding::new("BL-ENV-001", "bootdelay", msg)
                        .severity(sev)
                        .evidence(format!("bootdelay={v}")),
                );
            }
            _ => {}
        },
        None if full_env && stop_key.is_none() => out.push(
            Finding::new(
                "BL-ENV-001",
                "bootdelay",
                "bootdelay is not in the environment; the compile-time CONFIG_BOOTDELAY applies (commonly 1-3 s) and no stop key is set.",
            )
            .severity(Severity::Low),
        ),
        None => {}
    }

    // --- silent console
    if full_env && vars.get("silent").and_then(|v| truthy(v)) != Some(true) {
        out.push(
            Finding::new(
                "BL-ENV-003",
                "silent",
                "silent is not enabled (requires CONFIG_SILENT_CONSOLE).",
            )
            .evidence(match vars.get("silent") {
                Some(v) => format!("silent={v}"),
                None => "silent unset".to_string(),
            }),
        );
    }

    // --- environment access control
    if full_env && !vars.contains_key(".flags") {
        out.push(Finding::new(
            "BL-ENV-005",
            ".flags",
            "No .flags variable restricts which variables may be changed.",
        ));
    }

    // --- secure boot hints
    for (k, v) in vars {
        let lk = k.to_ascii_lowercase();
        if lk == "verify" {
            if truthy(v) == Some(false) {
                out.push(
                    Finding::new(
                        "BL-ENV-006",
                        k.as_str(),
                        "verify=n: bootm skips image checksum verification.",
                    )
                    .evidence(format!("{k}={v}")),
                );
            }
        } else if SECURE_HINT_VARS.contains(&lk.as_str()) {
            match truthy(v) {
                Some(false) => out.push(
                    Finding::new(
                        "BL-ENV-006",
                        k.as_str(),
                        "A secure-boot style variable is set to a disabled value.",
                    )
                    .severity(Severity::Medium)
                    .evidence(format!("{k}={v}")),
                ),
                _ => out.push(
                    Finding::new(
                        "BL-ENV-011",
                        k.as_str(),
                        "Secure-boot hint found; confirm fuses/keys are actually provisioned.",
                    )
                    .evidence(format!("{k}={v}")),
                ),
            }
        }
    }

    // --- command analysis per variable
    for (k, raw) in vars {
        let value = if !raw.contains('$') {
            raw.clone()
        } else if expanded_total >= MAX_EXPANDED_TOTAL {
            // Budget for the whole environment used up: audit the stored text as it is.
            unexpanded += 1;
            raw.clone()
        } else {
            let (value, cut) = expand_bounded(raw, vars, 8);
            expanded_total = expanded_total.saturating_add(value.len());
            if cut {
                truncated.push(k);
            }
            value
        };
        let reachable = is_reachable(k);
        let mut local: Vec<Finding> = Vec::new();
        let mut net = BTreeSet::new();
        let mut raw_boot = BTreeSet::new();
        let mut legacy_bootm = BTreeSet::new();
        let mut removable = BTreeSet::new();
        let mut scripts = BTreeSet::new();
        let mut gadget = BTreeSet::new();
        let mut hints = BTreeSet::new();
        let mut cmdlines: Vec<String> = Vec::new();

        // bootargs itself, or *args fragments that are plain parameter lists
        if k == "bootargs" || (k.ends_with("args") && !value.trim_start().starts_with("setenv")) {
            cmdlines.push(value.clone());
        }

        let cmds = commands(&value);
        let looks_like_script = cmds.iter().any(|c| {
            let w = c[0].as_str();
            NET_CMDS.contains(&w)
                || RAW_BOOT_CMDS.contains(&w)
                || GADGET_CMDS.contains(&w)
                || matches!(
                    w,
                    "bootm"
                        | "run"
                        | "source"
                        | "setenv"
                        | "load"
                        | "fatload"
                        | "ext4load"
                        | "ext2load"
                        | "usb"
                        | "mmc"
                        | "sf"
                        | "nand"
                        | "ubi"
                        | "env"
                        | "hab_auth_img"
                        | "avb"
                        | "booti"
                        | "bootefi"
                        | "echo"
                )
        });
        if !looks_like_script && k != "bootcmd" {
            // plain data value (ipaddr, serial#, ...): only cmdline-style checks apply
        } else {
            for c in &cmds {
                let w0 = c[0].as_str();
                let joined = c.join(" ");
                if NET_CMDS.contains(&w0) {
                    net.insert(joined.clone());
                }
                if RAW_BOOT_CMDS.contains(&w0) {
                    raw_boot.insert(joined.clone());
                }
                if w0 == "bootm" && !c.iter().skip(1).any(|a| a.contains('#')) {
                    legacy_bootm.insert(joined.clone());
                }
                if GADGET_CMDS.contains(&w0) {
                    gadget.insert(joined.clone());
                }
                if w0 == "source" || w0 == "autoscr" {
                    scripts.insert(joined.clone());
                }
                if (w0 == "usb" && c.get(1).is_some_and(|a| a == "start" || a == "reset"))
                    || (w0.ends_with("load") && c.get(1).is_some_and(|a| a == "usb"))
                {
                    removable.insert(joined.clone());
                }
                if w0 == "hab_auth_img" || w0 == "avb" || w0 == "hab_status" {
                    hints.insert(joined.clone());
                }
                if (w0 == "setenv" || (w0 == "env" && c.get(1).is_some_and(|a| a == "set")))
                    && c.iter().any(|a| a == "bootargs")
                {
                    let pos = c.iter().position(|a| a == "bootargs").unwrap_or(0);
                    cmdlines.push(c[pos + 1..].join(" "));
                }
            }
        }

        if !net.is_empty() {
            local.push(
                Finding::new(
                    "BL-ENV-004",
                    k.as_str(),
                    "Boot flow fetches images over the network.",
                )
                .severity(Severity::High)
                .evidence(join(&net)),
            );
        }
        if !raw_boot.is_empty() {
            local.push(
                Finding::new(
                    "BL-ENV-007",
                    k.as_str(),
                    "Raw kernel/binary boot command: U-Boot does not verify signatures for bootz/booti/go.",
                )
                .evidence(join(&raw_boot)),
            );
        }
        if !legacy_bootm.is_empty() {
            local.push(
                Finding::new(
                    "BL-ENV-007",
                    k.as_str(),
                    "bootm without a #config selector: if this is a legacy uImage it is only CRC-checked; if it is a FIT, signatures apply only with a required key in the control DTB.",
                )
                .severity(Severity::Low)
                .evidence(join(&legacy_bootm)),
            );
        }
        if !removable.is_empty() {
            local.push(
                Finding::new(
                    "BL-ENV-008",
                    k.as_str(),
                    "Boot flow probes or loads from USB storage.",
                )
                .evidence(join(&removable)),
            );
        }
        if !scripts.is_empty() {
            local.push(
                Finding::new(
                    "BL-ENV-008",
                    k.as_str(),
                    "Boot script executed with 'source'; it is unauthenticated unless loaded from a signed FIT.",
                )
                .severity(Severity::Medium)
                .evidence(join(&scripts)),
            );
        }
        if !gadget.is_empty() {
            local.push(
                Finding::new(
                    "BL-ENV-009",
                    k.as_str(),
                    "USB download/flash gadget command present.",
                )
                .evidence(join(&gadget)),
            );
        }
        if !hints.is_empty() {
            local.push(
                Finding::new(
                    "BL-ENV-011",
                    k.as_str(),
                    "Image authentication command used in the boot flow (positive sign; check it gates the boot).",
                )
                .evidence(join(&hints)),
            );
        }
        for c in &cmdlines {
            local.extend(cmdline::analyze(c, k));
        }

        if reachable {
            out.extend(local);
        } else {
            out.extend(cmdline::demote(local, unreachable_note));
        }
    }

    // De-duplicate identical findings (same rule, location, evidence).
    let mut seen = BTreeSet::new();
    out.retain(|f| seen.insert((f.rule_id.clone(), f.location.clone(), f.evidence.clone())));
    if !truncated.is_empty() {
        notes.push(format!(
            "variable expansion truncated for {} variable(s) (limit {} KiB / {} substitutions \
             per value; first: {}); checks ran on the truncated text",
            truncated.len(),
            MAX_EXPANDED_LEN / 1024,
            MAX_EXPANSION_STEPS,
            truncated[0]
        ));
    }
    if unexpanded > 0 {
        notes.push(format!(
            "variable expansion skipped for {unexpanded} variable(s): the environment \
             expands to more than {} MiB in total",
            MAX_EXPANDED_TOTAL >> 20
        ));
    }
    (out, notes)
}

fn join(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join("; ")
}

/// Build a binary environment blob (used by tests and fixtures).
pub fn build_binary(
    vars: &[(&str, &str)],
    size: usize,
    flag: Option<u8>,
    big_endian: bool,
) -> Vec<u8> {
    let hdr = if flag.is_some() { 5 } else { 4 };
    let mut payload = Vec::new();
    for (k, v) in vars {
        payload.extend_from_slice(k.as_bytes());
        payload.push(b'=');
        payload.extend_from_slice(v.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    payload.resize(size - hdr, 0xff);
    let crc = crc32fast::hash(&payload);
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&if big_endian {
        crc.to_be_bytes()
    } else {
        crc.to_le_bytes()
    });
    if let Some(f) = flag {
        out.push(f);
    }
    out.extend_from_slice(&payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule_id.as_str()).collect()
    }

    fn find<'a>(f: &'a [Finding], id: &str) -> Vec<&'a Finding> {
        f.iter().filter(|x| x.rule_id == id).collect()
    }

    const WEAK_ENV: &str = "\
baudrate=115200
bootdelay=3
bootargs=console=ttyS0,115200 root=/dev/mmcblk0p2 init=/bin/sh
bootcmd=run mmcboot || run netboot
mmcboot=fatload mmc 0:1 ${loadaddr} zImage; bootz ${loadaddr}
netboot=dhcp; tftp ${loadaddr} uImage; bootm ${loadaddr}
loadaddr=0x82000000
verify=n
";

    #[test]
    fn text_env_parsing_handles_comments_and_setenv() {
        let env =
            parse_text("# comment\nfoo=bar=baz\nsetenv bootargs \"console=ttyS0\"\n\nnot a var\n");
        assert_eq!(env.get("foo"), Some("bar=baz"));
        assert_eq!(env.get("bootargs"), Some("console=ttyS0"));
        assert_eq!(env.vars.len(), 2);
    }

    #[test]
    fn weak_env_triggers_expected_rules() {
        let f = analyze(&parse_text(WEAK_ENV));
        let ids = ids(&f);
        for id in [
            "BL-ENV-001",
            "BL-ENV-003",
            "BL-ENV-004",
            "BL-ENV-005",
            "BL-ENV-006",
            "BL-ENV-007",
            "BL-CMD-001",
            "BL-CMD-002",
        ] {
            assert!(ids.contains(&id), "missing {id}: {ids:?}");
        }
        assert_eq!(find(&f, "BL-ENV-001")[0].severity, Severity::High);
        let net = find(&f, "BL-ENV-004");
        assert_eq!(net[0].location, "netboot");
        assert_eq!(net[0].severity, Severity::High, "netboot is reachable");
    }

    #[test]
    fn hardened_env_is_quiet() {
        let env = parse_text(
            "baudrate=115200\nbootdelay=-2\nsilent=1\n.flags=bootcmd:sr,bootargs:sr\n\
             bootargs=root=/dev/mmcblk0p2 ro quiet\n\
             bootcmd=ext4load mmc 0:1 ${loadaddr} image.itb; bootm ${loadaddr}#conf-1\n",
        );
        let f = analyze(&env);
        assert!(f.is_empty(), "unexpected findings: {f:#?}");
    }

    #[test]
    fn stop_key_suppresses_interrupt_finding() {
        let env = parse_text("bootdelay=5\nbootstopkeysha256=abcd\nbootcmd=bootm 0x1000#conf\n");
        assert!(!ids(&analyze(&env)).contains(&"BL-ENV-001"));
    }

    #[test]
    fn bootdelay_minus_one_and_zero() {
        let f = analyze(&parse_text("bootdelay=-1\nbootcmd=bootm 0#c\n"));
        assert!(ids(&f).contains(&"BL-ENV-002"));
        let f = analyze(&parse_text("bootdelay=0\nbootcmd=bootm 0#c\n"));
        assert_eq!(find(&f, "BL-ENV-001")[0].severity, Severity::Medium);
    }

    #[test]
    fn unreachable_variables_are_demoted() {
        let env = parse_text(
            "bootdelay=-2\nbootcmd=bootm 0x1000#conf\nspare=tftp 0x1000 evil; bootz 0x1000\n",
        );
        let f = analyze(&env);
        let net = find(&f, "BL-ENV-004");
        assert_eq!(net[0].severity, Severity::Medium);
        assert!(net[0].message.contains("not referenced"));
    }

    #[test]
    fn distro_boot_wildcard_run_is_followed() {
        let env = parse_text(
            "bootcmd=run distro_bootcmd\n\
             distro_bootcmd=for target in ${boot_targets}; do run bootcmd_${target}; done\n\
             boot_targets=usb0 pxe\n\
             bootcmd_usb0=usb start; load usb 0 ${scriptaddr} boot.scr; source ${scriptaddr}\n\
             bootcmd_pxe=dhcp; pxe get; pxe boot\n",
        );
        let reach = reachable(&env.vars).unwrap();
        assert!(reach.contains("bootcmd_usb0"));
        assert!(reach.contains("bootcmd_pxe"));
        let f = analyze(&env);
        let rem = find(&f, "BL-ENV-008");
        assert!(rem.iter().any(|x| x.severity == Severity::High));
        assert!(find(&f, "BL-ENV-004")[0].severity == Severity::High);
    }

    #[test]
    fn setenv_bootargs_inside_script_is_analyzed_with_expansion() {
        let env = parse_text(
            "bootcmd=run mmcargs; bootz 0\nconsole=ttymxc0\n\
             mmcargs=setenv bootargs console=${console},115200 rd.break root=/dev/mmcblk0p2\n",
        );
        let f = analyze(&env);
        let c = find(&f, "BL-CMD-001");
        assert_eq!(c[0].location, "mmcargs");
        assert!(c[0].evidence.as_deref().unwrap().contains("ttymxc0"));
        assert!(ids(&f).contains(&"BL-CMD-005"));
        // "mmc dev 1" style tokens must not count as single-user mode
        assert!(!ids(&f).contains(&"BL-CMD-003"));
    }

    #[test]
    fn expand_handles_both_syntaxes_and_cycles() {
        let mut v = BTreeMap::new();
        v.insert("a".to_string(), "x${b}".to_string());
        v.insert("b".to_string(), "$a".to_string());
        v.insert("c".to_string(), "C".to_string());
        assert_eq!(expand("${c}-$c-${zz}", &v, 8), "C-C-${zz}");
        // cyclic references terminate
        let _ = expand("${a}", &v, 8);
    }

    #[test]
    fn binary_env_single_little_endian() {
        let blob = build_binary(
            &[("bootdelay", "2"), ("bootcmd", "bootz 0")],
            0x2000,
            None,
            false,
        );
        let env = parse_binary(&blob, BinOptions::default()).unwrap();
        assert_eq!(env.get("bootdelay"), Some("2"));
        assert!(env.notes[0].contains("size 0x2000"));
        assert!(env.decode_findings.is_empty());
    }

    #[test]
    fn binary_env_big_endian_and_explicit_size() {
        let blob = build_binary(&[("a", "1"), ("b", "2")], 0x1000, None, true);
        let env = parse_binary(
            &blob,
            BinOptions {
                size: Some(0x1000),
                offset: 0,
            },
        )
        .unwrap();
        assert!(env.notes[0].contains("big-endian"));
    }

    #[test]
    fn binary_env_embedded_in_larger_image_with_offset() {
        let mut img = vec![0xffu8; 0x100];
        img.extend(build_binary(
            &[("bootdelay", "1"), ("x", "y")],
            0x4000,
            None,
            false,
        ));
        img.extend(vec![0u8; 0x3000]);
        let env = parse_binary(
            &img,
            BinOptions {
                size: None,
                offset: 0x100,
            },
        )
        .unwrap();
        assert_eq!(env.get("bootdelay"), Some("1"));
    }

    #[test]
    fn redundant_env_picks_newer_copy_and_reports_diff() {
        let mut blob = build_binary(
            &[("bootdelay", "3"), ("bootcmd", "x")],
            0x1000,
            Some(1),
            false,
        );
        blob.extend(build_binary(
            &[("bootdelay", "-2"), ("bootcmd", "x")],
            0x1000,
            Some(2),
            false,
        ));
        let env = parse_binary(&blob, BinOptions::default()).unwrap();
        assert_eq!(env.get("bootdelay"), Some("-2"));
        assert!(env.notes.iter().any(|n| n.contains("redundant")));
        assert_eq!(env.decode_findings[0].rule_id, "BL-ENV-012");
    }

    #[test]
    fn redundant_flag_wraparound() {
        assert!(flag_newer(0, 0xff));
        assert!(!flag_newer(0xff, 0));
        assert!(flag_newer(5, 4));
    }

    #[test]
    fn corrupt_crc_falls_back_with_finding() {
        let mut blob = build_binary(&[("bootdelay", "3"), ("bootcmd", "x")], 0x1000, None, false);
        blob[0] ^= 0xff;
        let env = parse_binary(&blob, BinOptions::default()).unwrap();
        assert_eq!(env.get("bootdelay"), Some("3"));
        assert_eq!(env.decode_findings[0].rule_id, "BL-ENV-010");
    }

    #[test]
    fn random_data_is_rejected() {
        let data: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        assert!(parse_binary(&data, BinOptions::default()).is_err());
        assert!(
            parse_binary(
                &[1, 2, 3],
                BinOptions {
                    size: None,
                    offset: 10
                }
            )
            .is_err()
        );
    }

    #[test]
    fn text_env_detection() {
        assert!(looks_like_text_env(WEAK_ENV));
        assert!(!looks_like_text_env("hello world\nthis is prose\n"));
    }

    #[test]
    fn expansion_is_bounded_in_size_and_steps() {
        let mut v = BTreeMap::new();
        for i in 0..7 {
            v.insert(format!("v{i}"), format!("${{v{}}}", i + 1).repeat(40));
        }
        v.insert("v7".to_string(), "é".repeat(40));
        let (out, cut) = expand_bounded("${v0}", &v, 8);
        assert!(cut);
        assert!(out.len() <= MAX_EXPANDED_LEN && out.len() > MAX_EXPANDED_LEN - 4);
        assert!(out.chars().all(|c| c == 'é'));

        // Nothing is produced, but the substitutions are still counted.
        v.insert("v7".to_string(), String::new());
        let (out, cut) = expand_bounded("${v0}", &v, 8);
        assert!(cut && out.is_empty());
        v.insert("v8".to_string(), String::new());

        // Small environments expand exactly as before.
        let (out, cut) = expand_bounded("a${v8}b$v8 $ ${ ${} ${nope} é$", &v, 8);
        assert_eq!((out.as_str(), cut), ("ab $ ${ ${} ${nope} é$", false));
        // Literal text that does not fit is cut, never searched beyond the limit.
        let big = format!("x=${{v8}}{}", "y".repeat(3 * MAX_EXPANDED_LEN));
        let (out, cut) = expand_bounded(&big, &v, 8);
        assert!(cut && out.len() == MAX_EXPANDED_LEN);
    }

    #[test]
    fn truncated_expansion_is_noted_and_plain_values_are_untouched() {
        let mut text = String::from("bootdelay=3\nbootcmd=run v0\n");
        for i in 0..8 {
            text.push_str(&format!("v{i}={}\n", format!("${{v{}}}", i + 1).repeat(40)));
        }
        text.push_str("v8=echo hi\n");
        text.push_str(&format!("big=bootz {}\n", "0".repeat(2 * MAX_EXPANDED_LEN)));
        let (findings, notes) = analyze_with_notes(&parse_text(&text));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with("variable expansion truncated for 6 variable(s)"));
        // A long value without references is not an expansion and is audited in full.
        assert!(
            findings
                .iter()
                .any(|f| f.location == "big" && f.rule_id == "BL-ENV-007")
        );

        let (_, notes) =
            analyze_with_notes(&parse_text("bootdelay=3\nbootcmd=run a\na=bootm ${x}\n"));
        assert!(notes.is_empty());
    }

    #[test]
    fn reachability_follows_run_prefixes_and_repeated_references() {
        let mut text = String::from("bootcmd=run boot_$target boot_$target; run z z z\n");
        text.push_str("boot_a=run leaf\nboot_b=echo\nleaf=echo\nz=echo $leaf2\nleaf2=x\nother=1\n");
        let r = reachable(&parse_text(&text).vars).unwrap();
        let got: Vec<&str> = r.iter().map(String::as_str).collect();
        assert_eq!(got, ["boot_a", "boot_b", "bootcmd", "leaf", "leaf2", "z"]);
    }

    #[test]
    fn leading_hush_keywords_are_dropped() {
        let c = commands("if if then ! bootz 0; while do done; for x in a; fi; echo hi");
        assert_eq!(c, vec![vec!["bootz", "0"], vec!["echo", "hi"]]);
    }
}
