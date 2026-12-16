//! Report renderers: human text, JSON, SARIF 2.1.0 and CycloneDX 1.5.

use crate::finding::{Finding, Severity};
use crate::rules::{rule, RULES};
use crate::scanner::ScanResult;
use crate::util::{escape_control as esc, uri_encode_segment};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const TOOL_NAME: &str = "fwsift";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const TOOL_URI: &str = "https://github.com/reflex-hs/fwsift";

pub fn severity_counts(findings: &[Finding]) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for s in Severity::ALL {
        m.insert(s.as_str(), 0);
    }
    for f in findings {
        *m.entry(f.severity.as_str()).or_default() += 1;
    }
    m
}

// ---------------------------------------------------------------- JSON

pub fn to_json(res: &ScanResult) -> Value {
    json!({
        "tool": { "name": TOOL_NAME, "version": TOOL_VERSION },
        "rootfs": res.rootfs,
        "image": res.image,
        "summary": severity_counts(&res.findings),
        "findings": res.findings,
        "components": res.components,
        "signatures": res.signatures,
        "hardening": res.hardening,
        "stats": res.stats,
        "notes": res.notes,
    })
}

// ---------------------------------------------------------------- SARIF

/// Relative URI reference for a firmware path: every segment percent-encoded, so that a
/// crafted file name cannot smuggle `%2e%2e`, `#fragment` or `?query` into the URI.
fn sarif_uri(path: &str) -> String {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(uri_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

pub fn to_sarif(res: &ScanResult) -> Value {
    let rules: Vec<Value> = RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.title.replace(|c: char| !c.is_ascii_alphanumeric(), ""),
                "shortDescription": { "text": r.title },
                "fullDescription": { "text": r.description },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "tags": ["security", r.category],
                    "security-severity": r.severity.security_score(),
                },
            })
        })
        .collect();
    let results: Vec<Value> = res
        .findings
        .iter()
        .map(|f| {
            let mut region = json!({});
            if let Some(l) = f.line {
                region = json!({ "startLine": l });
            }
            let mut loc = json!({
                "physicalLocation": {
                    "artifactLocation": { "uri": sarif_uri(&f.path), "uriBaseId": "ROOTFS" },
                }
            });
            if f.line.is_some() {
                loc["physicalLocation"]["region"] = region;
            }
            let mut text = f.message.clone();
            if let Some(ev) = &f.evidence {
                let _ = write!(text, " [evidence: {ev}]");
            }
            json!({
                "ruleId": f.rule_id,
                "ruleIndex": RULES.iter().position(|r| r.id == f.rule_id),
                "level": f.severity.sarif_level(),
                "message": { "text": text },
                "locations": [loc],
                "properties": { "severity": f.severity.as_str() },
            })
        })
        .collect();
    let mut run = json!({
        "tool": { "driver": {
            "name": TOOL_NAME,
            "version": TOOL_VERSION,
            "informationUri": TOOL_URI,
            "rules": rules,
        }},
        "results": results,
    });
    if !res.notes.is_empty() {
        let notifications: Vec<Value> = res
            .notes
            .iter()
            .map(|n| json!({ "level": "note", "message": { "text": n } }))
            .collect();
        run["invocations"] = json!([{
            "executionSuccessful": true,
            "toolExecutionNotifications": notifications,
        }]);
    }
    // The absolute location of the scan root is the analyst's own path; it is only
    // published on request (`--absolute-paths`).
    if let Some(root) = res.rootfs.as_ref().filter(|_| res.absolute_paths) {
        let mut uri = root.to_string_lossy().replace('\\', "/");
        if !uri.ends_with('/') {
            uri.push('/');
        }
        if !uri.starts_with('/') {
            uri.insert(0, '/');
        }
        let uri = uri
            .split('/')
            .map(uri_encode_segment)
            .collect::<Vec<_>>()
            .join("/");
        run["originalUriBaseIds"] = json!({ "ROOTFS": { "uri": format!("file://{uri}") } });
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    })
}

// ---------------------------------------------------------------- CycloneDX

/// Format a UNIX timestamp as RFC 3339 UTC without external crates.
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Pseudo-random v4-style UUID derived from the target and time (no RNG crate).
fn serial_uuid(seed: &str) -> String {
    let h = crate::util::sha256_hex(seed.as_bytes());
    let b = h.as_bytes();
    let s = |r: std::ops::Range<usize>| std::str::from_utf8(&b[r]).unwrap_or("0").to_string();
    format!(
        "{}-{}-4{}-a{}-{}",
        s(0..8),
        s(8..12),
        s(13..16),
        s(17..20),
        s(20..32)
    )
}

pub fn to_cyclonedx(res: &ScanResult, now_secs: u64) -> Value {
    let target = res
        .rootfs
        .as_ref()
        .or(res.image.as_ref())
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "firmware".into());
    let components: Vec<Value> = res
        .components
        .iter()
        .map(|c| {
            let mut v = json!({
                "type": c.kind,
                "bom-ref": c.purl,
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "properties": c.paths.iter().map(|p| json!({"name": "fwsift:path", "value": p})).collect::<Vec<_>>(),
            });
            if let Some(cpe) = &c.cpe {
                v["cpe"] = json!(cpe);
            }
            v
        })
        .collect();
    let vulns: Vec<Value> = res
        .components
        .iter()
        .flat_map(|c| {
            c.vulnerabilities.iter().map(move |id| {
                json!({
                    "id": id,
                    "source": { "name": "OSV", "url": format!("https://osv.dev/vulnerability/{id}") },
                    "affects": [{ "ref": c.purl }],
                })
            })
        })
        .collect();
    let mut bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", serial_uuid(&format!("{target}{now_secs}"))),
        "version": 1,
        "metadata": {
            "timestamp": rfc3339(now_secs),
            "tools": { "components": [{ "type": "application", "name": TOOL_NAME, "version": TOOL_VERSION }] },
            "component": { "type": "firmware", "bom-ref": "firmware", "name": target },
        },
        "components": components,
    });
    if !vulns.is_empty() {
        bom["vulnerabilities"] = json!(vulns);
    }
    bom
}

// ---------------------------------------------------------------- Human

struct Style {
    color: bool,
}

impl Style {
    fn sev(&self, s: Severity) -> String {
        let label = format!("{:<8}", s.as_str().to_uppercase());
        if !self.color {
            return label;
        }
        let code = match s {
            Severity::Critical => "1;35",
            Severity::High => "1;31",
            Severity::Medium => "33",
            Severity::Low => "36",
            Severity::Info => "2",
        };
        format!("\x1b[{code}m{label}\x1b[0m")
    }
    fn bold(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[1m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
}

fn pct(n: usize, d: usize) -> String {
    if d == 0 {
        "-".into()
    } else {
        format!("{}/{} ({}%)", n, d, n * 100 / d)
    }
}

pub struct HumanOptions {
    pub color: bool,
    /// Max occurrences shown per rule (0 = unlimited).
    pub per_rule_limit: usize,
    pub min_severity: Severity,
}

pub fn to_human(res: &ScanResult, opts: &HumanOptions) -> String {
    let st = Style { color: opts.color };
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{}",
        st.bold(&format!(
            "{TOOL_NAME} {TOOL_VERSION} - firmware quick-check"
        ))
    );
    if let Some(r) = &res.rootfs {
        let _ = writeln!(
            o,
            "rootfs: {} ({} files, {} dirs, {} symlinks, {:.1} MiB)",
            esc(&r.display().to_string()),
            res.stats.files,
            res.stats.directories,
            res.stats.symlinks,
            res.stats.bytes as f64 / 1_048_576.0
        );
        if res.stats.skipped_large > 0 {
            let _ = writeln!(
                o,
                "        {} large file(s) skipped (see --max-file-size)",
                res.stats.skipped_large
            );
        }
    }
    if let Some(i) = &res.image {
        let _ = writeln!(o, "image:  {}", esc(&i.display().to_string()));
    }

    if !res.signatures.is_empty() {
        let _ = writeln!(o, "\n{}", st.bold("Image signatures"));
        for s in &res.signatures {
            let _ = writeln!(
                o,
                "  0x{:08x}  {:<9} {}",
                s.offset,
                s.kind,
                esc(&s.description)
            );
        }
    }

    let shown: Vec<&Finding> = res
        .findings
        .iter()
        .filter(|f| f.severity >= opts.min_severity)
        .collect();
    let counts = severity_counts(&res.findings);
    let summary: Vec<String> = Severity::ALL
        .iter()
        .map(|s| format!("{} {}", counts[s.as_str()], s.as_str()))
        .collect();
    let _ = writeln!(o, "\n{} {}", st.bold("Findings:"), summary.join(", "));

    // Group by rule, preserving severity ordering.
    let mut groups: Vec<(&'static str, Severity, Vec<&Finding>)> = Vec::new();
    for f in shown {
        match groups
            .iter_mut()
            .find(|g| g.0 == f.rule_id && g.1 == f.severity)
        {
            Some(g) => g.2.push(f),
            None => groups.push((f.rule_id, f.severity, vec![f])),
        }
    }
    groups.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    for (id, sev, items) in &groups {
        let _ = writeln!(
            o,
            "\n{} {}  {} ({})",
            st.sev(*sev),
            id,
            rule(id).title,
            items.len()
        );
        let limit = if opts.per_rule_limit == 0 {
            usize::MAX
        } else {
            opts.per_rule_limit
        };
        for f in items.iter().take(limit) {
            let loc = match f.line {
                Some(l) => format!("{}:{l}", esc(&f.path)),
                None => esc(&f.path).into_owned(),
            };
            let _ = writeln!(o, "  {loc}  {}", esc(&f.message));
            if let Some(ev) = &f.evidence {
                let _ = writeln!(o, "      > {}", esc(ev));
            }
        }
        if items.len() > limit {
            let _ = writeln!(
                o,
                "  ... and {} more (use --all to list every occurrence)",
                items.len() - limit
            );
        }
    }
    let hidden = res
        .findings
        .iter()
        .filter(|f| f.severity < opts.min_severity)
        .count();
    if hidden > 0 {
        let _ = writeln!(
            o,
            "\n({hidden} finding(s) below '{}' hidden; use --min-severity info)",
            opts.min_severity
        );
    }

    if !res.components.is_empty() {
        let _ = writeln!(o, "\n{}", st.bold("Components (SBOM)"));
        for c in &res.components {
            let mut notes = Vec::new();
            if let Some(k) = crate::checks::components::known(&c.name) {
                if crate::util::version_lt(&c.version, k.baseline) {
                    notes.push("older than baseline".to_string());
                }
            }
            if !c.vulnerabilities.is_empty() {
                notes.push(format!("{} OSV advisories", c.vulnerabilities.len()));
            }
            let first = c.paths.first().map(String::as_str).unwrap_or("");
            let more = if c.paths.len() > 1 {
                format!(" (+{})", c.paths.len() - 1)
            } else {
                String::new()
            };
            let note = if notes.is_empty() {
                String::new()
            } else {
                format!("  [{}]", notes.join(", "))
            };
            let _ = writeln!(
                o,
                "  {:<10} {:<12} {}{more}{note}",
                esc(&c.name),
                esc(&c.version),
                esc(first)
            );
        }
    }

    if !res.notes.is_empty() {
        let _ = writeln!(o, "\n{}", st.bold("Notes"));
        for n in &res.notes {
            let _ = writeln!(o, "  {}", esc(n));
        }
    }

    let h = &res.hardening;
    if h.elf_files > 0 {
        let _ = writeln!(
            o,
            "\n{} ({} ELF files: {} executables, {} libraries)",
            st.bold("ELF hardening"),
            h.elf_files,
            h.executables,
            h.libraries
        );
        let _ = writeln!(o, "  NX          {}", pct(h.nx, h.elf_files));
        let _ = writeln!(
            o,
            "  PIE         {}  (executables only)",
            pct(h.pie, h.executables)
        );
        let _ = writeln!(o, "  RELRO full  {}", pct(h.relro_full, h.elf_files));
        let _ = writeln!(o, "  RELRO part. {}", pct(h.relro_partial, h.elf_files));
        let _ = writeln!(o, "  Canary      {}", pct(h.canary, h.elf_files));
        let _ = writeln!(o, "  Stripped    {}", pct(h.stripped, h.elf_files));
        let _ = writeln!(o, "  RPATH set   {}", pct(h.rpath, h.elf_files));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::components::{aggregate, Hit};

    fn sample() -> ScanResult {
        let mut r = ScanResult {
            rootfs: Some("/tmp/fw/squashfs-root".into()),
            ..Default::default()
        };
        r.findings.push(
            Finding::new(
                "CRED-001",
                "/etc/shadow",
                "account 'root' has an empty password field",
            )
            .line(1),
        );
        r.findings.push(Finding::new(
            "ELF-005",
            "/bin/busybox",
            "symbol table present",
        ));
        r.components = aggregate(vec![Hit {
            name: "busybox",
            version: "1.24.1".into(),
            path: "/bin/busybox".into(),
        }]);
        r
    }

    #[test]
    fn rfc3339_formatting() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_709_210_096), "2024-02-29T12:34:56Z");
    }

    #[test]
    fn sarif_has_rules_and_locations() {
        let s = to_sarif(&sample());
        assert_eq!(s["version"], "2.1.0");
        let run = &s["runs"][0];
        assert_eq!(
            run["tool"]["driver"]["rules"].as_array().unwrap().len(),
            RULES.len()
        );
        let r0 = &run["results"][0];
        assert_eq!(r0["ruleId"], "CRED-001");
        assert_eq!(r0["level"], "error");
        assert_eq!(
            r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "etc/shadow"
        );
        assert_eq!(
            r0["locations"][0]["physicalLocation"]["region"]["startLine"],
            1
        );
        assert!(run["results"][1]["locations"][0]["physicalLocation"]["region"].is_null());
        // The analyst's absolute path is only published on request.
        assert!(run.get("originalUriBaseIds").is_none());
        assert!(run.get("invocations").is_none());
        let mut abs = sample();
        abs.absolute_paths = true;
        abs.rootfs = Some("/tmp/fw dir/squashfs-root".into());
        abs.notes.push("a note".into());
        let s = to_sarif(&abs);
        let run = &s["runs"][0];
        assert_eq!(
            run["originalUriBaseIds"]["ROOTFS"]["uri"],
            "file:///tmp/fw%20dir/squashfs-root/"
        );
        assert_eq!(
            run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"],
            "a note"
        );
    }

    #[test]
    fn cyclonedx_structure() {
        let b = to_cyclonedx(&sample(), 0);
        assert_eq!(b["bomFormat"], "CycloneDX");
        assert_eq!(b["specVersion"], "1.5");
        assert!(b["serialNumber"].as_str().unwrap().starts_with("urn:uuid:"));
        assert_eq!(b["serialNumber"].as_str().unwrap().len(), 45);
        assert_eq!(b["components"][0]["purl"], "pkg:generic/busybox@1.24.1");
        assert_eq!(
            b["components"][0]["cpe"],
            "cpe:2.3:a:busybox:busybox:1.24.1:*:*:*:*:*:*:*"
        );
        assert_eq!(b["metadata"]["component"]["name"], "squashfs-root");
        assert!(b.get("vulnerabilities").is_none());
    }

    #[test]
    fn json_summary_counts() {
        let j = to_json(&sample());
        assert_eq!(j["summary"]["critical"], 1);
        assert_eq!(j["summary"]["info"], 1);
        assert_eq!(j["findings"][0]["rule_id"], "CRED-001");
    }

    #[test]
    fn human_report_hides_below_min_severity() {
        let out = to_human(
            &sample(),
            &HumanOptions {
                color: false,
                per_rule_limit: 10,
                min_severity: Severity::Low,
            },
        );
        assert!(out.contains("CRITICAL CRED-001"));
        assert!(out.contains("/etc/shadow:1"));
        assert!(!out.contains("ELF-005  "));
        assert!(out.contains("1 finding(s) below 'low' hidden"));
        assert!(out.contains("busybox    1.24.1"));
        assert!(out.contains("older than baseline"));
    }

    #[test]
    fn sarif_uri_encodes_every_segment() {
        assert_eq!(sarif_uri("/etc/shadow"), "etc/shadow");
        assert_eq!(
            sarif_uri("/etc/..%2f..%2fx y#z?q\n"),
            "etc/..%252f..%252fx%20y%23z%3Fq%0A"
        );
    }

    #[test]
    fn human_report_escapes_untrusted_strings_and_lists_notes() {
        let mut r = sample();
        r.findings.push(
            Finding::new(
                "CRED-005",
                "/etc/pass\x1b[2Jwd\nx",
                "account 'a\x07b' has UID 0",
            )
            .evidence("a\u{9b}b:x:0:..."),
        );
        r.notes.push("note with \x1b[31m colour".into());
        let out = to_human(
            &r,
            &HumanOptions {
                color: false,
                per_rule_limit: 0,
                min_severity: Severity::Info,
            },
        );
        assert!(!out.contains(['\x1b', '\x07', '\u{9b}']), "{out:?}");
        assert!(out.contains("/etc/pass\\x1b[2Jwd\\x0ax  account 'a\\x07b' has UID 0"));
        assert!(out.contains("> a\\x9bb:x:0:..."));
        assert!(out.contains("Notes\n  note with \\x1b[31m colour"));
        // JSON keeps the original strings; the serializer escapes them.
        assert_eq!(to_json(&r)["findings"][2]["path"], "/etc/pass\x1b[2Jwd\nx");
    }
}
