use super::display_path;
use crate::ScanReport;
use crate::finding::{Severity, excerpt, printable};
use crate::rules;
use crate::scrub::scrub;
use std::fmt::Write;

fn paint(s: &str, code: &str, color: bool) -> String {
    if color {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn sev_color(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "1;35",
        Severity::High => "1;31",
        Severity::Medium => "33",
        Severity::Low => "36",
        Severity::Info => "2",
    }
}

/// Human-readable findings report.
///
/// Every string that originates in a scanned file (or its path) goes through
/// [`printable`], so the report cannot carry terminal escape sequences.
pub fn render(report: &ScanReport, color: bool) -> String {
    let mut out = String::new();
    for w in &report.warnings {
        let _ = writeln!(out, "{} {}", paint("warning:", "33", color), printable(w));
    }
    for f in &report.findings {
        let rule = rules::rule(f.rule_id).map(|r| r.name).unwrap_or_default();
        let mut loc = printable(&display_path(&f.location.path));
        if let Some(line) = f.location.line {
            let _ = write!(loc, ":{line}");
        }
        let mut ctx = Vec::new();
        if let Some(s) = &f.location.server {
            ctx.push(format!("server={}", printable(&excerpt(s, 60))));
        }
        if let Some(t) = &f.location.tool {
            ctx.push(format!("tool={}", printable(&excerpt(t, 60))));
        }
        let sev = format!("{:<8}", f.severity.as_str().to_ascii_uppercase());
        let _ = writeln!(
            out,
            "{} {} {}  {}{}",
            paint(&sev, sev_color(f.severity), color),
            paint(f.rule_id, "1", color),
            paint(rule, "2", color),
            loc,
            if ctx.is_empty() {
                String::new()
            } else {
                format!("  [{}]", ctx.join(" "))
            }
        );
        let _ = writeln!(out, "         {}", printable(&f.message));
        if let Some(e) = &f.evidence {
            let _ = writeln!(
                out,
                "         {} {}",
                paint("evidence:", "2", color),
                printable(e)
            );
        }
    }
    if !report.findings.is_empty() {
        out.push('\n');
    }
    let counts: Vec<String> = report
        .counts()
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|(s, n)| format!("{n} {s}"))
        .collect();
    let servers: usize = report
        .configs
        .iter()
        .map(|c| c.servers.len())
        .sum::<usize>()
        + report.extra_servers.len();
    let tools: usize = report
        .configs
        .iter()
        .flat_map(|c| &c.servers)
        .chain(&report.extra_servers)
        .map(|s| s.tools.len())
        .sum();
    let scanned = format!(
        "scanned {} config file(s), {} server(s), {} tool(s), {} source file(s)",
        report.configs.len(),
        servers,
        tools,
        report.source_files
    );
    if report.findings.is_empty() {
        let _ = writeln!(out, "{}; {}", paint("no findings", "32", color), scanned);
    } else {
        let _ = writeln!(
            out,
            "{} finding(s) ({}); {}",
            report.findings.len(),
            counts.join(", "),
            scanned
        );
    }
    out
}

/// Table of discovered servers for the `list` command. Commands and URLs are shown with
/// credentials removed ([`scrub`]) and without control characters.
pub fn render_servers(report: &ScanReport) -> String {
    let mut rows: Vec<[String; 4]> = vec![[
        "CONFIG".into(),
        "SERVER".into(),
        "TRANSPORT".into(),
        "COMMAND / URL".into(),
    ]];
    for cfg in &report.configs {
        for s in &cfg.servers {
            let transport = match (&s.url, &s.transport) {
                (_, Some(t)) => printable(&excerpt(t, 20)),
                (Some(_), None) => "http".into(),
                (None, None) => "stdio".into(),
            };
            let target = s.url.clone().unwrap_or_else(|| s.argv().join(" "));
            let mut name = printable(&excerpt(&s.name, 60));
            if s.disabled {
                name.push_str(" (disabled)");
            }
            rows.push([
                format!("{} ({})", printable(&display_path(&cfg.path)), cfg.kind),
                name,
                transport,
                printable(&excerpt(&scrub(&target), 70)),
            ]);
        }
    }
    let widths: Vec<usize> = (0..3)
        .map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0))
        .collect();
    let mut out = String::new();
    for r in &rows {
        let _ = writeln!(
            out,
            "{:<w0$}  {:<w1$}  {:<w2$}  {}",
            r[0],
            r[1],
            r[2],
            r[3],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2]
        );
    }
    out
}
