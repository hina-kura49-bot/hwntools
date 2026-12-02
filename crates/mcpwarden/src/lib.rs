//! mcpwarden: a heuristic security linter for MCP (Model Context Protocol)
//! client configurations, tool metadata and server source code.
//!
//! The library entry point is [`scan`]; the `mcpwarden` binary is a thin CLI
//! wrapper around it.

#![forbid(unsafe_code)]

pub mod config;
pub mod finding;
pub mod jsonc;
pub mod report;
pub mod rules;
pub mod source;

use config::{ConfigFile, LoadError, Server, ToolsFile};
use finding::{Finding, Severity};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// What to scan and how to filter the results.
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Configuration files or project directories.
    pub configs: Vec<PathBuf>,
    /// Tool metadata files (`tools/list` dumps).
    pub tools: Vec<PathBuf>,
    /// Source directories or files for the MCP1xx heuristics.
    pub sources: Vec<PathBuf>,
    /// Rule IDs to suppress.
    pub ignore: Vec<String>,
    /// Drop findings below this severity.
    pub min_severity: Option<Severity>,
    /// Treat config load failures as warnings (used for auto-discovered files,
    /// which may legitimately contain no MCP servers).
    pub lenient: bool,
}

/// Result of a scan.
#[derive(Debug)]
pub struct ScanReport {
    pub configs: Vec<ConfigFile>,
    pub tool_files: Vec<ToolsFile>,
    /// Servers known only from tool metadata files.
    pub extra_servers: Vec<Server>,
    pub source_files: usize,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
}

impl ScanReport {
    /// Highest severity among the findings.
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// Number of findings per severity, most severe first.
    pub fn counts(&self) -> Vec<(Severity, usize)> {
        Severity::ALL
            .iter()
            .rev()
            .map(|s| {
                (
                    *s,
                    self.findings.iter().filter(|f| f.severity == *s).count(),
                )
            })
            .collect()
    }
}

/// Fatal scan error.
#[derive(Debug)]
pub enum ScanError {
    Load(LoadError),
    Source(PathBuf, std::io::Error),
    NothingToScan,
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::Load(e) => e.fmt(f),
            ScanError::Source(p, e) => write!(f, "{}: {e}", p.display()),
            ScanError::NothingToScan => f.write_str(
                "nothing to scan: no MCP configuration found (pass a config path, --tools or --source)",
            ),
        }
    }
}

impl std::error::Error for ScanError {}

impl From<LoadError> for ScanError {
    fn from(e: LoadError) -> Self {
        ScanError::Load(e)
    }
}

/// Expand directories into the configuration files they contain.
fn expand_configs(paths: &[PathBuf], warnings: &mut Vec<String>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            let found: Vec<PathBuf> = config::project_candidates(p)
                .into_iter()
                .filter(|c| c.is_file())
                .collect();
            if found.is_empty() {
                warnings.push(format!(
                    "{}: no known MCP config files in directory",
                    p.display()
                ));
            }
            out.extend(found);
        } else {
            out.push(p.clone());
        }
    }
    out
}

/// Load all configuration files, tool metadata files and sources.
pub fn load(opts: &ScanOptions) -> Result<ScanReport, ScanError> {
    let mut warnings = Vec::new();
    let mut configs = Vec::new();
    for path in expand_configs(&opts.configs, &mut warnings) {
        match config::load_config(&path) {
            Ok(cfg) => configs.push(cfg),
            Err(LoadError::NoServers(_)) if opts.lenient => {}
            Err(e) if opts.lenient => warnings.push(format!("skipped {e}")),
            Err(e) => return Err(e.into()),
        }
    }
    let mut tool_files = Vec::new();
    for path in &opts.tools {
        tool_files.push(config::load_tools(path)?);
    }
    let mut extra_servers: Vec<Server> = Vec::new();
    for tf in &tool_files {
        for set in &tf.sets {
            let mut attached = false;
            for cfg in &mut configs {
                for server in cfg.servers.iter_mut().filter(|s| s.name == set.server) {
                    server.tools.extend(set.tools.iter().cloned());
                    if server.instructions.is_none() {
                        server.instructions.clone_from(&set.instructions);
                    }
                    attached = true;
                }
            }
            if !attached {
                extra_servers.push(Server {
                    name: set.server.clone(),
                    origin: tf.path.clone(),
                    instructions: set.instructions.clone(),
                    tools: set.tools.clone(),
                    ..Server::default()
                });
            }
        }
    }
    if configs.is_empty() && tool_files.is_empty() && opts.sources.is_empty() {
        return Err(ScanError::NothingToScan);
    }
    Ok(ScanReport {
        configs,
        tool_files,
        extra_servers,
        source_files: 0,
        findings: Vec::new(),
        warnings,
    })
}

/// Load inputs and run every applicable rule.
pub fn scan(opts: &ScanOptions) -> Result<ScanReport, ScanError> {
    let mut report = load(opts)?;
    let mut findings = Vec::new();
    for cfg in &report.configs {
        for server in &cfg.servers {
            findings.extend(rules::check_server(server));
        }
    }
    let all: Vec<&Server> = report
        .configs
        .iter()
        .flat_map(|c| c.servers.iter())
        .chain(report.extra_servers.iter())
        .collect();
    findings.extend(rules::check_metadata(&all));
    for src in &opts.sources {
        let (f, n) = source::scan_path(src).map_err(|e| ScanError::Source(src.clone(), e))?;
        findings.extend(f);
        report.source_files += n;
    }

    let mut texts: HashMap<&Path, &str> = HashMap::new();
    for c in &report.configs {
        texts.insert(&c.path, &c.text);
    }
    for t in &report.tool_files {
        texts.insert(&t.path, &t.text);
    }
    for f in &mut findings {
        if f.location.line.is_none()
            && let Some(text) = texts.get(f.location.path.as_path())
        {
            f.location.line = Some(resolve_line(text, f));
        }
    }

    findings.retain(|f| {
        !opts
            .ignore
            .iter()
            .any(|i| i.eq_ignore_ascii_case(f.rule_id))
            && opts.min_severity.is_none_or(|min| f.severity >= min)
    });
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.location.path.cmp(&b.location.path))
            .then_with(|| a.location.line.cmp(&b.location.line))
            .then_with(|| a.rule_id.cmp(b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    });
    findings.dedup_by(|a, b| a == b);
    report.findings = findings;
    Ok(report)
}

/// Best-effort line number of a finding inside a JSON document.
fn resolve_line(text: &str, f: &Finding) -> usize {
    let quoted = |s: &str| serde_json::to_string(s).unwrap_or_default();
    let mut start = 0;
    for key in [f.location.server.as_deref(), f.location.tool.as_deref()]
        .into_iter()
        .flatten()
    {
        if let Some(pos) = text[start..].find(&quoted(key)) {
            start += pos;
        }
    }
    if let Some(needle) = f.needle.as_deref().filter(|n| !n.is_empty()) {
        let escaped = quoted(needle);
        let escaped = escaped.trim_matches('"');
        let pos = text[start..]
            .find(escaped)
            .or_else(|| text[start..].find(needle))
            .map(|p| start + p);
        if let Some(pos) = pos {
            return line_at(text, pos);
        }
    }
    line_at(text, start)
}

fn line_at(text: &str, offset: usize) -> usize {
    text[..offset].bytes().filter(|b| *b == b'\n').count() + 1
}
