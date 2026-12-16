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
pub mod scrub;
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
    /// Nothing was scanned, and these warnings say what was left out on the way.
    NothingScanned(Vec<String>),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::Load(e) => e.fmt(f),
            ScanError::Source(p, e) => write!(f, "{}: {e}", p.display()),
            ScanError::NothingToScan => f.write_str(
                "nothing to scan: no MCP configuration found (pass a config path, --tools or --source)",
            ),
            ScanError::NothingScanned(warnings) => {
                write!(f, "nothing to scan: {}", warnings.join("; "))
            }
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
///
/// Inside a directory only regular files are taken. A candidate that is a symlink, or sits
/// below a symlinked directory, is skipped with a warning: the directory may come from
/// someone else (a cloned repository), and a link would make the report quote whatever file
/// it points at. A path the user names explicitly is used as given.
fn expand_configs(paths: &[PathBuf], warnings: &mut Vec<String>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            let (found, symlinks) = config::project_configs(p);
            for link in &symlinks {
                warnings.push(format!(
                    "{}: skipped, it is a symlink (pass the file itself to scan it)",
                    link.display()
                ));
            }
            if found.is_empty() && symlinks.is_empty() {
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
        return Err(if warnings.is_empty() {
            ScanError::NothingToScan
        } else {
            ScanError::NothingScanned(warnings)
        });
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
        let scanned = source::scan_tree(src).map_err(|e| ScanError::Source(src.clone(), e))?;
        if let Some(skipped) = scanned.skipped_summary() {
            report
                .warnings
                .push(format!("{}: {skipped}", src.display()));
        }
        report.source_files += scanned.files;
        findings.extend(scanned.findings);
    }

    // Comments are blanked (offsets are kept) so a quote inside one cannot confuse the index.
    let mut stripped: HashMap<&Path, String> = HashMap::new();
    for c in &report.configs {
        stripped.insert(&c.path, jsonc::strip(&c.text));
    }
    for t in &report.tool_files {
        stripped.insert(&t.path, jsonc::strip(&t.text));
    }
    let mut texts: HashMap<&Path, LineIndex<'_>> = stripped
        .iter()
        .map(|(path, text)| (*path, LineIndex::new(text)))
        .collect();
    for f in &mut findings {
        if f.location.line.is_none()
            && let Some(index) = texts.get_mut(f.location.path.as_path())
        {
            f.location.line = Some(index.resolve(f));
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

/// Resolves findings to line numbers inside one JSON document.
///
/// A hostile document can produce one finding per few bytes, so nothing here may cost a
/// scan of the document per finding: server and tool keys are looked up in a table of all
/// string tokens, lines in a table of line starts, and the remaining substring searches
/// stop once they have covered `SEARCH_BUDGET_FACTOR` times the document (later findings
/// then point at their server instead of the exact value).
struct LineIndex<'a> {
    text: &'a str,
    /// Byte offset at which each line starts.
    line_starts: Vec<usize>,
    /// Every JSON string token (with its quotes) and the ascending offsets where it occurs.
    strings: HashMap<&'a str, Vec<usize>>,
    /// Bytes that may still be scanned for needles.
    budget: usize,
}

/// How many times the document may be scanned in total while looking for needles.
const SEARCH_BUDGET_FACTOR: usize = 64;

impl<'a> LineIndex<'a> {
    fn new(text: &'a str) -> Self {
        let mut line_starts = vec![0];
        line_starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        let mut strings: HashMap<&'a str, Vec<usize>> = HashMap::new();
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'"' {
                i += 1;
                continue;
            }
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            if i >= bytes.len() {
                break;
            }
            i += 1;
            // Both ends are ASCII quotes, so the slice is on character boundaries.
            strings.entry(&text[start..i]).or_default().push(start);
        }
        LineIndex {
            text,
            line_starts,
            strings,
            budget: text
                .len()
                .saturating_mul(SEARCH_BUDGET_FACTOR)
                .saturating_add(1 << 20),
        }
    }

    /// 1-based line of a byte offset.
    fn line_at(&self, offset: usize) -> usize {
        self.line_starts.partition_point(|&s| s <= offset)
    }

    /// Offset of the first string token equal to `key` at or after `start`.
    fn key_at(&self, start: usize, key: &str) -> Option<usize> {
        let quoted = serde_json::to_string(key).unwrap_or_default();
        let offsets = self.strings.get(quoted.as_str())?;
        offsets
            .get(offsets.partition_point(|&o| o < start))
            .copied()
    }

    /// Bounded substring search from `start`; `None` when absent or out of budget.
    fn find(&mut self, start: usize, needle: &str) -> Option<usize> {
        if self.budget == 0 {
            return None;
        }
        let found = self.text[start..].find(needle).map(|p| start + p);
        let scanned = match found {
            Some(pos) => pos - start + needle.len(),
            None => self.text.len() - start,
        };
        self.budget = self.budget.saturating_sub(scanned);
        found
    }

    /// Best-effort line number of a finding.
    fn resolve(&mut self, f: &Finding) -> usize {
        let mut start = 0;
        for key in [f.location.server.as_deref(), f.location.tool.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Some(pos) = self.key_at(start, key) {
                start = pos;
            }
        }
        if let Some(needle) = f.needle.as_deref().filter(|n| !n.is_empty()) {
            let escaped = serde_json::to_string(needle).unwrap_or_default();
            let escaped = escaped.trim_matches('"');
            let pos = self
                .find(start, escaped)
                .or_else(|| self.find(start, needle));
            if let Some(pos) = pos {
                return self.line_at(pos);
            }
        }
        self.line_at(start)
    }
}
