//! Lightweight, line-based source heuristics for TypeScript/JavaScript and
//! Python MCP servers (rules MCP101-MCP105).
//!
//! These are deliberately simple pattern matches. They point reviewers at
//! code worth reading; they do not perform data-flow analysis.

use crate::finding::{Finding, Location, Severity, excerpt};
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Js,
    Py,
}

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "dist",
    "build",
    "out",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    "coverage",
    ".tox",
    "site-packages",
    ".mypy_cache",
    ".pytest_cache",
    "tests",
    "test",
    "__tests__",
    "e2e",
];

/// Test files are skipped during directory walks; they routinely spawn
/// processes and fetch URLs on purpose.
fn is_test_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    name.contains(".test.")
        || name.contains(".spec.")
        || (name.starts_with("test_") && name.ends_with(".py"))
        || name.ends_with("_test.py")
        || name == "conftest.py"
}

/// Browser-side component files, where outbound requests are not SSRF.
fn is_frontend_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("tsx" | "jsx")
    )
}

/// True if a URL argument has a fixed scheme and host (`https://api.x/${id}`,
/// `` `${BASE_URL}/path` ``), so the request cannot be pointed at another host.
fn has_fixed_origin(arg: &str) -> bool {
    let a = arg.trim().trim_start_matches(['`', '\'', '"', 'f']);
    if a.starts_with("http://") || a.starts_with("https://") {
        return true;
    }
    let base = a
        .strip_prefix("${")
        .and_then(|r| r.split_once('}'))
        .map(|(name, rest)| (name, rest.starts_with('/')));
    match base {
        Some((name, true)) => {
            !INPUT_ARG.is_match(name) || name.to_ascii_lowercase().contains("base")
        }
        _ => false,
    }
}

fn lang_of(path: &Path) -> Option<Lang> {
    let name = path.file_name()?.to_str()?;
    if name.ends_with(".d.ts") || name.contains(".min.") {
        return None;
    }
    match path.extension()?.to_str()? {
        "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" => Some(Lang::Js),
        "py" => Some(Lang::Py),
        _ => None,
    }
}

/// Identifiers that commonly carry tool or request input.
const INPUT_HINT: &str = r"(?:\b(?:args|arguments|params|input|inputs|request|req|body|query|payload|data|tool_input|kwargs|url|uri|path|filename|file_path|filepath|target|cmd|command)\b)";

static INPUT_ARG: LazyLock<Regex> = LazyLock::new(|| re(INPUT_HINT));

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid source regex")
}

static JS_EXEC: LazyLock<Regex> =
    LazyLock::new(|| re(r"\b(?:exec|execSync|execAsync|execPromise|execP)\s*\(\s*([^,)]*)"));
static JS_SHELL_TRUE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\b(?:spawn|spawnSync|execFile|execFileSync|execa)\s*\([\s\S]{0,300}?shell\s*:\s*true")
});
static PY_SHELL_TRUE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)\s*\([\s\S]{0,300}?shell\s*=\s*True",
    )
});
static PY_GETOUTPUT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\b(?:subprocess\.getoutput|subprocess\.getstatusoutput|create_subprocess_shell)\s*\(\s*([^,)]*)",
    )
});
static PY_OS_SYSTEM: LazyLock<Regex> =
    LazyLock::new(|| re(r"\bos\.(?:system|popen)\s*\(\s*([^,)]*)"));

static JS_PATH: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r"\b(?:path\.(?:join|resolve)|readFile(?:Sync)?|writeFile(?:Sync)?|createReadStream|createWriteStream|unlink(?:Sync)?|rm(?:Sync)?|readdir(?:Sync)?)\s*\([^)]*{INPUT_HINT}"
    ))
});
static PY_PATH: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r"\b(?:os\.path\.join|open|Path|shutil\.(?:copy|move|rmtree)|os\.(?:remove|unlink|listdir))\s*\([^)]*{INPUT_HINT}"
    ))
});
static JS_CONTAIN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\.startsWith\s*\(|path\.relative\s*\(|realpath|isPathInside|isSubPath|\.\.[/\\]?['\x22]\s*\)|includes\s*\(\s*['\x22]\.\.['\x22]",
    )
});
static PY_CONTAIN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"realpath|\.resolve\s*\(|is_relative_to|commonpath|relative_to\s*\(|startswith\s*\(|secure_filename|['\x22]\.\.['\x22]\s+in\b",
    )
});

static JS_FETCH: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\b(?:fetch|axios(?:\.(?:get|post|put|request|head))?|got(?:\.(?:get|post))?|superagent\.get|https?\.(?:get|request)|undici\.request|ky\.get)\s*\(\s*([^,)]*)",
    )
});
static PY_FETCH: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\b(?:requests|httpx|session|client|self\.client|self\.session)\.(?:get|post|put|head|request|stream)\s*\(\s*([^,)]*)|\burllib\.request\.urlopen\s*\(\s*([^,)]*)|\burlopen\s*\(\s*([^,)]*)|\baiohttp\.[\w.]*\(\s*\)\.get\s*\(\s*([^,)]*)",
    )
});
static SSRF_GUARD: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)['"]localhost['"]|['"]127\.0\.0\.1['"]|['"]169\.254\.169\.254['"]|['"]0\.0\.0\.0['"]|['"]::1['"]|startsWith\s*\(\s*['"](?:10|127|192\.168|172\.)|startswith\s*\(\s*\(?['"](?:10|127|192\.168|172\.)|\bis_private\b|\bis_loopback\b|\bis_link_local\b|\bisPrivate\b|\bisLoopback\b|private[_-]?(?:ip|range|address|network)|blocked_?hosts|deny_?list|block_?list"#,
    )
});
static DNS_LOOKUP: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\bdns(?:\.promises)?\.(?:lookup|resolve4?|resolve6)\b|\bdns\.promises\b|\bsocket\.(?:gethostbyname|getaddrinfo)\b|\bgetaddrinfo\s*\(|\bdns\.resolver\b",
    )
});
static MAPPED_V6: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)::ffff|ipv4_mapped|ipv4mapped|toIPv4Address|isIPv4MappedAddress|ipv4[_-]?mapped|is_ipv4_mapped",
    )
});
static PINNED_CONNECT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\blookup\s*:|\bcreateConnection\b|ssrf-req-filter|request-filtering-agent|ssrf_?protect|advocate|safe_?request|pinned|\bServerHostname\b",
    )
});

static JS_EVAL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?:^|[^.\w$])eval\s*\(\s*([^,)]*)|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)?Context\s*\(|\bvm\.Script\s*\(",
    )
});
static PY_EVAL: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:^|[^.\w])(?:eval|exec)\s*\(\s*([^,)]*)"));

/// True if a captured call argument is a plain string literal (no interpolation).
fn is_literal(arg: &str) -> bool {
    let a = arg.trim();
    if a.is_empty() {
        return true;
    }
    let first = a.chars().next().unwrap_or(' ');
    let quoted = matches!(first, '\'' | '"')
        && a.ends_with(first)
        && !a[1..a.len().saturating_sub(1)].contains(first);
    let template = first == '`' && a.ends_with('`') && !a.contains("${");
    let py_plain = (a.starts_with("r'")
        || a.starts_with("r\"")
        || a.starts_with("b'")
        || a.starts_with("b\""))
        && !a.contains('{');
    quoted || template || py_plain
}

/// Very rough check for string building in an argument.
fn is_dynamic_string(arg: &str) -> bool {
    let a = arg.trim();
    a.contains("${")
        || a.contains(" + ")
        || a.contains("+ ")
        || (a.starts_with("f\"") || a.starts_with("f'"))
        || a.contains(".format(")
        || a.contains("% ")
        || a.contains("%(")
}

fn is_comment(line: &str, lang: Lang) -> bool {
    let t = line.trim_start();
    match lang {
        Lang::Js => t.starts_with("//") || t.starts_with("/*") || t.starts_with('*'),
        Lang::Py => t.starts_with('#'),
    }
}

struct FileCtx<'a> {
    path: &'a Path,
    text: &'a str,
    lang: Lang,
    /// Lines of `text`, for O(1) lookup by line number.
    lines: Vec<&'a str>,
    /// Byte offset at which each line starts.
    starts: Vec<usize>,
    out: Vec<Finding>,
}

impl<'a> FileCtx<'a> {
    fn new(path: &'a Path, text: &'a str, lang: Lang) -> Self {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        FileCtx {
            path,
            text,
            lang,
            lines: text.lines().collect(),
            starts,
            out: Vec::new(),
        }
    }

    /// 1-based line number of a byte offset.
    fn line(&self, offset: usize) -> usize {
        match self.starts.binary_search(&offset) {
            Ok(i) => i + 1,
            Err(i) => i,
        }
    }

    fn push(&mut self, rule: &'static str, severity: Severity, line: usize, msg: String) {
        let snippet = self.lines.get(line - 1).copied().unwrap_or_default().trim();
        self.out.push(
            Finding::new(rule, severity, msg, Location::file(self.path))
                .with_evidence(excerpt(snippet, 120))
                .at_line(line),
        );
    }

    fn is_comment_at(&self, line: usize) -> bool {
        self.lines
            .get(line - 1)
            .is_some_and(|l| is_comment(l, self.lang) || l.len() > 1000)
    }
}

/// Scan a single source file.
pub fn scan_file(path: &Path, text: &str) -> Vec<Finding> {
    let Some(lang) = lang_of(path) else {
        return Vec::new();
    };
    let mut ctx = FileCtx::new(path, text, lang);
    command_injection(&mut ctx);
    path_traversal(&mut ctx);
    ssrf(&mut ctx);
    code_eval(&mut ctx);
    ctx.out.sort_by_key(|f| f.location.line);
    ctx.out
}

fn command_injection(ctx: &mut FileCtx<'_>) {
    let text = ctx.text;
    let mut hits: Vec<(usize, String)> = Vec::new();
    let mut add = |ctx: &FileCtx<'_>, off: usize, msg: &str| {
        let line = ctx.line(off);
        if !ctx.is_comment_at(line) && !hits.iter().any(|(l, _)| *l == line) {
            hits.push((line, msg.to_string()));
        }
    };
    match ctx.lang {
        Lang::Js => {
            for cap in JS_EXEC.captures_iter(text) {
                let whole = cap.get(0).expect("match");
                let before = &text[..whole.start()];
                // Skip `regex.exec(...)` and other method calls named exec.
                if before.ends_with('.')
                    && !before.ends_with("child_process.")
                    && !before.ends_with("cp.")
                {
                    continue;
                }
                if !is_literal(&cap[1]) {
                    let msg = if is_dynamic_string(&cap[1]) {
                        "shell command built by string interpolation is passed to exec()"
                    } else {
                        "non-constant command string is passed to exec() (runs through a shell)"
                    };
                    add(ctx, whole.start(), msg);
                }
            }
            for m in JS_SHELL_TRUE.find_iter(text) {
                add(ctx, m.start(), "process spawned with `shell: true`");
            }
        }
        Lang::Py => {
            for m in PY_SHELL_TRUE.find_iter(text) {
                add(ctx, m.start(), "subprocess call with `shell=True`");
            }
            for re in [&*PY_OS_SYSTEM, &*PY_GETOUTPUT] {
                for cap in re.captures_iter(text) {
                    if !is_literal(&cap[1]) {
                        add(
                            ctx,
                            cap.get(0).expect("match").start(),
                            "non-constant command passed to a shell-backed API (os.system/os.popen/getoutput)",
                        );
                    }
                }
            }
        }
    }
    for (line, msg) in hits {
        ctx.push("MCP101", Severity::High, line, msg);
    }
}

fn path_traversal(ctx: &mut FileCtx<'_>) {
    let (re, contain) = match ctx.lang {
        Lang::Js => (&*JS_PATH, &*JS_CONTAIN),
        Lang::Py => (&*PY_PATH, &*PY_CONTAIN),
    };
    if contain.is_match(ctx.text) {
        return;
    }
    let lines: Vec<usize> = re
        .find_iter(ctx.text)
        .map(|m| ctx.line(m.start()))
        .filter(|l| !ctx.is_comment_at(*l))
        .collect();
    let mut last = 0;
    for line in lines {
        if line == last {
            continue;
        }
        last = line;
        ctx.push(
            "MCP102",
            Severity::Medium,
            line,
            "filesystem path derived from input with no containment check (realpath/startsWith) anywhere in this file".into(),
        );
    }
}

fn ssrf(ctx: &mut FileCtx<'_>) {
    let text = ctx.text;
    let fetch_re = match ctx.lang {
        Lang::Js => &*JS_FETCH,
        Lang::Py => &*PY_FETCH,
    };
    let fetches: Vec<usize> = fetch_re
        .captures_iter(text)
        .filter(|cap| {
            let arg = cap
                .iter()
                .skip(1)
                .flatten()
                .next()
                .map(|m| m.as_str())
                .unwrap_or_default();
            !is_literal(arg) && INPUT_ARG.is_match(arg) && !has_fixed_origin(arg)
        })
        .map(|cap| ctx.line(cap.get(0).expect("match").start()))
        .filter(|l| !ctx.is_comment_at(*l))
        .collect();
    let has_http_client = match ctx.lang {
        Lang::Js => !is_frontend_file(ctx.path),
        Lang::Py => ["requests", "httpx", "urllib", "aiohttp"]
            .iter()
            .any(|m| text.contains(m)),
    };
    if fetches.is_empty() || !has_http_client {
        return;
    }
    if let Some(guard) = SSRF_GUARD.find(text) {
        let guard_line = ctx.line(guard.start());
        if PINNED_CONNECT.is_match(text) {
            return;
        }
        if DNS_LOOKUP.is_match(text) {
            ctx.push(
                "MCP104",
                Severity::Medium,
                guard_line,
                "SSRF guard resolves/validates the host separately from the request; a second DNS lookup at connect time allows DNS rebinding".into(),
            );
        } else if !MAPPED_V6.is_match(text) {
            ctx.push(
                "MCP104",
                Severity::Low,
                guard_line,
                "SSRF guard compares hostnames/strings; check it also rejects IPv4-mapped IPv6 (::ffff:127.0.0.1), alternate IP notations and names that resolve to internal addresses".into(),
            );
        }
        return;
    }
    let mut last = 0;
    for line in fetches {
        if line == last {
            continue;
        }
        last = line;
        ctx.push(
            "MCP103",
            Severity::Medium,
            line,
            "outbound request to a non-constant URL and no private-address filtering in this file"
                .into(),
        );
    }
}

fn code_eval(ctx: &mut FileCtx<'_>) {
    let re = match ctx.lang {
        Lang::Js => &*JS_EVAL,
        Lang::Py => &*PY_EVAL,
    };
    let text = ctx.text;
    let mut lines = Vec::new();
    for cap in re.captures_iter(text) {
        if let Some(arg) = cap.get(1)
            && is_literal(arg.as_str())
        {
            continue;
        }
        let line = ctx.line(cap.get(0).expect("match").start());
        if !ctx.is_comment_at(line) && !lines.contains(&line) {
            lines.push(line);
        }
    }
    for line in lines {
        ctx.push(
            "MCP105",
            Severity::High,
            line,
            "dynamic code evaluation on a non-constant value".into(),
        );
    }
}

/// Walk a directory (or take a single file) and scan every supported source file.
pub fn scan_path(root: &Path) -> std::io::Result<(Vec<Finding>, usize)> {
    let mut findings = Vec::new();
    let mut files = 0;
    if root.is_file() {
        let text = std::fs::read_to_string(root)?;
        return Ok((scan_file(root, &text), 1));
    }
    if !root.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{}: no such file or directory", root.display()),
        ));
    }
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !(e.file_type().is_dir()
                    && e.file_name()
                        .to_str()
                        .is_some_and(|n| SKIP_DIRS.contains(&n)))
        });
    let mut paths: Vec<PathBuf> = walker
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_type().is_file() && lang_of(e.path()).is_some() && !is_test_file(e.path())
        })
        .map(|e| e.into_path())
        .collect();
    paths.sort();
    for path in paths {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        files += 1;
        findings.extend(scan_file(&path, &text));
    }
    Ok((findings, files))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_detection() {
        assert!(is_literal("'ls -la'"));
        assert!(is_literal("`git status`"));
        assert!(!is_literal("`git log ${ref}`"));
        assert!(!is_literal("cmd"));
        assert!(!is_literal("f\"ls {path}\""));
    }

    #[test]
    fn fixed_origin_urls() {
        assert!(has_fixed_origin("`https://api.example.com/${args.id}`"));
        assert!(has_fixed_origin("`${apiUrl}/auth/login`"));
        assert!(!has_fixed_origin("`${args.url}/x`"));
        assert!(!has_fixed_origin("args.url"));
    }

    #[test]
    fn test_files_are_recognised() {
        assert!(is_test_file(Path::new("a/foo.spec.ts")));
        assert!(is_test_file(Path::new("test_server.py")));
        assert!(!is_test_file(Path::new("server.ts")));
    }

    #[test]
    fn regex_exec_is_not_command_execution() {
        let f = scan_file(
            Path::new("a.ts"),
            "const m = /x/.exec(input);\nconst n = re.exec(s);\n",
        );
        assert!(f.iter().all(|f| f.rule_id != "MCP101"), "{f:?}");
    }

    #[test]
    fn literal_first_argument_with_options_is_not_flagged() {
        let src = "execSync('npx sequelize-cli db:migrate', { stdio: 'inherit' });\nawait page.$$eval(sel, fn);\n";
        let f = scan_file(Path::new("a.js"), src);
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn comments_are_ignored() {
        let f = scan_file(Path::new("a.py"), "# os.system(cmd)\n");
        assert!(f.is_empty());
    }
}
