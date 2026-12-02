//! Parsing of MCP client configuration files and tool metadata dumps.

use crate::jsonc;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// Which client a configuration file appears to belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKind {
    ClaudeDesktop,
    Cursor,
    VsCode,
    ClaudeCode,
    Windsurf,
    Gemini,
    Generic,
}

impl ConfigKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ConfigKind::ClaudeDesktop => "claude-desktop",
            ConfigKind::Cursor => "cursor",
            ConfigKind::VsCode => "vscode",
            ConfigKind::ClaudeCode => "claude-code",
            ConfigKind::Windsurf => "windsurf",
            ConfigKind::Gemini => "gemini",
            ConfigKind::Generic => "generic",
        }
    }

    /// Guess the client from the file path.
    pub fn from_path(path: &Path) -> Self {
        let file = path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or_default();
        let parent = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|f| f.to_str())
            .unwrap_or_default();
        match (parent, file) {
            (_, "claude_desktop_config.json") => ConfigKind::ClaudeDesktop,
            (".cursor", "mcp.json") => ConfigKind::Cursor,
            (".vscode", "mcp.json") | ("User", "mcp.json") => ConfigKind::VsCode,
            (_, ".mcp.json") | (_, ".claude.json") => ConfigKind::ClaudeCode,
            (_, "mcp_config.json") => ConfigKind::Windsurf,
            (".gemini", "settings.json") => ConfigKind::Gemini,
            _ => ConfigKind::Generic,
        }
    }
}

impl fmt::Display for ConfigKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A tool advertised by a server (from a `tools/list` dump or inline metadata).
#[derive(Debug, Clone, PartialEq)]
pub struct Tool {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Option<Value>,
    /// File the tool metadata came from.
    pub origin: PathBuf,
}

/// One MCP server definition.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Server {
    pub name: String,
    pub origin: PathBuf,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub url: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub transport: Option<String>,
    pub auto_approve: Vec<String>,
    pub trust: bool,
    pub disabled: bool,
    /// Server-level instructions or description, if known.
    pub instructions: Option<String>,
    pub tools: Vec<Tool>,
}

impl Server {
    /// Base name of the launched executable, without directory or Windows suffix.
    pub fn program(&self) -> Option<String> {
        self.command.as_deref().map(program_name)
    }

    /// `command` followed by `args`.
    pub fn argv(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.command.iter().map(String::as_str).collect();
        v.extend(self.args.iter().map(String::as_str));
        v
    }
}

/// Lower-cased base name of an executable path (`/usr/bin/npx.cmd` -> `npx`).
pub fn program_name(command: &str) -> String {
    let base = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let lower = base.to_ascii_lowercase();
    for suffix in [".exe", ".cmd", ".bat", ".ps1"] {
        if let Some(stripped) = lower.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    lower
}

/// A parsed configuration file.
#[derive(Debug, Clone)]
pub struct ConfigFile {
    pub path: PathBuf,
    pub kind: ConfigKind,
    /// Original file contents, used for line resolution.
    pub text: String,
    pub servers: Vec<Server>,
}

/// Errors raised while loading inputs.
#[derive(Debug)]
pub enum LoadError {
    Io(PathBuf, std::io::Error),
    Json(PathBuf, serde_json::Error),
    NoServers(PathBuf),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Io(p, e) => write!(f, "{}: {e}", p.display()),
            LoadError::Json(p, e) => write!(f, "{}: invalid JSON: {e}", p.display()),
            LoadError::NoServers(p) => write!(
                f,
                "{}: no MCP server definitions found (expected `mcpServers` or `servers`)",
                p.display()
            ),
        }
    }
}

impl std::error::Error for LoadError {}

/// Read a JSON or JSONC file.
pub fn read_json(path: &Path) -> Result<(String, Value), LoadError> {
    let text = std::fs::read_to_string(path).map_err(|e| LoadError::Io(path.to_path_buf(), e))?;
    let value = serde_json::from_str(&jsonc::strip(&text))
        .map_err(|e| LoadError::Json(path.to_path_buf(), e))?;
    Ok((text, value))
}

/// Load and parse a client configuration file.
pub fn load_config(path: &Path) -> Result<ConfigFile, LoadError> {
    let (text, value) = read_json(path)?;
    let servers = parse_servers(&value, path);
    if servers.is_empty() && !has_server_container(&value) {
        return Err(LoadError::NoServers(path.to_path_buf()));
    }
    Ok(ConfigFile {
        path: path.to_path_buf(),
        kind: ConfigKind::from_path(path),
        text,
        servers,
    })
}

fn has_server_container(v: &Value) -> bool {
    v.get("mcpServers").is_some()
        || v.get("servers").is_some()
        || v.pointer("/mcp/servers").is_some()
}

/// Extract every server definition from a parsed configuration document.
///
/// Supported layouts:
/// - `{"mcpServers": {...}}` (Claude Desktop, Cursor, Claude Code, Windsurf, Gemini, Cline)
/// - `{"servers": {...}}` (VS Code `mcp.json`)
/// - `{"mcp": {"servers": {...}}}` (VS Code `settings.json`)
/// - `{"projects": {"<dir>": {"mcpServers": {...}}}}` (Claude Code `~/.claude.json`)
pub fn parse_servers(root: &Value, origin: &Path) -> Vec<Server> {
    let mut out = Vec::new();
    let mut containers: Vec<&Map<String, Value>> = Vec::new();
    for ptr in ["/mcpServers", "/servers", "/mcp/servers"] {
        if let Some(Value::Object(m)) = root.pointer(ptr) {
            containers.push(m);
        }
    }
    if let Some(Value::Object(projects)) = root.get("projects") {
        for project in projects.values() {
            if let Some(Value::Object(m)) = project.get("mcpServers") {
                containers.push(m);
            }
        }
    }
    for map in containers {
        for (name, def) in map {
            if let Value::Object(def) = def {
                out.push(parse_server(name, def, origin));
            }
        }
    }
    out
}

fn string_map(v: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(Value::Object(m)) = v {
        for (k, v) in m {
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            };
            out.insert(k.clone(), s);
        }
    }
    out
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| match x {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn parse_server(name: &str, def: &Map<String, Value>, origin: &Path) -> Server {
    let str_field = |k: &str| def.get(k).and_then(Value::as_str).map(str::to_string);
    let mut command = str_field("command");
    let mut args = string_list(def.get("args"));
    // Some users write the whole command line into `command`.
    if let Some(cmd) = &command
        && args.is_empty()
        && cmd.contains(' ')
        && !Path::new(cmd).exists()
    {
        let mut parts = cmd.split_whitespace().map(str::to_string);
        let first = parts.next();
        args = parts.collect();
        command = first;
    }
    let url = str_field("url")
        .or_else(|| str_field("serverUrl"))
        .or_else(|| str_field("httpUrl"));
    let mut auto_approve = string_list(def.get("alwaysAllow"));
    auto_approve.extend(string_list(def.get("autoApprove")));
    let tools = match def.get("tools") {
        Some(v) => parse_tools(v, origin),
        None => Vec::new(),
    };
    Server {
        name: name.to_string(),
        origin: origin.to_path_buf(),
        command,
        args,
        env: string_map(def.get("env")),
        url,
        headers: string_map(def.get("headers")),
        transport: str_field("type").or_else(|| str_field("transport")),
        auto_approve,
        trust: def.get("trust").and_then(Value::as_bool).unwrap_or(false),
        disabled: def
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        instructions: str_field("instructions").or_else(|| str_field("description")),
        tools,
    }
}

/// Parse a list of tools (`[{"name": ..., "description": ..., "inputSchema": ...}]`).
pub fn parse_tools(v: &Value, origin: &Path) -> Vec<Tool> {
    let Value::Array(items) = v else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|t| {
            let name = t.get("name")?.as_str()?.to_string();
            Some(Tool {
                name,
                description: t
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                input_schema: t
                    .get("inputSchema")
                    .or_else(|| t.get("input_schema"))
                    .or_else(|| t.get("parameters"))
                    .cloned(),
                origin: origin.to_path_buf(),
            })
        })
        .collect()
}

/// Tool metadata for one server, loaded from a `--tools` file.
#[derive(Debug, Clone)]
pub struct ToolSet {
    pub server: String,
    pub instructions: Option<String>,
    pub tools: Vec<Tool>,
}

/// A loaded `--tools` file.
#[derive(Debug, Clone)]
pub struct ToolsFile {
    pub path: PathBuf,
    pub text: String,
    pub sets: Vec<ToolSet>,
}

/// Load a tool metadata file.
///
/// Accepted shapes:
/// - a `tools/list` result: `{"tools": [...]}` (optionally with `instructions`)
/// - a JSON-RPC response: `{"result": {"tools": [...]}}`
/// - a bare array of tools
/// - a map of server name to any of the above
///
/// For single-server shapes the server name is taken from a top-level
/// `server`/`name` field, falling back to the file stem.
pub fn load_tools(path: &Path) -> Result<ToolsFile, LoadError> {
    let (text, value) = read_json(path)?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("tools")
        .trim_end_matches(".tools")
        .to_string();
    let mut sets = Vec::new();
    if let Some(set) = tool_set(&value, path, None) {
        let server = value
            .get("server")
            .or_else(|| value.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or(stem);
        sets.push(ToolSet { server, ..set });
    } else if let Value::Object(map) = &value {
        for (name, v) in map {
            if let Some(set) = tool_set(v, path, Some(name)) {
                sets.push(set);
            }
        }
    }
    if sets.is_empty() {
        return Err(LoadError::NoServers(path.to_path_buf()));
    }
    Ok(ToolsFile {
        path: path.to_path_buf(),
        text,
        sets,
    })
}

fn tool_set(v: &Value, path: &Path, name: Option<&str>) -> Option<ToolSet> {
    let inner = v.get("result").unwrap_or(v);
    let tools_value = match inner {
        Value::Array(_) => inner,
        Value::Object(_) => inner.get("tools")?,
        _ => return None,
    };
    if !tools_value.is_array() {
        return None;
    }
    Some(ToolSet {
        server: name.unwrap_or_default().to_string(),
        instructions: inner
            .get("instructions")
            .and_then(Value::as_str)
            .map(str::to_string),
        tools: parse_tools(tools_value, path),
    })
}

/// Return the user's home directory from the environment.
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// Well-known configuration locations, relative to the home directory or the
/// current directory. Only existing files are returned.
pub fn discover(cwd: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(home) = home_dir() {
        for rel in [
            "Library/Application Support/Claude/claude_desktop_config.json",
            ".config/Claude/claude_desktop_config.json",
            "AppData/Roaming/Claude/claude_desktop_config.json",
            ".cursor/mcp.json",
            "Library/Application Support/Code/User/mcp.json",
            ".config/Code/User/mcp.json",
            "AppData/Roaming/Code/User/mcp.json",
            ".codeium/windsurf/mcp_config.json",
            ".gemini/settings.json",
            ".claude.json",
        ] {
            candidates.push(home.join(rel));
        }
    }
    candidates.extend(project_candidates(cwd));
    let mut out: Vec<PathBuf> = Vec::new();
    for c in candidates {
        if c.is_file() && !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// Configuration files that may live inside a project directory.
pub fn project_candidates(dir: &Path) -> Vec<PathBuf> {
    [
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".mcp.json",
        "mcp.json",
        "claude_desktop_config.json",
        ".gemini/settings.json",
    ]
    .iter()
    .map(|rel| dir.join(rel))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn program_name_strips_path_and_suffix() {
        assert_eq!(program_name("/usr/local/bin/npx"), "npx");
        assert_eq!(program_name(r"C:\Program Files\nodejs\NPX.CMD"), "npx");
        assert_eq!(program_name("uvx"), "uvx");
    }

    #[test]
    fn parses_all_container_layouts() {
        let v = json!({
            "mcpServers": {"a": {"command": "npx", "args": ["x"]}},
            "servers": {"b": {"type": "http", "url": "https://e.example"}},
            "mcp": {"servers": {"c": {"command": "uvx"}}},
            "projects": {"/p": {"mcpServers": {"d": {"command": "node"}}}}
        });
        let names: Vec<_> = parse_servers(&v, Path::new("x.json"))
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(names, ["a", "b", "c", "d"]);
    }

    #[test]
    fn splits_command_line_in_command_field() {
        let v = json!({"mcpServers": {"a": {"command": "npx -y some-pkg"}}});
        let s = &parse_servers(&v, Path::new("x.json"))[0];
        assert_eq!(s.command.as_deref(), Some("npx"));
        assert_eq!(s.args, ["-y", "some-pkg"]);
    }

    #[test]
    fn reads_auto_approve_and_trust() {
        let v = json!({"mcpServers": {"a": {"command": "x", "alwaysAllow": ["t1"], "autoApprove": ["t2"], "trust": true}}});
        let s = &parse_servers(&v, Path::new("x.json"))[0];
        assert_eq!(s.auto_approve, ["t1", "t2"]);
        assert!(s.trust);
    }

    #[test]
    fn kind_from_path() {
        assert_eq!(
            ConfigKind::from_path(Path::new("/a/.cursor/mcp.json")),
            ConfigKind::Cursor
        );
        assert_eq!(
            ConfigKind::from_path(Path::new("/a/.vscode/mcp.json")),
            ConfigKind::VsCode
        );
        assert_eq!(
            ConfigKind::from_path(Path::new("claude_desktop_config.json")),
            ConfigKind::ClaudeDesktop
        );
    }
}
