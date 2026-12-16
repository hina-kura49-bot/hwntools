use clap::{Parser, Subcommand, ValueEnum};
use mcpwarden::finding::{Severity, printable};
use mcpwarden::{ScanError, ScanOptions, config, report, rules};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

/// Heuristic security linter for MCP client configs, tool metadata and server source.
#[derive(Parser, Debug)]
#[command(name = "mcpwarden", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Scan MCP configs, tool metadata and (optionally) server source code.
    Scan(ScanArgs),
    /// List the MCP servers defined in the given (or discovered) configs.
    List {
        /// Config files or project directories. Defaults to well-known locations.
        paths: Vec<PathBuf>,
    },
    /// Print the rule catalogue.
    Rules {
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args, Debug)]
struct ScanArgs {
    /// Config files or project directories. With no inputs at all, well-known
    /// client config locations are discovered automatically.
    paths: Vec<PathBuf>,

    /// Tool metadata file (a saved `tools/list` result). Repeatable.
    #[arg(short, long = "tools", value_name = "FILE")]
    tools: Vec<PathBuf>,

    /// Source directory or file of an MCP server (TS/JS/Python heuristics). Repeatable.
    #[arg(short, long = "source", value_name = "DIR")]
    source: Vec<PathBuf>,

    /// Output format.
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with_all = ["format", "sarif"])]
    json: bool,

    /// Shorthand for `--format sarif`.
    #[arg(long, conflicts_with_all = ["format", "json"])]
    sarif: bool,

    /// Write the report to a file instead of stdout.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Exit with status 1 if any finding is at or above this severity (`none` to always exit 0).
    #[arg(long, value_name = "SEVERITY", default_value = "high", value_parser = parse_fail_on)]
    fail_on: FailOn,

    /// Hide findings below this severity.
    #[arg(long, value_name = "SEVERITY", value_parser = parse_severity)]
    min_severity: Option<Severity>,

    /// Rule IDs to suppress (comma separated or repeated).
    #[arg(long, value_name = "RULE", value_delimiter = ',')]
    ignore: Vec<String>,

    /// Disable ANSI colours in text output.
    #[arg(long)]
    no_color: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Copy, Clone, Debug)]
enum FailOn {
    Never,
    At(Severity),
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    s.parse()
}

fn parse_fail_on(s: &str) -> Result<FailOn, String> {
    if s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("never") {
        Ok(FailOn::Never)
    } else {
        s.parse().map(FailOn::At)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            // Errors quote paths and file contents; keep escape sequences off the terminal.
            eprintln!("mcpwarden: error: {}", printable(&e.to_string()));
            ExitCode::from(2)
        }
    }
}

fn discovered_or(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    if !paths.is_empty() {
        return paths;
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (found, symlinks) = config::discover_with_skipped(&cwd);
    for link in symlinks {
        eprintln!(
            "mcpwarden: warning: {}: skipped, it is a symlink (pass the file itself to scan it)",
            printable(&link.display().to_string())
        );
    }
    found
}

fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Command::Rules { json } => {
            print_rules(json);
            Ok(ExitCode::SUCCESS)
        }
        Command::List { paths } => {
            let lenient = paths.is_empty();
            let opts = ScanOptions {
                configs: discovered_or(paths),
                lenient,
                ..ScanOptions::default()
            };
            let rep = mcpwarden::load(&opts)?;
            print!("{}", report::servers_text(&rep));
            Ok(ExitCode::SUCCESS)
        }
        Command::Scan(args) => scan(args),
    }
}

fn scan(args: ScanArgs) -> Result<ExitCode, Box<dyn std::error::Error>> {
    for id in &args.ignore {
        if rules::rule(id).is_none() {
            return Err(
                format!("unknown rule ID `{id}` in --ignore (see `mcpwarden rules`)").into(),
            );
        }
    }
    let nothing_given = args.paths.is_empty() && args.tools.is_empty() && args.source.is_empty();
    let configs = if nothing_given {
        discovered_or(Vec::new())
    } else {
        args.paths
    };
    if nothing_given && configs.is_empty() {
        return Err(Box::new(ScanError::NothingToScan));
    }
    let opts = ScanOptions {
        configs,
        tools: args.tools,
        sources: args.source,
        ignore: args.ignore,
        min_severity: args.min_severity,
        lenient: nothing_given,
    };
    let rep = mcpwarden::scan(&opts)?;
    let format = if args.json {
        Format::Json
    } else if args.sarif {
        Format::Sarif
    } else {
        args.format
    };
    let to_terminal = args.output.is_none() && std::io::stdout().is_terminal();
    let color = !args.no_color && to_terminal && std::env::var_os("NO_COLOR").is_none();
    let mut rendered = match format {
        Format::Text => report::text(&rep, color),
        Format::Json => report::json(&rep),
        Format::Sarif => report::sarif(&rep),
    };
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    match &args.output {
        Some(path) => std::fs::write(path, rendered)?,
        None => std::io::stdout().write_all(rendered.as_bytes())?,
    }
    let failed = match args.fail_on {
        FailOn::Never => false,
        FailOn::At(threshold) => rep.max_severity().is_some_and(|m| m >= threshold),
    };
    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn print_rules(json: bool) {
    if json {
        let v: Vec<_> = rules::RULES
            .iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "name": r.name,
                    "max_severity": r.severity.as_str(),
                    "scope": r.scope.as_str(),
                    "summary": r.summary,
                    "help": r.help,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return;
    }
    println!(
        "{:<7} {:<29} {:<9} {:<9} SUMMARY",
        "ID", "NAME", "MAX", "SCOPE"
    );
    for r in rules::RULES {
        println!(
            "{:<7} {:<29} {:<9} {:<9} {}",
            r.id,
            r.name,
            r.severity.as_str(),
            r.scope.as_str(),
            r.summary
        );
    }
}
