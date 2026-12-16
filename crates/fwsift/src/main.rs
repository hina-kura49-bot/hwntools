#![forbid(unsafe_code)]

use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use fwsift::output::{self, HumanOptions};
use fwsift::rules::RULES;
use fwsift::{scan_image, scan_rootfs, Options, ScanResult, Severity};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Human,
    Json,
    Sarif,
    Cyclonedx,
}

/// Offline quick-check scanner for extracted embedded/IoT firmware.
///
/// TARGET is an extracted root filesystem (e.g. binwalk's squashfs-root or an
/// unblob output directory). If TARGET is a regular file it is treated as a raw
/// image and only signature triage is performed.
#[derive(Debug, Parser)]
#[command(name = "fwsift", version, about, long_about)]
struct Cli {
    /// Extracted rootfs directory, or a raw firmware image file
    #[arg(required_unless_present = "list_rules")]
    target: Option<PathBuf>,

    /// Raw firmware image to triage alongside the rootfs (signatures, bootargs, versions)
    #[arg(long, value_name = "FILE")]
    image: Option<PathBuf>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = Format::Human)]
    format: Format,

    /// Shorthand for --format json
    #[arg(long, conflicts_with_all = ["format", "sarif"])]
    json: bool,

    /// Shorthand for --format sarif
    #[arg(long, conflicts_with_all = ["format", "json"])]
    sarif: bool,

    /// Write the report to FILE instead of stdout
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Additionally write a CycloneDX 1.5 SBOM to FILE
    #[arg(long, value_name = "FILE")]
    sbom: Option<PathBuf>,

    /// Query api.osv.dev for known vulnerabilities (sends component names and versions over the network)
    #[arg(long)]
    osv: bool,

    /// Exit with status 1 if any finding is at or above this severity
    #[arg(long, value_name = "SEVERITY")]
    fail_on: Option<Severity>,

    /// Hide findings below this severity (default: low for human output, info otherwise)
    #[arg(long, value_name = "SEVERITY")]
    min_severity: Option<Severity>,

    /// List every occurrence in the human report instead of the first 10 per rule
    #[arg(long)]
    all: bool,

    /// Skip content checks for files larger than this many MiB
    #[arg(long, value_name = "MIB", default_value_t = 64)]
    max_file_size: u64,

    /// Report the absolute path of the scan root (JSON `rootfs`, SARIF `originalUriBaseIds`)
    /// instead of the path as given on the command line
    #[arg(long)]
    absolute_paths: bool,

    /// Disable ANSI colours
    #[arg(long)]
    no_color: bool,

    /// Print the rule table and exit
    #[arg(long)]
    list_rules: bool,
}

fn list_rules() {
    println!("{:<9} {:<9} {:<12} TITLE", "ID", "SEVERITY", "CATEGORY");
    for r in RULES {
        println!(
            "{:<9} {:<9} {:<12} {}",
            r.id, r.severity, r.category, r.title
        );
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn run(cli: Cli) -> Result<ExitCode> {
    if cli.list_rules {
        list_rules();
        return Ok(ExitCode::SUCCESS);
    }
    let target = cli.target.clone().expect("clap enforces target");
    let format = if cli.json {
        Format::Json
    } else if cli.sarif {
        Format::Sarif
    } else {
        cli.format
    };
    let opts = Options {
        max_file_size: cli.max_file_size.saturating_mul(1024 * 1024),
        absolute_paths: cli.absolute_paths,
        ..Options::default()
    };

    let meta = std::fs::metadata(&target)
        .with_context(|| format!("cannot access {}", target.display()))?;
    let mut res = if meta.is_dir() {
        scan_rootfs(&target, &opts)?
    } else if meta.is_file() {
        if cli.image.is_some() {
            bail!("TARGET is a file; pass the rootfs directory as TARGET when using --image");
        }
        let mut r = ScanResult::default();
        scan_image(&target, &mut r)?;
        r
    } else {
        bail!(
            "{} is neither a directory nor a regular file",
            target.display()
        );
    };
    if let Some(img) = &cli.image {
        scan_image(img, &mut res)?;
    }

    if cli.osv {
        eprintln!(
            "fwsift: querying api.osv.dev for {} component(s)...",
            res.components.len()
        );
        match fwsift::osv::query(&mut res.components) {
            Ok(found) => {
                res.findings.extend(found);
                res.sort();
            }
            Err(e) => eprintln!("fwsift: OSV query failed: {e:#}"),
        }
    }

    let failed = cli
        .fail_on
        .is_some_and(|t| res.findings.iter().any(|f| f.severity >= t));

    if let Some(path) = &cli.sbom {
        let bom = output::to_cyclonedx(&res, now());
        std::fs::write(path, serde_json::to_string_pretty(&bom)? + "\n")
            .with_context(|| format!("cannot write {}", path.display()))?;
    }

    let min = cli.min_severity.unwrap_or(if format == Format::Human {
        Severity::Low
    } else {
        Severity::Info
    });
    let text = match format {
        Format::Human => {
            let color = !cli.no_color
                && cli.output.is_none()
                && std::env::var_os("NO_COLOR").is_none()
                && std::io::stdout().is_terminal();
            output::to_human(
                &res,
                &HumanOptions {
                    color,
                    per_rule_limit: if cli.all { 0 } else { 10 },
                    min_severity: min,
                },
            )
        }
        other => {
            res.findings.retain(|f| f.severity >= min);
            let v = match other {
                Format::Json => output::to_json(&res),
                Format::Sarif => output::to_sarif(&res),
                _ => output::to_cyclonedx(&res, now()),
            };
            serde_json::to_string_pretty(&v)? + "\n"
        }
    };
    match &cli.output {
        Some(p) => {
            std::fs::write(p, text).with_context(|| format!("cannot write {}", p.display()))?
        }
        None => {
            let mut out = std::io::stdout().lock();
            // Ignore broken pipes (e.g. `| head`).
            let _ = out.write_all(text.as_bytes());
        }
    }
    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("fwsift: error: {e:#}");
            ExitCode::from(2)
        }
    }
}
