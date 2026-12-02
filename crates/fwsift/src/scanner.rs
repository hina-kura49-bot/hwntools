//! Walks an extracted root filesystem and dispatches every file to the checks.

use crate::checks::{self, components, elf::HardeningStats, FileCtx};
use crate::finding::Finding;
use crate::image::{self, Signature};
use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct Options {
    /// Files larger than this are skipped for content checks.
    pub max_file_size: u64,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            max_file_size: 64 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Stats {
    pub files: usize,
    pub directories: usize,
    pub symlinks: usize,
    pub skipped_large: usize,
    pub unreadable: usize,
    pub bytes: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct ScanResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<PathBuf>,
    pub findings: Vec<Finding>,
    pub components: Vec<components::Component>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<Signature>,
    pub hardening: HardeningStats,
    pub stats: Stats,
}

impl ScanResult {
    /// Sort findings by severity (desc), then rule, path and line.
    pub fn sort(&mut self) {
        self.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(a.rule_id.cmp(b.rule_id))
                .then(a.path.cmp(&b.path))
                .then(a.line.cmp(&b.line))
        });
        self.findings.dedup();
    }
}

/// Convert an absolute path under `root` into a firmware path like `/etc/shadow`.
fn firmware_path(root: &Path, p: &Path) -> String {
    let rel = p.strip_prefix(root).unwrap_or(p);
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    format!("/{}", parts.join("/"))
}

/// Everything the content checks produced for one file.
#[derive(Default)]
pub struct FileOutput {
    pub findings: Vec<Finding>,
    pub hits: Vec<components::Hit>,
    pub hardening: Option<checks::elf::Hardening>,
}

/// Run every content check on one in-memory file.
pub fn scan_file(rel: &str, data: &[u8]) -> FileOutput {
    let ctx = FileCtx::new(rel, data);
    let mut out = FileOutput::default();
    checks::credentials::check(&ctx, &mut out.findings);
    checks::secrets::check(&ctx, &mut out.findings);
    checks::services::check(&ctx, &mut out.findings);
    checks::update::check(&ctx, &mut out.findings);
    checks::ai_models::check(&ctx, &mut out.findings);
    out.hardening = checks::elf::check(&ctx, &mut out.findings);
    out.hits = components::detect(&ctx);
    out
}

#[cfg(unix)]
fn mode_of(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode())
}

#[cfg(not(unix))]
fn mode_of(_meta: &std::fs::Metadata) -> Option<u32> {
    None
}

/// Scan an extracted root filesystem directory.
pub fn scan_rootfs(root: &Path, opts: &Options) -> Result<ScanResult> {
    let root = root
        .canonicalize()
        .with_context(|| format!("cannot open {}", root.display()))?;
    let mut res = ScanResult {
        rootfs: Some(root.clone()),
        ..Default::default()
    };
    let mut files: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut hits: Vec<components::Hit> = Vec::new();

    // Never follow symlinks: firmware often contains absolute links that would
    // otherwise escape into the analyst's own filesystem.
    for entry in WalkDir::new(&root).follow_links(false).sort_by_file_name() {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                res.stats.unreadable += 1;
                continue;
            }
        };
        let rel = firmware_path(&root, entry.path());
        if rel == "/" {
            continue;
        }
        if let Some(h) = components::from_path(&rel) {
            hits.push(h);
        }
        let ft = entry.file_type();
        if ft.is_symlink() {
            res.stats.symlinks += 1;
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => {
                res.stats.unreadable += 1;
                continue;
            }
        };
        if let Some(mode) = mode_of(&meta) {
            if ft.is_dir() || ft.is_file() {
                checks::perms::check_mode(&rel, mode, ft.is_dir(), &mut res.findings);
            }
        }
        if ft.is_dir() {
            res.stats.directories += 1;
        } else if ft.is_file() {
            res.stats.files += 1;
            res.stats.bytes += meta.len();
            if meta.len() > opts.max_file_size {
                res.stats.skipped_large += 1;
            } else {
                files.push((rel, entry.into_path(), meta.len()));
            }
        }
    }

    let outputs: Vec<Option<FileOutput>> = files
        .par_iter()
        .map(|(rel, abs, _)| std::fs::read(abs).ok().map(|data| scan_file(rel, &data)))
        .collect();

    for o in outputs {
        match o {
            Some(fo) => {
                res.findings.extend(fo.findings);
                hits.extend(fo.hits);
                if let Some(hard) = fo.hardening {
                    res.hardening.add(&hard);
                }
            }
            None => res.stats.unreadable += 1,
        }
    }

    res.components = components::aggregate(hits);
    res.findings
        .extend(components::baseline_findings(&res.components));
    res.sort();
    Ok(res)
}

/// Triage a raw (not extracted) firmware image.
pub fn scan_image(path: &Path, res: &mut ScanResult) -> Result<()> {
    let data = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let label = format!(
        "image:{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    );
    res.image = Some(path.to_path_buf());
    res.signatures = image::scan(&data);
    if let Some(f) = checks::services::scan_bootargs(&label, &data, false) {
        res.findings.push(f);
    }
    let mut hits = components::detect_bytes(&label, &data);
    // Merge with rootfs-derived components, if any.
    for c in &res.components {
        for p in &c.paths {
            if let Some(k) = components::KNOWN.iter().find(|k| k.name == c.name) {
                hits.push(components::Hit {
                    name: k.name,
                    version: c.version.clone(),
                    path: p.clone(),
                });
            }
        }
    }
    let had_rootfs_components: Vec<(String, String)> = res
        .components
        .iter()
        .map(|c| (c.name.clone(), c.version.clone()))
        .collect();
    res.components = components::aggregate(hits);
    let new_only: Vec<_> = res
        .components
        .iter()
        .filter(|c| !had_rootfs_components.contains(&(c.name.clone(), c.version.clone())))
        .cloned()
        .collect();
    res.findings
        .extend(components::baseline_findings(&new_only));
    res.stats.bytes += data.len() as u64;
    res.sort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_paths_are_rooted() {
        let root = Path::new("/tmp/x/squashfs-root");
        assert_eq!(
            firmware_path(root, Path::new("/tmp/x/squashfs-root/etc/shadow")),
            "/etc/shadow"
        );
    }
}
