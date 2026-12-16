//! Walks an extracted root filesystem and dispatches every file to the checks.

use crate::checks::{self, components, elf::HardeningStats, FileCtx};
use crate::finding::{Finding, Sink};
use crate::image::{self, Signature};
use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct Options {
    /// Files larger than this are skipped for content checks.
    pub max_file_size: u64,
    /// Findings kept for the whole scan; the rest are counted in
    /// [`Stats::suppressed_findings`].
    pub max_findings: usize,
    /// Report the canonical absolute path of the scan root instead of the path as given.
    pub absolute_paths: bool,
}

/// Default for [`Options::max_findings`].
pub const MAX_FINDINGS: usize = 50_000;
/// Notes kept for the whole scan.
pub const MAX_NOTES: usize = 200;
/// Files scanned per parallel batch; bounds what is held before the caps apply.
const BATCH: usize = 256;

impl Default for Options {
    fn default() -> Self {
        Options {
            max_file_size: 64 * 1024 * 1024,
            max_findings: MAX_FINDINGS,
            absolute_paths: false,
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
    /// Findings dropped because the scan produced more than the global limit.
    #[serde(skip_serializing_if = "is_zero")]
    pub suppressed_findings: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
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
    /// Remarks about the scan itself: skipped checks, exhausted budgets, suppressed output.
    pub notes: Vec<String>,
    /// Emit the absolute location of the scan root (SARIF `originalUriBaseIds`).
    #[serde(skip)]
    pub absolute_paths: bool,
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

    /// Add findings up to `max` in total; the rest are only counted.
    fn add_findings(&mut self, max: usize, findings: impl IntoIterator<Item = Finding>) {
        for f in findings {
            if self.findings.len() < max {
                self.findings.push(f);
            } else {
                self.stats.suppressed_findings += 1;
            }
        }
    }

    fn add_notes(&mut self, notes: impl IntoIterator<Item = String>, dropped: &mut usize) {
        for n in notes {
            if self.notes.len() < MAX_NOTES {
                self.notes.push(n);
            } else {
                *dropped += 1;
            }
        }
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
    pub notes: Vec<String>,
}

/// Run every content check on one in-memory file.
pub fn scan_file(rel: &str, data: &[u8]) -> FileOutput {
    let ctx = FileCtx::new(rel, data);
    let mut sink = Sink::new();
    checks::credentials::check(&ctx, &mut sink);
    checks::secrets::check(&ctx, &mut sink);
    checks::services::check(&ctx, &mut sink);
    checks::update::check(&ctx, &mut sink);
    checks::ai_models::check(&ctx, &mut sink);
    let hardening = checks::elf::check(&ctx, &mut sink);
    let (findings, notes) = sink.finish();
    FileOutput {
        findings,
        hits: components::detect(&ctx),
        hardening,
        notes,
    }
}

/// What the directory walk saw of a file, checked again on the handle that is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileId {
    pub fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        FileId {
            len: meta.len(),
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
        }
    }
}

/// Read a file found by the walk, refusing anything that is no longer the regular file
/// the walk saw (same device/inode on Unix, same size everywhere).
///
/// The walk does not follow symlinks, but `open` does: if the tree is modified while it
/// is scanned, a path can be swapped for a link to a file outside the root or for a
/// device. Checking the opened handle closes that window for reads. What remains is the
/// `open` call itself (it can block on a FIFO swapped in at that instant); closing that
/// too needs `O_NOFOLLOW | O_NONBLOCK`, which std does not expose portably.
pub fn read_verified(path: &Path, expect: &FileId, max_len: u64) -> std::io::Result<Vec<u8>> {
    let changed = || std::io::Error::other("file changed while it was being scanned");
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || FileId::of(&meta) != *expect {
        return Err(changed());
    }
    let mut data = Vec::with_capacity(usize::try_from(expect.len).unwrap_or(0));
    file.take(max_len.saturating_add(1))
        .read_to_end(&mut data)?;
    if data.len() as u64 > max_len {
        return Err(changed());
    }
    Ok(data)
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
    let canonical = root
        .canonicalize()
        .with_context(|| format!("cannot open {}", root.display()))?;
    let mut res = ScanResult {
        rootfs: Some(if opts.absolute_paths {
            canonical.clone()
        } else {
            root.to_path_buf()
        }),
        absolute_paths: opts.absolute_paths,
        ..Default::default()
    };
    let root = canonical;
    let max = opts.max_findings;
    let mut dropped_notes = 0usize;
    let mut files: Vec<(String, PathBuf, FileId)> = Vec::new();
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
                let mut found = Vec::new();
                checks::perms::check_mode(&rel, mode, ft.is_dir(), &mut found);
                res.add_findings(max, found);
            }
        }
        if ft.is_dir() {
            res.stats.directories += 1;
        } else if ft.is_file() {
            res.stats.files += 1;
            res.stats.bytes = res.stats.bytes.saturating_add(meta.len());
            if meta.len() > opts.max_file_size {
                res.stats.skipped_large += 1;
            } else {
                files.push((rel, entry.into_path(), FileId::of(&meta)));
            }
        }
    }

    // Batches keep the scan parallel while the caps are applied in a fixed order.
    for batch in files.chunks(BATCH) {
        let outputs: Vec<Option<FileOutput>> = batch
            .par_iter()
            .map(|(rel, abs, id)| {
                read_verified(abs, id, opts.max_file_size)
                    .ok()
                    .map(|data| scan_file(rel, &data))
            })
            .collect();
        for o in outputs {
            match o {
                Some(fo) => {
                    res.add_findings(max, fo.findings);
                    res.add_notes(fo.notes, &mut dropped_notes);
                    hits.extend(fo.hits);
                    if let Some(hard) = fo.hardening {
                        res.hardening.add(&hard);
                    }
                }
                None => res.stats.unreadable += 1,
            }
        }
    }

    res.components = components::aggregate(hits);
    let baseline = components::baseline_findings(&res.components);
    res.add_findings(max, baseline);
    if dropped_notes > 0 {
        res.notes
            .push(format!("{dropped_notes} more note(s) suppressed"));
    }
    if res.stats.suppressed_findings > 0 {
        res.notes.push(format!(
            "{} finding(s) suppressed: the scan produced more than {max} findings",
            res.stats.suppressed_findings
        ));
    }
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
    res.stats.bytes = res.stats.bytes.saturating_add(data.len() as u64);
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

    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (rel, content) in files {
            let p = dir.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, content).unwrap();
        }
        dir
    }

    #[test]
    fn total_findings_are_capped_and_the_rest_counted() {
        let passwd: String = (0..30).map(|i| format!("u{i}::0:0::/:/bin/sh\n")).collect();
        let dir = tree(&[("etc/passwd", &passwd), ("etc/passwd.bak", &passwd)]);
        let all = scan_rootfs(dir.path(), &Options::default()).unwrap();
        assert_eq!(all.findings.len(), 120);
        assert_eq!(all.stats.suppressed_findings, 0);
        assert!(all.notes.is_empty());

        let opts = Options {
            max_findings: 50,
            ..Options::default()
        };
        let capped = scan_rootfs(dir.path(), &opts).unwrap();
        assert_eq!(capped.findings.len(), 50);
        assert_eq!(capped.stats.suppressed_findings, 70);
        assert_eq!(
            capped.notes,
            vec!["70 finding(s) suppressed: the scan produced more than 50 findings"]
        );
        // The report is still well-formed in every machine-readable format.
        let json = crate::output::to_json(&capped);
        assert_eq!(json["stats"]["suppressed_findings"], 70);
        let sarif = crate::output::to_sarif(&capped);
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 50);
    }

    #[test]
    fn the_scan_root_is_reported_as_given_unless_absolute_paths_is_set() {
        let dir = tree(&[("etc/hostname", "x\n")]);
        let res = scan_rootfs(dir.path(), &Options::default()).unwrap();
        assert_eq!(res.rootfs.as_deref(), Some(dir.path()));
        let opts = Options {
            absolute_paths: true,
            ..Options::default()
        };
        let res = scan_rootfs(dir.path(), &opts).unwrap();
        assert_eq!(res.rootfs, Some(dir.path().canonicalize().unwrap()));
    }

    #[test]
    fn read_verified_rejects_files_that_changed_after_the_walk() {
        let dir = tree(&[
            ("a", "walked"),
            ("b", "other file, different inode and size"),
        ]);
        let a = dir.path().join("a");
        let id = FileId::of(&std::fs::symlink_metadata(&a).unwrap());
        assert_eq!(read_verified(&a, &id, 1 << 20).unwrap(), b"walked");

        // Grown past the limit that applied when it was listed.
        assert!(read_verified(&a, &id, 3).is_err());

        // Replaced by a different file of another size.
        std::fs::remove_file(&a).unwrap();
        std::fs::write(&a, "longer than before").unwrap();
        assert!(read_verified(&a, &id, 1 << 20).is_err());

        // Replaced by a symlink to a file of the same size: caught by device/inode.
        #[cfg(unix)]
        {
            std::fs::write(dir.path().join("c"), "WALKED").unwrap();
            std::fs::remove_file(&a).unwrap();
            std::os::unix::fs::symlink(dir.path().join("c"), &a).unwrap();
            assert!(read_verified(&a, &id, 1 << 20).is_err());
            // ... and a directory or FIFO behind the path is not a regular file.
            std::fs::remove_file(&a).unwrap();
            std::fs::create_dir(&a).unwrap();
            assert!(read_verified(&a, &id, 1 << 20).is_err());
        }
    }
}
