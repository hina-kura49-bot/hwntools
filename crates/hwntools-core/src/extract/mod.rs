//! The built-in firmware extractor: carves and unpacks what it recognises in an image (uImage,
//! gzip/xz/LZMA/bzip2 streams, FDT/FIT blobs, kernel configs, U-Boot environments, tar, cpio
//! and ZIP archives) and hands SquashFS, UBI and JFFS2 to external tools when they are
//! installed.
//!
//! Unlike the rest of the crate this module writes files. Every path goes through
//! [`safe::safe_join`] / [`safe::safe_dir`], and the work is bounded by [`Limits`]: bytes
//! written and inflated, files created, nesting depth, failed decompression attempts, and
//! wall-clock time. One [`Extractor`] keeps one set of budgets across many calls.

pub mod pystr;
pub mod safe;
pub mod stream;
pub mod tar;
pub mod zip;

mod external;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use memchr::memmem;

use crate::crc::crc32;
use crate::signatures::{builtin_signatures, find_signatures, Match};
use pystr::{fmt_g, latin1, repr_str, utf8_replace};
use safe::{mkdir_p, os_name, safe_dir, safe_join, UnsafePath};
use stream::{Decoder, Kind, Step};

/// Bounds for the extractor (see the Python `Limits` dataclass for the meaning of each).
#[derive(Clone, Debug)]
pub struct Limits {
    pub max_total: i64,
    pub max_stream: i64,
    pub max_depth: i64,
    pub max_files: i64,
    pub max_ratio: i64,
    pub max_decompressed: i64,
    pub max_seconds: Option<f64>,
    pub max_failed_streams: i64,
    pub max_env_candidates: i64,
    pub max_signatures: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_total: 2 * 1024 * 1024 * 1024,
            max_stream: 512 * 1024 * 1024,
            max_depth: 6,
            max_files: 200_000,
            max_ratio: 1000,
            max_decompressed: 4 * 1024 * 1024 * 1024,
            max_seconds: Some(600.0),
            max_failed_streams: 1000,
            max_env_candidates: 256,
            max_signatures: 250_000,
        }
    }
}

/// Why an extraction stopped.
#[derive(Debug)]
pub enum Error {
    /// `UnsafePathError`: a name or directory would leave the output directory.
    Unsafe(String),
    /// `ExtractionLimitError`: a budget is used up.
    Limit(String),
    /// An `OSError`, with the path it concerns.
    Io(io::Error, Option<PathBuf>),
    /// An `OSError` from creating the symlink `link` to `target`.
    Link(io::Error, Vec<u8>, PathBuf),
    /// A `ValueError` (a symlink target with a NUL byte).
    Value(String),
    /// The host asked to stop (for instance a pending `KeyboardInterrupt`).
    Interrupted,
}

impl From<UnsafePath> for Error {
    fn from(e: UnsafePath) -> Self {
        Error::Unsafe(e.0)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unsafe(m) | Error::Limit(m) => f.write_str(m),
            Error::Io(e, Some(p)) => write!(f, "{e}: {}", p.display()),
            Error::Io(e, None) => write!(f, "{e}"),
            Error::Link(e, target, link) => write!(
                f,
                "{e}: {} -> {}",
                String::from_utf8_lossy(target),
                link.display()
            ),
            Error::Value(m) => f.write_str(m),
            Error::Interrupted => f.write_str("interrupted"),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
    move |e| Error::Io(e, Some(path.to_path_buf()))
}

/// What the extractor needs from its caller.
pub trait Host {
    /// Locate an external program on `PATH`, or `None`.
    fn which(&mut self, tool: &str) -> Option<PathBuf>;
    /// Called regularly; returning `false` stops the extraction with [`Error::Interrupted`].
    fn keep_going(&mut self) -> bool {
        true
    }
}

/// A host without external tools.
pub struct NoTools;

impl Host for NoTools {
    fn which(&mut self, _tool: &str) -> Option<PathBuf> {
        None
    }
}

/// The external extractors: signature name -> (program, package to install).
const EXTERNAL: [(&str, &str, &str); 3] = [
    ("squashfs", "unsquashfs", "squashfs-tools"),
    (
        "ubi",
        "ubireader_extract_files",
        "ubi_reader (pip install ubi_reader)",
    ),
    ("jffs2", "jefferson", "jefferson (pip install jefferson)"),
];

const ENV_SIZES: [usize; 7] = [0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000];

/// The extractor and its budgets.
pub struct Extractor {
    pub outdir: PathBuf,
    pub limits: Limits,
    /// Timeout for each external tool, in seconds.
    pub timeout: f64,
    pub written: i64,
    pub files: i64,
    pub decompressed: i64,
    pub failed_streams: i64,
    pub env_candidates: i64,
    /// Problems found since the last [`Extractor::take_messages`].
    pub warnings: Vec<String>,
    /// Plain information since the last [`Extractor::take_messages`].
    pub notes: Vec<String>,
    /// Packages that would have extracted more.
    pub missing_tools: BTreeSet<String>,
    entries: i64,
    started: Option<Instant>,
    warned: HashSet<&'static str>,
}

/// `{size}` for messages, like Python prints an int.
fn int_text(n: i128) -> String {
    n.to_string()
}

impl Extractor {
    pub fn new(outdir: PathBuf, limits: Limits, timeout: f64) -> Self {
        Extractor {
            outdir,
            limits,
            timeout,
            written: 0,
            files: 0,
            decompressed: 0,
            failed_streams: 0,
            env_candidates: 0,
            warnings: Vec::new(),
            notes: Vec::new(),
            missing_tools: BTreeSet::new(),
            entries: 0,
            started: None,
            warned: HashSet::new(),
        }
    }

    /// The warnings and notes collected so far (and forget them).
    pub fn take_messages(&mut self) -> (Vec<String>, Vec<String>) {
        (
            std::mem::take(&mut self.warnings),
            std::mem::take(&mut self.notes),
        )
    }

    // ---------------------------------------------------------------- accounting

    fn account(&mut self, n: usize, files: i64) -> Result<()> {
        self.written = self
            .written
            .saturating_add(i64::try_from(n).unwrap_or(i64::MAX));
        self.files += files;
        if self.written > self.limits.max_total {
            return Err(Error::Limit(format!(
                "extraction exceeded {} bytes",
                self.limits.max_total
            )));
        }
        if self.files + self.entries > self.limits.max_files {
            return Err(Error::Limit(format!(
                "extraction exceeded {} files",
                self.limits.max_files
            )));
        }
        Ok(())
    }

    /// A directory or symlink: counts towards `max_files`, not towards `files`.
    fn entry(&mut self) -> Result<()> {
        self.entries += 1;
        self.account(0, 0)
    }

    /// Stop once the wall-clock budget is used up. The clock starts at the first call.
    fn tick(&mut self, host: &mut dyn Host) -> Result<()> {
        if !host.keep_going() {
            return Err(Error::Interrupted);
        }
        let Some(limit) = self.limits.max_seconds else {
            return Ok(());
        };
        let now = Instant::now();
        let started = *self.started.get_or_insert(now);
        if now.duration_since(started).as_secs_f64() >= limit {
            return Err(Error::Limit(format!(
                "extraction exceeded the time limit of {} s",
                fmt_g(limit)
            )));
        }
        Ok(())
    }

    fn seconds_left(&self) -> Option<f64> {
        let limit = self.limits.max_seconds?;
        let started = self.started?;
        Some(limit - started.elapsed().as_secs_f64())
    }

    fn warn_once(&mut self, key: &'static str, message: String) {
        if self.warned.insert(key) {
            self.warnings.push(message);
        }
    }

    /// Write `data` to `dirpath / name` through the path guard and the budgets.
    pub fn write(&mut self, dirpath: &Path, name: &[u8], data: &[u8]) -> Result<PathBuf> {
        let path = safe_join(dirpath, name)?;
        if let Some(parent) = path.parent() {
            mkdir_p(parent).map_err(io_at(parent))?;
        }
        self.account(data.len(), 1)?;
        write_file(&path, data).map_err(io_at(&path))?;
        Ok(path)
    }

    // ---------------------------------------------------------------- decompression

    /// Decompress the `kind` stream at the start of `data`: `(output, bytes consumed)`, or
    /// `None` when it does not decompress.
    ///
    /// Bounded four ways: per stream (`max_stream`, `max_ratio`), in total
    /// (`max_decompressed`, whether or not the output ends up on disk), in time, and in the
    /// number of attempts that fail (`max_failed_streams`).
    fn bounded(
        &mut self,
        kind: Kind,
        data: &[u8],
        host: &mut dyn Host,
    ) -> Result<Option<(Vec<u8>, usize)>> {
        self.tick(host)?;
        if self.failed_streams >= self.limits.max_failed_streams {
            let n = self.failed_streams;
            self.warn_once(
                "failed-streams",
                format!("{n} failed decompression attempts: not trying further compressed streams"),
            );
            return Ok(None);
        }
        let budget = i128::from(self.limits.max_decompressed) - i128::from(self.decompressed);
        if budget <= 0 {
            return Err(Error::Limit(format!(
                "decompressed more than {} bytes in total",
                self.limits.max_decompressed
            )));
        }
        let cap = i128::from(self.limits.max_stream)
            .min((data.len().max(1) as i128).saturating_mul(i128::from(self.limits.max_ratio)));
        let mut out = Vec::new();
        let result = self.bounded_loop(kind, data, cap, budget, &mut out, host);
        self.decompressed = self
            .decompressed
            .saturating_add(i64::try_from(out.len()).unwrap_or(i64::MAX));
        match result? {
            Some(used) => Ok(Some((out, used))),
            None => Ok(None),
        }
    }

    fn bounded_loop(
        &mut self,
        kind: Kind,
        data: &[u8],
        cap: i128,
        budget: i128,
        out: &mut Vec<u8>,
        host: &mut dyn Host,
    ) -> Result<Option<usize>> {
        let Ok(mut dec) = Decoder::new(kind, data) else {
            self.failed_streams += 1;
            return Ok(None);
        };
        loop {
            let have = out.len() as i128;
            if have >= cap {
                return Err(Error::Limit(format!(
                    "{} stream exceeds {} bytes",
                    kind.name(),
                    int_text(cap)
                )));
            }
            if have >= budget {
                return Err(Error::Limit(format!(
                    "decompressed more than {} bytes in total",
                    self.limits.max_decompressed
                )));
            }
            let limit = usize::try_from(cap.min(budget)).unwrap_or(usize::MAX);
            let step = dec.step(out, limit);
            match step {
                Err(_) => {
                    self.failed_streams += 1;
                    return Ok(None);
                }
                Ok(Step::End { consumed }) => return Ok(Some(consumed)),
                Ok(Step::Going { starved: true }) => {
                    // LZMA-alone streams with unknown size may end without an end marker.
                    if kind == Kind::Lzma && !out.is_empty() {
                        return Ok(Some(data.len()));
                    }
                    self.failed_streams += 1;
                    return Ok(None);
                }
                Ok(Step::Going { starved: false }) => {}
            }
            self.tick(host)?;
        }
    }

    // ---------------------------------------------------------------- archives

    /// The tar archive at the start of `data`, into `dest`. Returns the number of files.
    fn extract_tar(&mut self, data: &[u8], dest: &Path, host: &mut dyn Host) -> Result<usize> {
        let mut reader = tar::Reader::new(data);
        let mut next = match reader.next_member() {
            Ok(m) => m,
            Err(_) => return Ok(0),
        };
        let mut count = 0;
        while let Some(m) = next {
            self.tick(host)?;
            match self.tar_member(data, &m, dest) {
                Ok(true) => count += 1,
                Ok(false) => {}
                Err(Step2::Unsafe(e)) => {
                    self.warnings
                        .push(format!("tar: skipped unsafe member: {e}"));
                }
                Err(Step2::Exists) => {}
                Err(Step2::Read(e)) => {
                    // tarfile raises ReadError here; keep what was extracted.
                    self.warnings.push(format!("tar: stopped: {}", e.0));
                    return Ok(count);
                }
                Err(Step2::Fatal(e)) => return Err(e),
            }
            next = match reader.next_member() {
                Ok(m) => m,
                Err(e) => {
                    self.warnings.push(format!("tar: stopped: {}", e.0));
                    return Ok(count);
                }
            };
        }
        Ok(count)
    }

    fn tar_member(
        &mut self,
        data: &[u8],
        m: &tar::Member,
        dest: &Path,
    ) -> std::result::Result<bool, Step2> {
        if m.kind == tar::DIRTYPE {
            self.entry()?;
            let p = safe_join(dest, &m.name)?;
            mkdir_p(&p).map_err(|e| Step2::io(e, &p))?;
        } else if tar::is_reg(m.kind) {
            let n = self.limits.max_stream.saturating_add(1);
            let n = usize::try_from(n).ok(); // read(-1): everything
            let body = tar::read_data(data, m, n).map_err(Step2::Read)?;
            self.write(dest, &m.name, &body)?;
            return Ok(true);
        } else if m.kind == tar::SYMTYPE {
            let p = safe_join(dest, &m.name)?;
            if let Some(parent) = p.parent() {
                mkdir_p(parent).map_err(|e| Step2::io(e, parent))?;
            }
            self.entry()?;
            make_symlink(&m.linkname, &p)?;
        }
        Ok(false)
    }

    /// The newc/crc cpio archive at `start`. Returns (files, bytes consumed).
    fn extract_cpio(
        &mut self,
        data: &[u8],
        dest: &Path,
        start: usize,
        host: &mut dyn Host,
    ) -> Result<(usize, usize)> {
        let mut pos = start;
        let mut count = 0;
        while pos + 110 <= data.len() {
            self.tick(host)?;
            let hdr = &data[pos..pos + 110];
            if &hdr[..6] != b"070701" && &hdr[..6] != b"070702" {
                break;
            }
            let mut fields = [0i64; 13];
            let mut ok = true;
            for (i, f) in fields.iter_mut().enumerate() {
                match pystr::int_hex(&hdr[6 + i * 8..14 + i * 8]) {
                    Some(v) if v >= 0 => *f = v,
                    _ => ok = false, // int() failed (or a negative size: stop as well)
                }
            }
            if !ok {
                break;
            }
            let (mode, filesize, namesize) = (fields[1], fields[6] as usize, fields[11] as usize);
            let name_end = pos + 110 + namesize;
            let name_raw = data
                .get(pos + 110..name_end.saturating_sub(1).min(data.len()))
                .unwrap_or(&[]);
            let name = utf8_replace(name_raw);
            let data_start = (name_end + 3) & !3;
            let data_end = data_start + filesize;
            if data_end > data.len() {
                break;
            }
            pos = (data_end + 3) & !3;
            if name == b"TRAILER!!!" {
                break;
            }
            if name.is_empty() || name == b"." {
                continue;
            }
            let body = &data[data_start..data_end];
            match self.cpio_member(mode, &name, body, dest) {
                Ok(true) => count += 1,
                Ok(false) | Err(Step2::Exists) => {}
                Err(Step2::Unsafe(e)) => {
                    self.warnings
                        .push(format!("cpio: skipped unsafe member: {e}"));
                }
                Err(Step2::Read(_)) => {}
                Err(Step2::Fatal(e)) => return Err(e),
            }
        }
        Ok((count, pos - start))
    }

    fn cpio_member(
        &mut self,
        mode: i64,
        name: &[u8],
        body: &[u8],
        dest: &Path,
    ) -> std::result::Result<bool, Step2> {
        match mode & 0o170000 {
            0o040000 => {
                self.entry()?;
                let p = safe_join(dest, name)?;
                mkdir_p(&p).map_err(|e| Step2::io(e, &p))?;
            }
            0o100000 => {
                self.write(dest, name, body)?;
                return Ok(true);
            }
            0o120000 => {
                let p = safe_join(dest, name)?;
                if let Some(parent) = p.parent() {
                    mkdir_p(parent).map_err(|e| Step2::io(e, parent))?;
                }
                self.entry()?;
                make_symlink(&utf8_replace(body), &p)?;
            }
            _ => {}
        }
        Ok(false)
    }

    /// The ZIP archive at `start`, into `dest`. Returns bytes consumed (0: no ZIP).
    ///
    /// Members go through the path guard and the size limits; encrypted members and symlinks
    /// are reported, not extracted.
    fn extract_zip(
        &mut self,
        data: &[u8],
        start: usize,
        dest: &Path,
        host: &mut dyn Host,
    ) -> Result<usize> {
        let Some(end) = zip::zip_end(data, start) else {
            return Ok(0);
        };
        let archive = &data[start..end];
        let Ok((entries, _)) = zip::read_directory(archive) else {
            return Ok(0);
        };
        for e in &entries {
            self.tick(host)?;
            match self.zip_member(archive, e, dest) {
                Ok(()) | Err(Step2::Exists) => {}
                Err(Step2::Unsafe(u)) => {
                    self.warnings
                        .push(format!("zip: skipped unsafe member: {u}"));
                }
                Err(Step2::Read(r)) => {
                    self.warnings.push(format!(
                        "zip: could not extract {}: {}",
                        repr_str(&e.filename),
                        r.0
                    ));
                }
                Err(Step2::Fatal(f)) => return Err(f),
            }
        }
        Ok(end - start)
    }

    fn zip_member(
        &mut self,
        archive: &[u8],
        e: &zip::Entry,
        dest: &Path,
    ) -> std::result::Result<(), Step2> {
        let name = e.filename.as_bytes();
        let shown = repr_str(&e.filename);
        if e.is_dir() {
            self.entry()?;
            let p = safe_join(dest, name)?;
            mkdir_p(&p).map_err(|err| Step2::io(err, &p))?;
            return Ok(());
        }
        let target = safe_join(dest, name)?; // refuse ../ and absolute names first
        if e.flag_bits & 0x1 != 0 {
            self.warnings
                .push(format!("zip: {shown} is encrypted, not extracted"));
            return Ok(());
        }
        if (e.external_attr >> 16) & 0o170000 == 0o120000 {
            self.warnings
                .push(format!("zip: {shown} is a symlink, not extracted"));
            return Ok(());
        }
        let cap = i128::from(self.limits.max_stream).min(
            i128::from(e.compress_size.max(1)).saturating_mul(i128::from(self.limits.max_ratio)),
        );
        if i128::from(e.file_size) > cap {
            self.warnings.push(format!(
                "zip: {shown} is larger than {} bytes, skipped",
                int_text(cap)
            ));
            return Ok(());
        }
        let limit = u64::try_from(cap.max(0)).unwrap_or(u64::MAX);
        let body =
            zip::read_member(archive, e, limit).map_err(|m| Step2::Read(tar::ReadError(m)))?;
        self.decompressed = self
            .decompressed
            .saturating_add(i64::try_from(body.len()).unwrap_or(i64::MAX));
        if self.decompressed > self.limits.max_decompressed {
            return Err(Step2::Fatal(Error::Limit(format!(
                "decompressed more than {} bytes in total",
                self.limits.max_decompressed
            ))));
        }
        let parent = target.parent().unwrap_or(dest).to_path_buf();
        let file = target.file_name().map(os_bytes).unwrap_or_default();
        self.write(&parent, &file, &body)?;
        Ok(())
    }

    // ---------------------------------------------------------------- external tools

    /// Carve `kind` and run its external extractor if installed. Returns bytes consumed: 0
    /// when the extractor ran and produced nothing, so that the data is scanned on.
    #[allow(clippy::too_many_arguments)]
    fn external(
        &mut self,
        kind: &str,
        data: &[u8],
        offset: usize,
        size: Option<usize>,
        dirpath: &Path,
        host: &mut dyn Host,
    ) -> Result<usize> {
        let blob = match size {
            Some(n) if n > 0 => &data[offset..data.len().min(offset.saturating_add(n))],
            _ => &data[offset..],
        };
        let img = self.write(dirpath, format!("{offset:08x}.{kind}.img").as_bytes(), blob)?;
        let img_name = img
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (_, tool, pkg) = EXTERNAL
            .iter()
            .find(|(k, _, _)| *k == kind)
            .copied()
            .unwrap_or(("", "", ""));
        let Some(exe) = host.which(tool) else {
            self.missing_tools.insert(pkg.to_string());
            self.warnings.push(format!(
                "{kind} at {offset:#x} carved to {img_name}; install {pkg} to extract it"
            ));
            return Ok(blob.len());
        };
        let dest = safe_join(dirpath, format!("{offset:08x}.{kind}-root").as_bytes())?;
        let mut argv: Vec<std::ffi::OsString> = vec![exe.into_os_string()];
        let flags: &[&str] = match kind {
            "squashfs" => &["-no-xattrs", "-d"],
            "ubi" => &["-o"],
            _ => &["-d"],
        };
        argv.extend(flags.iter().map(Into::into));
        argv.push(dest.clone().into_os_string());
        argv.push(img.clone().into_os_string());
        self.tick(host)?;
        let mut left = self.timeout;
        if let Some(remaining) = self.seconds_left() {
            left = left.min(remaining.max(1.0));
        }
        match external::run(&argv, left) {
            Ok(external::Outcome::Exited { code, stderr }) => {
                if code != 0 {
                    let tail = pystr::last_chars(pystr::py_strip(&stderr), 200).to_string();
                    self.warnings
                        .push(format!("{tool} failed on {img_name}: {tail}"));
                }
            }
            Ok(external::Outcome::TimedOut) => {
                self.warnings
                    .push(format!("{tool} timed out on {img_name}"));
                return Ok(blob.len());
            }
            Err(e) => return Err(Error::Io(e, argv.first().map(PathBuf::from))),
        }
        let has_content = dest.is_dir()
            && fs::read_dir(&dest)
                .map(|mut d| d.next().is_some())
                .unwrap_or(false);
        if !has_content {
            self.warnings.push(format!(
                "{kind} at {offset:#x}: {tool} extracted nothing (likely a false positive); \
                 scanning on after it"
            ));
            fs::remove_file(&img).map_err(io_at(&img))?;
            self.written -= i64::try_from(blob.len()).unwrap_or(i64::MAX);
            self.files -= 1;
            if dest.is_dir() {
                fs::remove_dir(&dest).map_err(io_at(&dest))?;
            }
            return Ok(0);
        }
        Ok(blob.len())
    }

    // ---------------------------------------------------------------- main loop

    /// Scan `data` and extract everything recognised into `dirpath`.
    pub fn extract(
        &mut self,
        data: &[u8],
        dirpath: &Path,
        depth: i64,
        host: &mut dyn Host,
    ) -> Result<()> {
        if depth > self.limits.max_depth {
            self.warnings
                .push(format!("max depth {} reached", self.limits.max_depth));
            return Ok(());
        }
        // `dirpath` may be named after extracted content (post-scan): never follow a symlink
        // planted there, and never leave the output directory.
        let dirpath = safe_dir(&self.outdir, dirpath)?;
        mkdir_p(&dirpath).map_err(io_at(&dirpath))?;
        if data.get(257..262) == Some(b"ustar") {
            let root = safe_join(&dirpath, b"tar-root")?;
            if self.extract_tar(data, &root, host)? > 0 {
                return Ok(());
            }
        }
        if let Some(ikc) = memmem::find(data, b"IKCFG_ST") {
            if let Some((cfg, _)) = self.bounded(Kind::Gzip, &data[ikc + 8..], host)? {
                self.write(&dirpath, b"ikconfig.config", &cfg)?;
            }
        }
        self.uboot_envs(data, &dirpath, host)?;
        self.tick(host)?;
        let limit = usize::try_from(self.limits.max_signatures.max(0)).unwrap_or(usize::MAX);
        let found =
            find_signatures::<()>(data, &builtin_signatures(), None, 1, limit, |_, _, _| {
                Ok(None)
            })
            .unwrap_or_default();
        let matches = found.matches;
        if found.truncated {
            if let Some(last) = matches.last() {
                self.warnings.push(format!(
                    "signature scan stopped after {} matches; data past {:#x} was not scanned",
                    matches.len(),
                    last.offset
                ));
            }
        }
        let mut covered = 0usize;
        let mut skip: HashMap<String, usize> = HashMap::new();
        for (i, m) in matches.iter().enumerate() {
            if m.offset < covered || m.offset < skip.get(&m.name).copied().unwrap_or(0) {
                continue;
            }
            self.tick(host)?;
            let (off, kind) = (m.offset, m.name.as_str());
            let size = m.size.map(|s| usize::try_from(s).unwrap_or(usize::MAX));
            match kind {
                "uimage" => covered = self.uimage(data, off, &dirpath, depth, host)?,
                "fdt" if size.is_some_and(|s| s > 0) => {
                    let size = size.unwrap_or(0);
                    let blob = &data[off..data.len().min(off.saturating_add(size))];
                    let head = &data[off..data.len().min(off + 256)];
                    let is_fit = memmem::find(blob, b"images\x00").is_some()
                        || memmem::find(head, b"images").is_some();
                    let ext = if is_fit { "fit" } else { "dtb" };
                    self.write(&dirpath, format!("{off:08x}.{ext}.dtb").as_bytes(), blob)?;
                    covered = off.saturating_add(size);
                }
                "gzip" | "xz" | "lzma" | "bzip2" => {
                    let k = Kind::from_name(kind).unwrap_or(Kind::Gzip);
                    let Some((out, used)) = self.bounded(k, &data[off..], host)? else {
                        continue;
                    };
                    let sub = safe_join(&dirpath, format!("{off:08x}.{kind}").as_bytes())?;
                    self.recurse(&out, &sub, depth, format!("{off:08x}.{kind}.bin"), host)?;
                    covered = off + used;
                }
                "cpio" => {
                    let dest = safe_join(&dirpath, format!("{off:08x}.cpio-root").as_bytes())?;
                    let (n, used) = self.extract_cpio(data, &dest, off, host)?;
                    if n > 0 {
                        covered = off + used;
                    }
                }
                "zip" => {
                    let dest = safe_join(&dirpath, format!("{off:08x}.zip-root").as_bytes())?;
                    let used = self.extract_zip(data, off, &dest, host)?;
                    if used > 0 {
                        covered = off + used;
                    }
                }
                "squashfs" | "ubi" | "jffs2" => {
                    let end = match size.filter(|&s| s > 0) {
                        Some(s) => off.saturating_add(s),
                        None => unsized_end(&matches, i, kind),
                    };
                    let carve = (end != 0).then(|| end - off);
                    let used = self.external(kind, data, off, carve, &dirpath, host)?;
                    if used > 0 {
                        covered = off.saturating_add(used);
                    } else {
                        let n = carve.filter(|&n| n > 0).unwrap_or(data.len() - off);
                        skip.insert(kind.to_string(), off.saturating_add(n));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Carve U-Boot environment blocks whose CRC32 checks out (4- or 5-byte header).
    fn uboot_envs(&mut self, data: &[u8], dirpath: &Path, host: &mut dyn Host) -> Result<()> {
        let mut seen: Vec<(usize, usize)> = Vec::new();
        for key in [&b"bootcmd="[..], b"bootdelay=", b"bootargs="] {
            let finder = memmem::Finder::new(key);
            let mut next = finder.find(data);
            while let Some(pos) = next {
                next = finder
                    .find(&data[pos + key.len()..])
                    .map(|n| n + pos + key.len());
                if seen.iter().any(|&(lo, hi)| lo <= pos && pos < hi) {
                    continue; // inside an env already carved
                }
                if self.env_candidates >= self.limits.max_env_candidates {
                    let n = self.env_candidates;
                    self.warn_once(
                        "env-candidates",
                        format!("U-Boot environment scan stopped after {n} candidates"),
                    );
                    return Ok(());
                }
                self.env_candidates += 1;
                self.tick(host)?;
                // Walk back over NUL-separated printable entries; a double NUL ends the block.
                let mut start = pos;
                while start > 0 && pos - start < 0x10000 {
                    let prev = data[start - 1];
                    if prev == 0 && start >= 2 && data[start - 2] == 0 {
                        break;
                    }
                    if !((0x20..0x7f).contains(&prev) || prev == 0) {
                        break;
                    }
                    start -= 1;
                }
                for crc_off in start.saturating_sub(9)..=start {
                    if seen.iter().any(|&(lo, hi)| lo <= crc_off && crc_off < hi) {
                        continue;
                    }
                    let stored = data
                        .get(crc_off..(crc_off + 4).min(data.len()))
                        .map_or(0, |b| {
                            b.iter()
                                .rev()
                                .fold(0u32, |acc, &x| (acc << 8) | u32::from(x))
                        });
                    let Some((hdr, size)) = env_size(data, crc_off, stored) else {
                        continue;
                    };
                    seen.push((crc_off, crc_off + size));
                    let kind = if hdr == 5 { "redundant" } else { "single" };
                    self.write(
                        dirpath,
                        format!("{crc_off:08x}.uboot-env.bin").as_bytes(),
                        &data[crc_off..crc_off + size],
                    )?;
                    self.notes.push(format!(
                        "U-Boot env ({kind}, {size:#x} bytes) found at {crc_off:#x}"
                    ));
                    break;
                }
            }
        }
        Ok(())
    }

    fn recurse(
        &mut self,
        out: &[u8],
        sub: &Path,
        depth: i64,
        raw_name: String,
        host: &mut dyn Host,
    ) -> Result<()> {
        mkdir_p(sub).map_err(io_at(sub))?;
        let before = self.files;
        self.extract(out, sub, depth + 1, host)?;
        if self.files == before {
            // nothing inside: keep the decompressed blob itself
            self.write(sub, raw_name.as_bytes(), out)?;
        }
        Ok(())
    }

    fn uimage(
        &mut self,
        data: &[u8],
        off: usize,
        dirpath: &Path,
        depth: i64,
        host: &mut dyn Host,
    ) -> Result<usize> {
        let Some(hdr) = data.get(off..off + 64) else {
            return Ok(off);
        };
        let be = |at: usize| u32::from_be_bytes([hdr[at], hdr[at + 1], hdr[at + 2], hdr[at + 3]]);
        let (hcrc, size, dcrc) = (be(4), be(12) as usize, be(24));
        let (img_type, comp) = (hdr[30], hdr[31]);
        let mut check = hdr.to_vec();
        check[4..8].fill(0);
        if crc32(&check, 0) != hcrc {
            self.warnings
                .push(format!("uImage at {off:#x}: header CRC mismatch, skipped"));
            return Ok(off);
        }
        let start = (off + 64).min(data.len());
        let payload = &data[start..data.len().min(start.saturating_add(size))];
        if payload.len() < size {
            self.warnings
                .push(format!("uImage at {off:#x}: truncated payload"));
        } else if crc32(payload, 0) != dcrc {
            self.warnings
                .push(format!("uImage at {off:#x}: data CRC mismatch"));
        }
        let raw_name = &hdr[32..64];
        let name = latin1(&raw_name[..raw_name.iter().position(|&b| b == 0).unwrap_or(32)]);
        let kind = match img_type {
            2 => "kernel",
            3 => "ramdisk",
            4 => "multi",
            5 => "firmware",
            6 => "script",
            _ => "image",
        };
        let end = off + 64 + size;
        let sub = safe_join(dirpath, format!("{off:08x}.uimage-{kind}").as_bytes())?;
        mkdir_p(&sub).map_err(io_at(&sub))?;
        match self.write(&sub, b"uimage-name.txt", format!("{name}\n").as_bytes()) {
            Ok(_) => {}
            Err(Error::Unsafe(m)) => self.warnings.push(format!("uImage at {off:#x}: {m}")),
            Err(e) => return Err(e),
        }
        let method = match comp {
            1 => Some(Kind::Gzip),
            2 => Some(Kind::Bzip2),
            3 => Some(Kind::Lzma),
            _ => None,
        };
        if let Some(method) = method {
            if let Some((out, _)) = self.bounded(method, payload, host)? {
                if kind == "kernel" {
                    self.write(&sub, b"kernel.bin", &out)?;
                    if let Some(ikc) = memmem::find(&out, b"IKCFG_ST") {
                        if let Some((cfg, _)) = self.bounded(Kind::Gzip, &out[ikc + 8..], host)? {
                            self.write(&sub, b"ikconfig.config", &cfg)?;
                        }
                    }
                } else {
                    self.recurse(&out, &sub, depth, "payload.bin".into(), host)?;
                }
                return Ok(end);
            }
        }
        let raw = if kind == "kernel" {
            &b"kernel.bin"[..]
        } else {
            b"payload.bin"
        };
        self.write(&sub, raw, payload)?;
        if kind != "kernel" {
            self.extract(payload, &sub, depth + 1, host)?;
        }
        Ok(end)
    }
}

/// Errors inside one archive member: some are reported and skipped, the rest stop everything.
enum Step2 {
    Unsafe(String),
    /// `FileExistsError`: skipped silently.
    Exists,
    /// The member could not be read (reported).
    Read(tar::ReadError),
    Fatal(Error),
}

impl Step2 {
    fn io(e: io::Error, path: &Path) -> Step2 {
        if e.kind() == io::ErrorKind::AlreadyExists {
            Step2::Exists
        } else {
            Step2::Fatal(Error::Io(e, Some(path.to_path_buf())))
        }
    }
}

impl From<UnsafePath> for Step2 {
    fn from(e: UnsafePath) -> Self {
        Step2::Unsafe(e.0)
    }
}

impl From<Error> for Step2 {
    fn from(e: Error) -> Self {
        match e {
            Error::Unsafe(m) => Step2::Unsafe(m),
            Error::Io(io_err, path) if io_err.kind() == io::ErrorKind::AlreadyExists => {
                let _ = path;
                Step2::Exists
            }
            other => Step2::Fatal(other),
        }
    }
}

fn env_size(data: &[u8], crc_off: usize, stored: u32) -> Option<(usize, usize)> {
    for hdr in [4usize, 5] {
        for size in ENV_SIZES {
            if crc_off + size > data.len() {
                break;
            }
            if crc32(&data[crc_off + hdr..crc_off + size], 0) == stored {
                return Some((hdr, size));
            }
        }
    }
    None
}

/// Where to stop carving the unsized match `matches[i]`: at the next match of another kind
/// whose header gave a size (and so was validated), else at the end of the data (returned as
/// 0). A UBI image is never cut: its volumes contain other filesystems.
fn unsized_end(matches: &[Match], i: usize, kind: &str) -> usize {
    if kind == "ubi" {
        return 0;
    }
    let start = matches[i].offset;
    matches[i + 1..]
        .iter()
        .find(|m| m.offset > start && m.name != kind && m.size.is_some_and(|s| s > 0))
        .map_or(0, |m| m.offset)
}

fn os_bytes(name: &std::ffi::OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        name.to_string_lossy().into_owned().into_bytes()
    }
}

/// Create or truncate `path` and write `data`, never following a symlink at `path`.
fn write_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)
}

/// `os.symlink(target, link)`: a target with a NUL byte is a `ValueError`, an existing `link`
/// is skipped by the caller.
fn make_symlink(target: &[u8], link: &Path) -> std::result::Result<(), Step2> {
    if target.contains(&0) {
        return Err(Step2::Fatal(Error::Value(
            "symlink: embedded null character in src".into(),
        )));
    }
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(os_name(target), link);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(os_name(target), link);
    #[cfg(not(any(unix, windows)))]
    let made: io::Result<()> = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "symlinks are not supported",
    ));
    made.map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            Step2::Exists
        } else {
            Step2::Fatal(Error::Link(e, target.to_vec(), link.to_path_buf()))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn uimage(payload: &[u8], img_type: u8, comp: u8) -> Vec<u8> {
        let mut hdr = vec![0u8; 64];
        hdr[..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
        hdr[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        hdr[24..28].copy_from_slice(&crc32(payload, 0).to_be_bytes());
        hdr[28..32].copy_from_slice(&[5, 2, img_type, comp]);
        hdr[32..37].copy_from_slice(b"Linux");
        let hcrc = crc32(&hdr, 0);
        hdr[4..8].copy_from_slice(&hcrc.to_be_bytes());
        hdr.extend_from_slice(payload);
        hdr
    }

    fn cpio(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let all = entries.iter().copied().chain([("TRAILER!!!", 0, &b""[..])]);
        for (name, mode, data) in all {
            let nb = [name.as_bytes(), b"\0"].concat();
            let fields = [
                0,
                mode,
                0,
                0,
                1,
                0,
                data.len() as u32,
                0,
                0,
                0,
                0,
                nb.len() as u32,
                0,
            ];
            out.extend_from_slice(b"070701");
            for f in fields {
                out.extend_from_slice(format!("{f:08x}").as_bytes());
            }
            out.extend_from_slice(&nb);
            out.resize(out.len().div_ceil(4) * 4, 0);
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(4) * 4, 0);
        }
        out
    }

    fn env(size: usize) -> Vec<u8> {
        let mut body = b"bootdelay=0\0bootcmd=bootm\0\0".to_vec();
        body.resize(size - 4, 0);
        [crc32(&body, 0).to_le_bytes().to_vec(), body].concat()
    }

    fn run(data: &[u8], limits: Limits) -> (tempfile::TempDir, Extractor, Result<()>) {
        let tmp = tempfile::tempdir().unwrap();
        let mut fx = Extractor::new(tmp.path().to_path_buf(), limits, 10.0);
        let r = fx.extract(data, tmp.path(), 0, &mut NoTools);
        (tmp, fx, r)
    }

    #[test]
    fn carves_a_flash_image() {
        let tar_member = {
            let mut h = vec![0u8; 512];
            h[..9].copy_from_slice(b"etc/hosts");
            h[100..108].copy_from_slice(b"0000644\0");
            h[124..136].copy_from_slice(b"00000000003\0");
            h[156] = b'0';
            h[257..263].copy_from_slice(b"ustar\0");
            h[148..156].copy_from_slice(b"        ");
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            h.extend_from_slice(b"abc");
            h.resize(2048, 0);
            h
        };
        let mut data = vec![0u8; 0x40];
        data.extend(env(0x1000));
        data.extend([0xff; 0x100]);
        data.extend(uimage(&gzip(&tar_member), 3, 1));
        data.resize(data.len().div_ceil(4) * 4 + 0x100, 0xff); // newc pads to absolute offsets
        let cpio_at = data.len();
        data.extend(cpio(&[
            ("initrd", 0o040755, b""),
            ("initrd/init", 0o100755, b"#!/bin/sh\n"),
            ("../escape", 0o100644, b"bad"),
            ("initrd/sh", 0o120777, b"init"),
        ]));
        let (tmp, fx, r) = run(&data, Limits::default());
        r.unwrap();
        let root = tmp.path();
        assert!(root.join("00000040.uboot-env.bin").is_file());
        assert_eq!(
            fx.notes,
            ["U-Boot env (single, 0x1000 bytes) found at 0x40"]
        );
        let uimg = root.join(format!("{:08x}.uimage-ramdisk", 0x40 + 0x1000 + 0x100));
        assert_eq!(fs::read(uimg.join("uimage-name.txt")).unwrap(), b"Linux\n");
        assert_eq!(
            fs::read(uimg.join("tar-root").join("etc").join("hosts")).unwrap(),
            b"abc"
        );
        let croot = root.join(format!("{cpio_at:08x}.cpio-root"));
        assert_eq!(fs::read(croot.join("initrd/init")).unwrap(), b"#!/bin/sh\n");
        assert!(!root.join("escape").exists());
        assert_eq!(
            fx.warnings,
            ["cpio: skipped unsafe member: path traversal in member name '../escape'"]
        );
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(croot.join("initrd/sh")).unwrap(),
            Path::new("init")
        );
    }

    #[test]
    fn budgets_stop_bombs_and_depth() {
        let mut data = vec![0u8; 16];
        data.extend(gzip(&vec![0u8; 4 << 20]));
        let limits = Limits {
            max_stream: 1 << 20,
            ..Limits::default()
        };
        let (_tmp, fx, r) = run(&data, limits);
        match r {
            Err(Error::Limit(m)) => assert_eq!(m, "gzip stream exceeds 1048576 bytes"),
            other => panic!("{other:?}"),
        }
        assert!(fx.written <= 1 << 20);

        let limits = Limits {
            max_depth: 0,
            ..Limits::default()
        };
        let tmp = tempfile::tempdir().unwrap();
        let mut fx = Extractor::new(tmp.path().to_path_buf(), limits, 10.0);
        fx.extract(b"data", &tmp.path().join("d"), 1, &mut NoTools)
            .unwrap();
        assert_eq!(fx.warnings, ["max depth 0 reached"]);

        let limits = Limits {
            max_total: 10,
            ..Limits::default()
        };
        let mut fx = Extractor::new(tmp.path().to_path_buf(), limits, 10.0);
        assert!(matches!(
            fx.write(tmp.path(), b"a", &[0; 11]),
            Err(Error::Limit(_))
        ));

        let limits = Limits {
            max_seconds: Some(0.0),
            ..Limits::default()
        };
        let (_tmp, _fx, r) = run(&data, limits);
        match r {
            Err(Error::Limit(m)) => assert_eq!(m, "extraction exceeded the time limit of 0 s"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn failed_streams_and_env_candidates_are_capped() {
        let data = b"\x1f\x8b\x08\x00\xff\xff\xff\xff".repeat(500);
        let limits = Limits {
            max_failed_streams: 7,
            ..Limits::default()
        };
        let (_tmp, fx, r) = run(&data, limits);
        r.unwrap();
        assert_eq!(fx.failed_streams, 7);
        assert_eq!(fx.warnings.len(), 1);

        let limits = Limits {
            max_env_candidates: 5,
            ..Limits::default()
        };
        let (_tmp, fx, r) = run(&b"bootcmd=".repeat(4000), limits);
        r.unwrap();
        assert_eq!(fx.env_candidates, 5);
        assert_eq!(
            fx.warnings,
            ["U-Boot environment scan stopped after 5 candidates"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_symlinked_destination() {
        let tmp = tempfile::tempdir().unwrap();
        let (out, victim) = (tmp.path().join("out"), tmp.path().join("victim"));
        fs::create_dir(&out).unwrap();
        fs::create_dir(&victim).unwrap();
        std::os::unix::fs::symlink(&victim, out.join("link")).unwrap();
        let mut fx = Extractor::new(out.clone(), Limits::default(), 10.0);
        for dest in [
            out.join("link"),
            out.join("link").join("deeper"),
            victim.clone(),
        ] {
            let r = fx.extract(b"data", &dest, 0, &mut NoTools);
            assert!(matches!(r, Err(Error::Unsafe(_))), "{dest:?}");
        }
        assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
    }
}
