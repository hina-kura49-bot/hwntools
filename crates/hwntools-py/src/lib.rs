//! `hwntools._native`: the Python bindings of `hwntools-core`.
//!
//! The Python package keeps the public API (dataclasses, argument checks, docstrings); the
//! functions here do the work. Heavy pure functions release the GIL while they run.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use hwntools_core::extract::{self, safe};
use hwntools_core::{crc, entropy, parsing, signatures as sig};
use pyo3::exceptions::{PyOSError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyString, PyTuple};

#[pyfunction]
fn shannon_entropy(py: Python<'_>, data: &[u8]) -> f64 {
    py.detach(|| entropy::shannon_entropy(data))
}

#[pyfunction]
fn entropy_map(py: Python<'_>, data: &[u8], block_size: usize) -> PyResult<Vec<entropy::Block>> {
    if block_size == 0 {
        return Err(PyValueError::new_err("block_size must be > 0"));
    }
    Ok(py.detach(|| entropy::entropy_map(data, block_size)))
}

#[pyfunction]
#[pyo3(signature = (data, init = 0))]
fn crc32(py: Python<'_>, data: &[u8], init: u32) -> u32 {
    py.detach(|| crc::crc32(data, init))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)] // the CRC model has six parameters
fn crc_generic(
    py: Python<'_>,
    data: &[u8],
    width: u32,
    poly: u64,
    init: u64,
    refin: bool,
    refout: bool,
    xorout: u64,
) -> PyResult<u64> {
    let p = crc::CrcParams {
        width,
        poly,
        init,
        refin,
        refout,
        xorout,
    };
    py.detach(|| crc::crc_generic(data, p))
        .ok_or_else(|| PyValueError::new_err("width must be between 1 and 64"))
}

fn info_dict<'py>(py: Python<'py>, info: &[(String, sig::Info)]) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    for (k, v) in info {
        match v {
            sig::Info::Int(n) => d.set_item(k, n)?,
            sig::Info::Str(s) => d.set_item(k, s)?,
        }
    }
    Ok(d)
}

/// `(name, magic, parse, description, merge)` from the Python side.
type SigTuple<'py> = (String, Vec<u8>, Bound<'py, PyAny>, String, bool);

type MatchTuple<'py> = (usize, String, String, Option<u64>, Bound<'py, PyAny>);

/// `signatures`: `(name, magic, parse, description, merge)` tuples where `parse` is `None`,
/// the name of a built-in parser, or a callable `parse(data, offset)` returning `None` or
/// `(description, size, info)`.
#[pyfunction]
fn find_signatures<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyBytes>,
    signatures: Vec<SigTuple<'py>>,
    names: Option<Vec<String>>,
    alignment: usize,
    limit: usize,
) -> PyResult<(Vec<MatchTuple<'py>>, bool)> {
    let mut sigs = Vec::with_capacity(signatures.len());
    let mut callables: HashMap<usize, Bound<'py, PyAny>> = HashMap::new();
    for (i, (name, magic, parse, description, merge)) in signatures.into_iter().enumerate() {
        let check = if parse.is_none() {
            sig::Check::None
        } else if let Ok(key) = parse.cast::<PyString>() {
            let key = key.to_str()?;
            match sig::builtin_parser(key) {
                Some(p) => sig::Check::Builtin(p),
                None => {
                    return Err(PyValueError::new_err(format!(
                        "unknown built-in parser {key:?}"
                    )))
                }
            }
        } else if parse.is_callable() {
            callables.insert(i, parse);
            sig::Check::Custom
        } else {
            return Err(PyTypeError::new_err(
                "parse must be None, a parser name or a callable",
            ));
        };
        sigs.push(sig::Signature {
            name,
            magic,
            check,
            description,
            merge,
        });
    }
    let bytes = data.as_bytes();
    let wanted = names.as_deref();
    let mut custom_info: HashMap<(usize, usize), Bound<'py, PyAny>> = HashMap::new();
    let found = if callables.is_empty() {
        py.detach(|| {
            sig::find_signatures::<()>(bytes, &sigs, wanted, alignment, limit, |_, _, _| Ok(None))
        })
        .expect("no custom parsers, no errors")
    } else {
        sig::find_signatures(bytes, &sigs, wanted, alignment, limit, |i, _, off| {
            let ret = callables[&i].call1((data, off))?;
            if ret.is_none() {
                return Ok(None);
            }
            let t = ret.cast::<PyTuple>().map_err(PyErr::from)?;
            let (desc, size, info): (String, Option<u64>, Bound<'py, PyAny>) = t.extract()?;
            custom_info.insert((i, off), info);
            Ok::<_, PyErr>(Some(sig::Parsed {
                description: desc,
                size,
                info: Vec::new(),
            }))
        })?
    };
    let index: HashMap<&str, Vec<usize>> =
        sigs.iter()
            .enumerate()
            .fold(HashMap::new(), |mut m, (i, s)| {
                m.entry(s.name.as_str()).or_default().push(i);
                m
            });
    let mut out = Vec::with_capacity(found.matches.len());
    for m in found.matches {
        let custom = index
            .get(m.name.as_str())
            .and_then(|ids| ids.iter().find_map(|&i| custom_info.remove(&(i, m.offset))));
        let info = match custom {
            Some(obj) => obj,
            None => info_dict(py, &m.info)?.into_any(),
        };
        out.push((m.offset, m.name, m.description, m.size, info));
    }
    Ok((out, found.truncated))
}

/// `(data, None)` or `(None, message)`: the Python side raises ``ParseError(message)``.
#[pyfunction]
fn parse_md_b<'py>(
    py: Python<'py>,
    text: &[u8],
    start: u64,
    length: usize,
) -> (Option<Bound<'py, PyBytes>>, Option<String>) {
    match py.detach(|| parsing::parse_md_b(text, start, length)) {
        Ok(data) => (Some(PyBytes::new(py, &data)), None),
        Err(msg) => (None, Some(msg)),
    }
}

#[pyfunction]
fn parse_env(py: Python<'_>, text: &str) -> Vec<(String, String)> {
    py.detach(|| parsing::parse_env(text))
}

// ---------------------------------------------------------------- the built-in extractor

/// The exception class `name` of `hwntools.firmware._safe` with `message`.
fn safe_error(py: Python<'_>, name: &str, message: String) -> PyErr {
    match py
        .import("hwntools.firmware._safe")
        .and_then(|m| m.getattr(name))
        .and_then(|cls| cls.call1((message,)))
    {
        Ok(exc) => PyErr::from_value(exc),
        Err(e) => e,
    }
}

/// `OSError(errno, strerror, filename, None, filename2)`: Python picks the subclass
/// (`FileExistsError`, ...).
fn os_error(
    py: Python<'_>,
    e: &std::io::Error,
    path: Option<std::ffi::OsString>,
    path2: Option<std::ffi::OsString>,
) -> PyErr {
    let Some(errno) = e.raw_os_error() else {
        return PyOSError::new_err(e.to_string());
    };
    let text = e.to_string();
    let strerror = text
        .strip_suffix(&format!(" (os error {errno})"))
        .unwrap_or(&text)
        .to_string();
    let args = (errno, strerror, path, None::<i32>, path2);
    match py
        .import("builtins")
        .and_then(|b| b.getattr("OSError"))
        .and_then(|cls| cls.call1(args))
    {
        Ok(exc) => PyErr::from_value(exc),
        Err(err) => err,
    }
}

fn to_pyerr(py: Python<'_>, e: extract::Error, interrupted: Option<PyErr>) -> PyErr {
    match e {
        extract::Error::Unsafe(m) => safe_error(py, "UnsafePathError", m),
        extract::Error::Limit(m) => safe_error(py, "ExtractionLimitError", m),
        extract::Error::Io(err, path) => {
            os_error(py, &err, path.map(PathBuf::into_os_string), None)
        }
        extract::Error::Link(err, target, link) => os_error(
            py,
            &err,
            Some(safe::os_name(&target)),
            Some(link.into_os_string()),
        ),
        extract::Error::Value(m) => PyValueError::new_err(m),
        extract::Error::Interrupted => {
            interrupted.unwrap_or_else(|| PyRuntimeError::new_err("extraction interrupted"))
        }
    }
}

/// The extractor's view of Python: `which()` for external tools, and Ctrl-C.
struct PyHost {
    which: Py<PyAny>,
    last_check: Instant,
    interrupted: Option<PyErr>,
}

impl extract::Host for PyHost {
    fn which(&mut self, tool: &str) -> Option<PathBuf> {
        Python::attach(|py| {
            let found = self.which.call1(py, (tool,)).ok()?;
            found.extract::<Option<PathBuf>>(py).ok().flatten()
        })
    }

    fn keep_going(&mut self) -> bool {
        if self.last_check.elapsed() < Duration::from_millis(50) {
            return true;
        }
        self.last_check = Instant::now();
        Python::attach(|py| match py.check_signals() {
            Ok(()) => true,
            Err(e) => {
                self.interrupted = Some(e);
                false
            }
        })
    }
}

/// `(max_total, max_stream, max_depth, max_files, max_ratio, max_decompressed, max_seconds,
/// max_failed_streams, max_env_candidates, max_signatures)`.
type LimitsTuple = (i64, i64, i64, i64, i64, i64, Option<f64>, i64, i64, i64);

/// The built-in firmware extractor and its budgets (`hwntools.firmware._fallback` wraps it).
#[pyclass(module = "hwntools._native", name = "Extractor")]
struct PyExtractor {
    inner: extract::Extractor,
}

#[pymethods]
impl PyExtractor {
    #[new]
    fn new(outdir: PathBuf, limits: LimitsTuple, timeout: f64) -> Self {
        let l = extract::Limits {
            max_total: limits.0,
            max_stream: limits.1,
            max_depth: limits.2,
            max_files: limits.3,
            max_ratio: limits.4,
            max_decompressed: limits.5,
            max_seconds: limits.6,
            max_failed_streams: limits.7,
            max_env_candidates: limits.8,
            max_signatures: limits.9,
        };
        PyExtractor {
            inner: extract::Extractor::new(outdir, l, timeout),
        }
    }

    /// Scan `data` and extract what it recognises into `dirpath`. `which(name)` locates
    /// external tools. The GIL is released while it works.
    fn extract(
        &mut self,
        py: Python<'_>,
        data: &Bound<'_, PyBytes>,
        dirpath: PathBuf,
        depth: i64,
        which: Py<PyAny>,
    ) -> PyResult<()> {
        let bytes = data.as_bytes();
        let inner = &mut self.inner;
        let (result, host) = py.detach(|| {
            let mut host = PyHost {
                which,
                last_check: Instant::now(),
                interrupted: None,
            };
            let r = inner.extract(bytes, &dirpath, depth, &mut host);
            (r, host)
        });
        result.map_err(|e| to_pyerr(py, e, host.interrupted))
    }

    /// Write `data` to `dirpath / name` through the path guard and the budgets.
    fn write(
        &mut self,
        py: Python<'_>,
        dirpath: PathBuf,
        name: &[u8],
        data: &[u8],
    ) -> PyResult<PathBuf> {
        self.inner
            .write(&dirpath, name, data)
            .map_err(|e| to_pyerr(py, e, None))
    }

    /// The warnings and notes collected since the last call, and the missing tools so far.
    fn take_messages(&mut self) -> (Vec<String>, Vec<String>, Vec<String>) {
        let (w, n) = self.inner.take_messages();
        (w, n, self.inner.missing_tools.iter().cloned().collect())
    }

    #[getter]
    fn written(&self) -> i64 {
        self.inner.written
    }

    #[getter]
    fn files(&self) -> i64 {
        self.inner.files
    }

    #[getter]
    fn decompressed(&self) -> i64 {
        self.inner.decompressed
    }

    #[getter]
    fn failed_streams(&self) -> i64 {
        self.inner.failed_streams
    }

    #[getter]
    fn env_candidates(&self) -> i64 {
        self.inner.env_candidates
    }
}

/// `base / name` after the path guard (`name`: the file-system encoding of the member name).
#[pyfunction]
fn safe_join(py: Python<'_>, base: PathBuf, name: &[u8]) -> PyResult<PathBuf> {
    safe::safe_join(&base, name).map_err(|e| safe_error(py, "UnsafePathError", e.0))
}

/// `path`, a directory at or below `root`, after the path guard.
#[pyfunction]
fn safe_dir(py: Python<'_>, root: PathBuf, path: PathBuf) -> PyResult<PathBuf> {
    safe::safe_dir(&root, &path).map_err(|e| safe_error(py, "UnsafePathError", e.0))
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(shannon_entropy, m)?)?;
    m.add_function(wrap_pyfunction!(entropy_map, m)?)?;
    m.add_function(wrap_pyfunction!(crc32, m)?)?;
    m.add_function(wrap_pyfunction!(crc_generic, m)?)?;
    m.add_function(wrap_pyfunction!(find_signatures, m)?)?;
    m.add_function(wrap_pyfunction!(parse_md_b, m)?)?;
    m.add_function(wrap_pyfunction!(parse_env, m)?)?;
    m.add_function(wrap_pyfunction!(safe_join, m)?)?;
    m.add_function(wrap_pyfunction!(safe_dir, m)?)?;
    m.add_class::<PyExtractor>()?;
    m.add("MAX_MATCHES", sig::MAX_MATCHES)?;
    Ok(())
}
