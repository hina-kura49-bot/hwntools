//! `hwntools._native`: the Python bindings of `hwntools-core`.
//!
//! The Python package keeps the public API (dataclasses, argument checks, docstrings); the
//! functions here do the work. Heavy pure functions release the GIL while they run.

use std::collections::HashMap;
use std::io::Write as _;
use std::net::{Shutdown, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use hwntools_core::devices::{self as dev, NumberError, SetenvError};
use hwntools_core::extract::{self, safe};
use hwntools_core::pump::{self, End, Pump};
use hwntools_core::tube::{self as tb, RecvBuffer as CoreBuffer, TelnetFilter as CoreTelnet};
use hwntools_core::util::{self, Cut, CyclicError};
use hwntools_core::{crc, entropy, parsing, signatures as sig};
use pyo3::basic::CompareOp;
use pyo3::exceptions::{
    PyEOFError, PyKeyError, PyOSError, PyOverflowError, PyRuntimeError, PyTypeError, PyValueError,
};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyDict, PyString, PyTuple};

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

// ---------------------------------------------------------------------- util

fn cyclic_err(e: CyclicError) -> PyErr {
    match e {
        CyclicError::BadN => PyValueError::new_err("n must be >= 1"),
        CyclicError::TooLong { length, maximum } => PyValueError::new_err(format!(
            "cyclic: length {length} exceeds the maximum {maximum} for this alphabet"
        )),
    }
}

#[pyfunction]
fn cyclic<'py>(
    py: Python<'py>,
    length: Option<i128>,
    alphabet: &[u8],
    n: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    let out = py
        .detach(|| util::cyclic(length, alphabet, n))
        .map_err(cyclic_err)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
fn cyclic_find(py: Python<'_>, subseq: &[u8], alphabet: &[u8], n: usize) -> PyResult<i128> {
    py.detach(|| util::cyclic_find(subseq, alphabet, n))
        .map_err(cyclic_err)
}

#[pyfunction]
fn hexdump(py: Python<'_>, data: &[u8], base: i128, width: usize, skip_repeats: bool) -> String {
    py.detach(|| util::hexdump(data, base, width, skip_repeats))
}

#[pyfunction]
fn xor<'py>(
    py: Python<'py>,
    parts: Vec<Bound<'py, PyBytes>>,
    cut: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let slices: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
    if slices.is_empty() || slices.iter().any(|p| p.is_empty()) {
        return Err(PyValueError::new_err("xor() arguments must not be empty"));
    }
    let cut = Cut::parse(cut)
        .ok_or_else(|| PyValueError::new_err("cut must be one of max, min, left, right"))?;
    let out = py
        .detach(|| util::xor(&slices, cut))
        .ok_or_else(|| PyValueError::new_err("xor() arguments must not be empty"))?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
fn printable_ratio(py: Python<'_>, data: &[u8]) -> f64 {
    py.detach(|| util::printable_ratio(data))
}

/// `text` and `keep` encoded with `surrogatepass`; returns the result encoded the same way.
#[pyfunction]
fn safe_text<'py>(py: Python<'py>, text: &[u8], keep: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &util::safe_text(text, keep))
}

// ---------------------------------------------------------------------- tubes

/// The receive buffer of a tube (``Tube.buffer``).
///
/// It compares equal to ``bytes`` / ``bytearray`` with the same content, and ``len()``,
/// ``bytes()``, ``in`` and indexing work as on ``bytes``.
#[pyclass(module = "hwntools._native")]
#[derive(Default)]
struct RecvBuffer {
    inner: CoreBuffer,
}

fn bytes_of(obj: &Bound<'_, PyAny>) -> Option<Vec<u8>> {
    if let Ok(b) = obj.cast::<PyBytes>() {
        return Some(b.as_bytes().to_vec());
    }
    if let Ok(b) = obj.cast::<PyByteArray>() {
        return Some(b.to_vec());
    }
    if let Ok(b) = obj.cast::<RecvBuffer>() {
        return Some(b.borrow().inner.as_slice().to_vec());
    }
    None
}

#[pymethods]
impl RecvBuffer {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    fn __bool__(&self) -> bool {
        !self.inner.is_empty()
    }

    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_slice())
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let b = PyBytes::new(py, self.inner.as_slice());
        Ok(format!("RecvBuffer({})", b.repr()?))
    }

    fn __richcmp__(&self, py: Python<'_>, other: &Bound<'_, PyAny>, op: CompareOp) -> Py<PyAny> {
        let Some(o) = bytes_of(other) else {
            return py.NotImplemented();
        };
        let eq = self.inner.as_slice() == o.as_slice();
        match op {
            CompareOp::Eq => eq.into_pyobject(py).unwrap().to_owned().into_any().unbind(),
            CompareOp::Ne => (!eq)
                .into_pyobject(py)
                .unwrap()
                .to_owned()
                .into_any()
                .unbind(),
            _ => py.NotImplemented(),
        }
    }

    fn __contains__(&self, item: &Bound<'_, PyAny>) -> PyResult<bool> {
        if let Ok(n) = item.extract::<u8>() {
            return Ok(self.inner.as_slice().contains(&n));
        }
        let needle = bytes_of(item)
            .ok_or_else(|| PyTypeError::new_err("a bytes-like object or an int is required"))?;
        Ok(self.inner.find_first(&[needle.as_slice()], 0).is_some() || needle.is_empty())
    }

    fn __getitem__<'py>(
        &self,
        py: Python<'py>,
        key: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        PyBytes::new(py, self.inner.as_slice()).get_item(key)
    }

    /// Append *data* unless the buffer would then hold more than *limit* bytes (``None``: no
    /// limit). Returns whether it was appended.
    #[pyo3(signature = (data, limit=None))]
    fn push(&mut self, data: &[u8], limit: Option<usize>) -> bool {
        self.inner.push(data, limit)
    }

    /// Put *data* back at the front.
    fn unrecv(&mut self, data: &[u8]) {
        self.inner.unrecv(data);
    }

    /// Remove and return the first *n* bytes.
    fn take<'py>(&mut self, py: Python<'py>, n: usize) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.take(n))
    }

    fn clear(&mut self) {
        self.inner.clear();
    }

    /// The last *n* bytes.
    fn tail<'py>(&self, py: Python<'py>, n: usize) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.tail(n))
    }

    /// ``(index, length)`` of the earliest of *delims*, or ``None``; *searched* is how much of
    /// the buffer an earlier call already looked at.
    fn find(&self, delims: Vec<Bound<'_, PyBytes>>, searched: usize) -> Option<(usize, usize)> {
        let d: Vec<&[u8]> = delims.iter().map(|b| b.as_bytes()).collect();
        self.inner.find_first(&d, searched)
    }
}

/// Removes Telnet IAC sequences from a stream, also when they are split across reads.
#[pyclass(module = "hwntools._native")]
#[derive(Default)]
struct TelnetFilter {
    inner: CoreTelnet,
}

#[pymethods]
impl TelnetFilter {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn feed<'py>(&mut self, py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.feed(data))
    }
}

#[pyfunction]
fn strip_telnet<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &tb::strip_telnet(data))
}

fn recv_result<'py>(
    py: Python<'py>,
    got: Result<Vec<u8>, End>,
    eof: &str,
    closed: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    match got {
        Ok(data) => Ok(PyBytes::new(py, &data)),
        Err(End::Eof) => Err(PyEOFError::new_err(eof.to_owned())),
        Err(End::Error(msg)) => Err(PyEOFError::new_err(msg)),
        Err(End::Closed) => Err(PyEOFError::new_err(closed.to_owned())),
    }
}

#[cfg(unix)]
fn raw_handle(s: &TcpStream) -> i64 {
    use std::os::fd::AsRawFd;
    i64::from(s.as_raw_fd())
}

#[cfg(windows)]
fn raw_handle(s: &TcpStream) -> i64 {
    use std::os::windows::io::AsRawSocket;
    // SOCKET values fit in 63 bits in practice; Python's socket.dup takes the same int.
    s.as_raw_socket() as i64
}

/// A connected TCP socket, read by a background thread.
#[pyclass(frozen, module = "hwntools._native")]
struct TcpConnection {
    writer: RwLock<Option<TcpStream>>,
    pump: Pump,
    closed: AtomicBool,
    eof_message: String,
    error_prefix: String,
}

#[pymethods]
impl TcpConnection {
    /// Take over the connected socket *handle* (``socket.detach()``). :class:`EOFError` says
    /// *eof_message* when the peer closes the connection, and *error_prefix* plus the OS
    /// error when it breaks.
    #[new]
    #[pyo3(signature = (handle, eof_message="connection closed by peer".to_owned(), error_prefix=String::new()))]
    fn new(handle: i64, eof_message: String, error_prefix: String) -> PyResult<Self> {
        // SAFETY: the caller detached the socket from its Python object, so it is ours.
        let stream = unsafe { pump::tcp_from_raw(handle) }?;
        let pump = Pump::spawn(stream.try_clone()?, "hwn-tcp")?;
        Ok(TcpConnection {
            writer: RwLock::new(Some(stream)),
            pump,
            closed: AtomicBool::new(false),
            eof_message,
            error_prefix,
        })
    }

    /// Up to *numb* bytes, waiting at most *timeout* seconds (``None``: forever); ``b""`` on
    /// timeout. Raises :class:`EOFError` once the connection is closed.
    #[pyo3(signature = (numb, timeout=None))]
    fn recv<'py>(
        &self,
        py: Python<'py>,
        numb: usize,
        timeout: Option<f64>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let t = pump::timeout_from_secs(timeout);
        let got = py.detach(|| self.pump.recv(numb, t));
        let got = got.map_err(|e| match e {
            End::Error(msg) => End::Error(format!("{}{msg}", self.error_prefix)),
            other => other,
        });
        recv_result(py, got, &self.eof_message, "connection closed")
    }

    /// Write all of *data*.
    fn send(&self, py: Python<'_>, data: &[u8]) -> PyResult<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(PyEOFError::new_err("connection closed"));
        }
        py.detach(|| {
            let guard = self.writer.read().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(s) => {
                    let mut w: &TcpStream = s;
                    w.write_all(data).map_err(|e| e.to_string())
                }
                None => Err("connection closed".to_owned()),
            }
        })
        .map_err(|msg| PyEOFError::new_err(format!("{}{msg}", self.error_prefix)))
    }

    /// The OS handle of the socket (a file descriptor, or a ``SOCKET`` on Windows), for
    /// ``socket.dup``. Raises :class:`OSError` once the connection is closed.
    fn fileno(&self) -> PyResult<i64> {
        let guard = self.writer.read().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(s) => Ok(raw_handle(s)),
            None => Err(PyOSError::new_err("connection closed")),
        }
    }

    /// Shut the connection down and release the socket. Safe to call more than once.
    fn close(&self, py: Python<'_>) {
        self.closed.store(true, Ordering::SeqCst);
        py.detach(|| {
            if let Some(s) = self
                .writer
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                let _ = s.shutdown(Shutdown::Both);
            }
            self.pump.close();
            self.writer
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .take();
        });
    }
}

/// The reading end of a pipe (a child's stdout), read by a background thread.
#[pyclass(frozen, module = "hwntools._native")]
struct PipeReader {
    pump: Pump,
    eof_message: String,
}

#[pymethods]
impl PipeReader {
    /// Read a duplicate of *handle* (a file descriptor, or a ``HANDLE`` on Windows); the
    /// caller keeps and closes the original.
    #[new]
    fn new(handle: i64, eof_message: String) -> PyResult<Self> {
        // SAFETY: the handle belongs to a live file object of the caller during this call.
        let file = unsafe { pump::dup_pipe(handle) }?;
        Ok(PipeReader {
            pump: Pump::spawn(file, "hwn-pipe")?,
            eof_message,
        })
    }

    #[pyo3(signature = (numb, timeout=None))]
    fn recv<'py>(
        &self,
        py: Python<'py>,
        numb: usize,
        timeout: Option<f64>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let t = pump::timeout_from_secs(timeout);
        let got = py.detach(|| self.pump.recv(numb, t));
        recv_result(py, got, &self.eof_message, &self.eof_message)
    }

    fn close(&self) {
        self.pump.close();
    }
}

// ---------------------------------------------------------------------- device helpers

#[pyfunction]
fn uboot_strip_echo<'py>(py: Python<'py>, data: &[u8], cmd: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &dev::uboot_strip_echo(data, cmd))
}

#[pyfunction]
fn uboot_autoboot_banner(data: &[u8]) -> bool {
    dev::uboot_autoboot_banner(data)
}

#[pyfunction]
fn uboot_merge_bootargs(current: &str, extra: &str, replace_init: bool) -> String {
    dev::uboot_merge_bootargs(current, extra, replace_init)
}

#[pyfunction]
#[pyo3(signature = (name, value=None))]
fn uboot_setenv_command(py: Python<'_>, name: &str, value: Option<&str>) -> PyResult<String> {
    dev::uboot_setenv_command(name, value).map_err(|e| match e {
        SetenvError::BadName => match PyString::new(py, name).repr() {
            Ok(r) => PyValueError::new_err(format!("invalid env variable name {r}")),
            Err(err) => err,
        },
        SetenvError::MultiLine => PyValueError::new_err("env values must be single-line"),
    })
}

#[pyfunction]
fn shell_classify(py: Python<'_>, output: &[u8]) -> &'static str {
    py.detach(|| dev::shell_classify(output)).as_str()
}

#[pyfunction]
fn shell_marker_command(tag: &str, cmd: &str) -> (String, String, String) {
    dev::shell_marker_command(tag, cmd)
}

#[pyfunction]
fn shell_marked_output<'py>(
    py: Python<'py>,
    blob: &[u8],
    start: &[u8],
) -> Option<Bound<'py, PyBytes>> {
    py.detach(|| dev::shell_marked_output(blob, start))
        .map(|b| PyBytes::new(py, &b))
}

#[pyfunction]
fn shell_printf_escape(data: &[u8]) -> String {
    dev::shell_printf_escape(data)
}

#[pyfunction]
fn tcl_quote(arg: &str) -> String {
    dev::tcl_quote(arg)
}

#[pyfunction]
fn openocd_catch_command(command: &str) -> String {
    dev::openocd_catch_command(command)
}

/// ``(True, result)`` or ``(False, stripped error message)``.
#[pyfunction]
fn openocd_catch_reply(reply: &str) -> (bool, String) {
    match dev::openocd_catch_reply(reply) {
        Ok(r) => (true, r.to_owned()),
        Err(m) => (false, m.to_owned()),
    }
}

#[pyfunction]
fn openocd_reg_value(out: &str) -> Option<String> {
    dev::openocd_reg_value(out).map(str::to_owned)
}

fn number_err(py: Python<'_>, e: NumberError) -> PyErr {
    match e {
        NumberError::Invalid(word) => match PyString::new(py, &word).repr() {
            Ok(r) => PyValueError::new_err(format!("invalid literal for int() with base 0: {r}")),
            Err(err) => err,
        },
        NumberError::Negative => PyOverflowError::new_err("can't convert negative int to unsigned"),
        NumberError::TooBig => PyOverflowError::new_err("int too big to convert"),
        NumberError::Missing(i) => PyKeyError::new_err(i),
    }
}

#[pyfunction]
fn openocd_read_memory<'py>(
    py: Python<'py>,
    out: &str,
    step: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    let data = py
        .detach(|| dev::openocd_read_memory(out, step))
        .map_err(|e| number_err(py, e))?;
    Ok(PyBytes::new(py, &data))
}

#[pyfunction]
fn openocd_mem2array<'py>(
    py: Python<'py>,
    out: &str,
    step: usize,
    count: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    let data = py
        .detach(|| dev::openocd_mem2array(out, step, count))
        .map_err(|e| number_err(py, e))?;
    Ok(PyBytes::new(py, &data))
}

#[pyfunction]
fn openocd_write_memory(address: i128, data: &[u8], width: u32) -> PyResult<Vec<String>> {
    dev::openocd_write_memory(address, data, width)
        .ok_or_else(|| PyValueError::new_err("bad width or data length"))
}

/// ``(vendor, name, size in kB as digits, bus)`` for every chip flashrom reports.
#[pyfunction]
fn flashrom_chips(text: &str) -> Vec<(String, String, String, String)> {
    dev::flashrom_chips(text)
        .into_iter()
        .map(|c| {
            (
                c.vendor.to_owned(),
                c.name.to_owned(),
                c.size_kb.to_owned(),
                c.bus.to_owned(),
            )
        })
        .collect()
}

#[pyfunction]
fn score_output(py: Python<'_>, data: &[u8]) -> f64 {
    py.detach(|| dev::score_output(data))
}

#[pyfunction]
fn looks_like_console(py: Python<'_>, data: &[u8], min_bytes: usize, min_printable: f64) -> bool {
    py.detach(|| dev::looks_like_console(data, min_bytes, min_printable))
}

#[pyfunction]
fn console_hex_view<'py>(py: Python<'py>, data: &[u8], col: usize) -> (Bound<'py, PyBytes>, usize) {
    let (out, col) = dev::console_hex_view(data, col);
    (PyBytes::new(py, &out), col)
}

#[pyfunction]
fn console_timestamp_lines<'py>(
    py: Python<'py>,
    data: &[u8],
    stamp: &[u8],
    bol: bool,
) -> (Bound<'py, PyBytes>, bool) {
    let (out, bol) = dev::console_timestamp_lines(data, stamp, bol);
    (PyBytes::new(py, &out), bol)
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
    for f in [
        wrap_pyfunction!(cyclic, m)?,
        wrap_pyfunction!(cyclic_find, m)?,
        wrap_pyfunction!(hexdump, m)?,
        wrap_pyfunction!(xor, m)?,
        wrap_pyfunction!(printable_ratio, m)?,
        wrap_pyfunction!(safe_text, m)?,
        wrap_pyfunction!(strip_telnet, m)?,
        wrap_pyfunction!(uboot_strip_echo, m)?,
        wrap_pyfunction!(uboot_autoboot_banner, m)?,
        wrap_pyfunction!(uboot_merge_bootargs, m)?,
        wrap_pyfunction!(uboot_setenv_command, m)?,
        wrap_pyfunction!(shell_classify, m)?,
        wrap_pyfunction!(shell_marker_command, m)?,
        wrap_pyfunction!(shell_marked_output, m)?,
        wrap_pyfunction!(shell_printf_escape, m)?,
        wrap_pyfunction!(tcl_quote, m)?,
        wrap_pyfunction!(openocd_catch_command, m)?,
        wrap_pyfunction!(openocd_catch_reply, m)?,
        wrap_pyfunction!(openocd_reg_value, m)?,
        wrap_pyfunction!(openocd_read_memory, m)?,
        wrap_pyfunction!(openocd_mem2array, m)?,
        wrap_pyfunction!(openocd_write_memory, m)?,
        wrap_pyfunction!(flashrom_chips, m)?,
        wrap_pyfunction!(score_output, m)?,
        wrap_pyfunction!(looks_like_console, m)?,
        wrap_pyfunction!(console_hex_view, m)?,
        wrap_pyfunction!(console_timestamp_lines, m)?,
    ] {
        m.add_function(f)?;
    }
    m.add_class::<RecvBuffer>()?;
    m.add_class::<TelnetFilter>()?;
    m.add_class::<TcpConnection>()?;
    m.add_class::<PipeReader>()?;
    m.add("PUMP_QUEUE_LIMIT", pump::QUEUE_LIMIT)?;
    Ok(())
}
