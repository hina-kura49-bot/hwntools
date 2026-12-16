//! `hwntools._native`: the Python bindings of `hwntools-core`.
//!
//! The Python package keeps the public API (dataclasses, argument checks, docstrings); the
//! functions here do the work. Heavy pure functions release the GIL while they run.

use std::collections::HashMap;

use hwntools_core::{crc, entropy, parsing, signatures as sig};
use pyo3::exceptions::{PyTypeError, PyValueError};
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

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(shannon_entropy, m)?)?;
    m.add_function(wrap_pyfunction!(entropy_map, m)?)?;
    m.add_function(wrap_pyfunction!(crc32, m)?)?;
    m.add_function(wrap_pyfunction!(crc_generic, m)?)?;
    m.add_function(wrap_pyfunction!(find_signatures, m)?)?;
    m.add_function(wrap_pyfunction!(parse_md_b, m)?)?;
    m.add_function(wrap_pyfunction!(parse_env, m)?)?;
    m.add("MAX_MATCHES", sig::MAX_MATCHES)?;
    Ok(())
}
