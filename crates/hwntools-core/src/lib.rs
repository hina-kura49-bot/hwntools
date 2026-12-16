//! The Rust core of hwntools.
//!
//! Everything here works on byte slices and plain values and does no I/O of its own, except
//! [`extract`], the built-in firmware extractor, which writes files (through its path guard)
//! and runs external extractors. The Python package (`hwntools`) calls it through the `hwntools._native` extension built from
//! `crates/hwntools-py`. Inputs come from firmware images and devices, so every parser is
//! written for hostile data: lengths are checked before slicing and arithmetic saturates.
//! Everything here works on byte slices and plain values; the Python package (`hwntools`)
//! calls it through the `hwntools._native` extension built from `crates/hwntools-py`. Only
//! [`pump`] does I/O: it runs the reader threads of the TCP and process tubes. Inputs come
//! from firmware images and devices, so every parser is written for hostile data: lengths are
//! checked before slicing and arithmetic saturates.

pub mod crc;
pub mod devices;
pub mod entropy;
pub mod extract;
pub mod parsing;
pub mod pump;
pub mod signatures;
pub mod tube;
pub mod util;
