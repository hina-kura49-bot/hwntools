//! The Rust core of hwntools.
//!
//! Everything here works on byte slices and plain values and does no I/O of its own; the
//! Python package (`hwntools`) calls it through the `hwntools._native` extension built from
//! `crates/hwntools-py`. Inputs come from firmware images and devices, so every parser is
//! written for hostile data: lengths are checked before slicing and arithmetic saturates.

pub mod crc;
pub mod entropy;
pub mod parsing;
pub mod signatures;
