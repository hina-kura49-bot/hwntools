//! fwsift: offline quick-check scanner for extracted embedded/IoT firmware.
//!
//! The library exposes the scanner so it can be embedded in other tooling;
//! the `fwsift` binary is a thin CLI around [`scanner::scan_rootfs`].

#![forbid(unsafe_code)]

pub mod checks;
pub mod finding;
pub mod image;
pub mod osv;
pub mod output;
pub mod rules;
pub mod scanner;
pub mod util;

pub use finding::{Finding, Severity};
pub use scanner::{scan_image, scan_rootfs, Options, ScanResult};
