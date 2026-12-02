//! Output formats: human-readable text, JSON and SARIF 2.1.0.

mod json;
mod sarif;
mod text;

pub use json::render as json;
pub use sarif::render as sarif;
pub use text::{render as text, render_servers as servers_text};

use std::path::Path;

/// Display a path relative to the current directory when possible.
pub fn display_path(path: &Path) -> String {
    let rel = std::env::current_dir()
        .ok()
        .and_then(|cwd| path.strip_prefix(&cwd).ok().map(Path::to_path_buf));
    rel.as_deref()
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
