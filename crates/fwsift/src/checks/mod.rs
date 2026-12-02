//! Individual checks. Each check inspects one file at a time through [`FileCtx`].

pub mod ai_models;
pub mod components;
pub mod credentials;
pub mod elf;
pub mod perms;
pub mod secrets;
pub mod services;
pub mod update;

use std::borrow::Cow;

/// A regular file loaded from the firmware root.
pub struct FileCtx<'a> {
    /// Path inside the firmware, starting with `/`.
    pub rel: &'a str,
    pub data: &'a [u8],
    pub is_elf: bool,
    pub is_text: bool,
}

impl<'a> FileCtx<'a> {
    pub fn new(rel: &'a str, data: &'a [u8]) -> Self {
        FileCtx {
            rel,
            data,
            is_elf: crate::util::is_elf(data),
            is_text: crate::util::is_text(data),
        }
    }

    pub fn text(&self) -> Cow<'a, str> {
        String::from_utf8_lossy(self.data)
    }
}
