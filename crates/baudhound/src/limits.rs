//! Resource limits for loading captures.
//!
//! Capture files come from other people's tools and, for `.sr`, are compressed: a few
//! kilobytes can unpack to gigabytes of samples, and every toggle of every channel costs
//! eight bytes of memory. The loaders stop with an error at these bounds instead of
//! exhausting memory. The defaults are far above what a UART capture needs.

/// Bounds applied while a capture is loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Edges kept in memory, summed over all channels.
    pub max_edges: u64,
    /// Decompressed logic data read from one `.sr` session, in bytes.
    pub max_sr_bytes: u64,
    /// Size of the `metadata` entry of a `.sr` session, in bytes.
    pub max_metadata_bytes: u64,
    /// Channels in one capture.
    pub max_channels: usize,
    /// Characters kept of a channel name; longer names are cut and end in `…`.
    pub max_name_chars: usize,
}

impl Limits {
    /// 50 million edges: 400 MB of edge lists.
    pub const DEFAULT_MAX_EDGES: u64 = 50_000_000;
    /// 4 GiB of samples per `.sr` session.
    pub const DEFAULT_MAX_SR_BYTES: u64 = 4 * 1024 * 1024 * 1024;
    /// 1 MiB of `.sr` metadata.
    pub const DEFAULT_MAX_METADATA_BYTES: u64 = 1024 * 1024;
    /// 256 channels (`.sr` and raw captures have at most 64).
    pub const DEFAULT_MAX_CHANNELS: usize = 256;
    /// 64 characters per channel name.
    pub const DEFAULT_MAX_NAME_CHARS: usize = 64;

    /// Shortens a channel name to `max_name_chars` characters.
    pub fn clip_name(&self, name: &str) -> String {
        if name.chars().count() <= self.max_name_chars {
            return name.to_string();
        }
        let mut out: String = name
            .chars()
            .take(self.max_name_chars.saturating_sub(1))
            .collect();
        out.push('…');
        out
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_edges: Self::DEFAULT_MAX_EDGES,
            max_sr_bytes: Self::DEFAULT_MAX_SR_BYTES,
            max_metadata_bytes: Self::DEFAULT_MAX_METADATA_BYTES,
            max_channels: Self::DEFAULT_MAX_CHANNELS,
            max_name_chars: Self::DEFAULT_MAX_NAME_CHARS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clips_long_names_on_character_boundaries() {
        let l = Limits {
            max_name_chars: 4,
            ..Limits::default()
        };
        assert_eq!(l.clip_name("TX"), "TX");
        assert_eq!(l.clip_name("abcd"), "abcd");
        assert_eq!(l.clip_name("abcde"), "abc…");
        assert_eq!(l.clip_name("日本語の名前"), "日本語…");
    }
}
