//! PERM-*: world-writable and setuid/setgid files.
//!
//! Relies on the extractor having preserved permission bits (unblob and
//! binwalk with `--preserve-symlinks`/root extraction usually do).

use crate::finding::{Finding, Severity};

pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;

/// Inspect the mode of a regular file or directory (symlinks must be skipped
/// by the caller, they are always 0777).
pub fn check_mode(rel: &str, mode: u32, is_dir: bool, out: &mut Vec<Finding>) {
    let perm = format!("{:04o}", mode & 0o7777);
    if mode & 0o002 != 0 {
        if is_dir {
            if mode & S_ISVTX == 0 {
                out.push(
                    Finding::new(
                        "PERM-001",
                        rel,
                        "directory is world-writable without the sticky bit",
                    )
                    .evidence(format!("mode {perm}")),
                );
            }
        } else {
            out.push(
                Finding::new("PERM-001", rel, "file is world-writable")
                    .evidence(format!("mode {perm}")),
            );
        }
    }
    if !is_dir {
        if mode & S_ISUID != 0 {
            out.push(
                Finding::new("PERM-002", rel, "setuid bit set").evidence(format!("mode {perm}")),
            );
        } else if mode & S_ISGID != 0 {
            out.push(
                Finding::new("PERM-002", rel, "setgid bit set")
                    .severity(Severity::Low)
                    .evidence(format!("mode {perm}")),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(mode: u32, is_dir: bool) -> Vec<(&'static str, Severity)> {
        let mut out = Vec::new();
        check_mode("/x", mode, is_dir, &mut out);
        out.iter().map(|f| (f.rule_id, f.severity)).collect()
    }

    #[test]
    fn world_writable_file() {
        assert_eq!(run(0o100666, false), vec![("PERM-001", Severity::Medium)]);
        assert!(run(0o100644, false).is_empty());
    }

    #[test]
    fn sticky_world_writable_dir_is_fine() {
        assert!(run(0o41777, true).is_empty());
        assert_eq!(run(0o40777, true), vec![("PERM-001", Severity::Medium)]);
    }

    #[test]
    fn setuid_and_setgid() {
        assert_eq!(run(0o104755, false), vec![("PERM-002", Severity::Medium)]);
        assert_eq!(run(0o102755, false), vec![("PERM-002", Severity::Low)]);
        // setgid directories are normal and not reported
        assert!(run(0o42755, true).is_empty());
    }
}
