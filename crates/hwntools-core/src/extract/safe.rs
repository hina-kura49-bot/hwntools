//! Path guards for extraction: member names may not leave the output directory, neither by
//! `..` nor through a symlink that an earlier member planted.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use super::pystr::repr_name;

/// A member name that is unsafe to extract (the message is the one for `UnsafePathError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafePath(pub String);

impl std::fmt::Display for UnsafePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Bytes of a member name as a path component (raw bytes on Unix, UTF-8 elsewhere).
pub fn os_name(bytes: &[u8]) -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(bytes).to_os_string()
    }
    #[cfg(not(unix))]
    {
        OsString::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// `str(path)` for messages.
pub fn show(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Whether `path` itself is a symlink (not followed).
pub fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// Like Python's `os.path.abspath`: absolute, with `.` and `..` removed lexically.
pub fn abspath(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut out = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

#[cfg(windows)]
fn simplify(p: PathBuf) -> PathBuf {
    // canonicalize() returns \\?\C:\... paths; Python's realpath() gives C:\...
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest.as_bytes().get(1) == Some(&b':') {
            return PathBuf::from(rest);
        }
    }
    p
}

#[cfg(not(windows))]
fn simplify(p: PathBuf) -> PathBuf {
    p
}

/// Like Python's `os.path.realpath` (not strict): symlinks in the existing part of `path` are
/// resolved, the part that does not exist yet is appended as it is.
pub fn realpath(path: &Path) -> PathBuf {
    let abs = abspath(path);
    if let Ok(real) = fs::canonicalize(&abs) {
        return simplify(real);
    }
    // Resolve the longest prefix that exists, then append the rest.
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    let mut head: &Path = &abs;
    while let Some(parent) = head.parent() {
        if let Some(name) = head.file_name() {
            tail.push(name);
        }
        head = parent;
        if let Ok(real) = fs::canonicalize(head) {
            let mut out = simplify(real);
            out.extend(tail.iter().rev());
            return out;
        }
    }
    abs
}

/// The components of a member name after Python's `PurePosixPath` clean-up: backslashes are
/// separators, a leading `/` is dropped (absolute names become relative), empty and `.`
/// components go away.
fn name_parts(name: &[u8]) -> Vec<&[u8]> {
    name.split(|&b| b == b'/' || b == b'\\')
        .filter(|p| !p.is_empty() && *p != b".")
        .collect()
}

/// `base / name` after checking that it cannot escape `base`.
///
/// Rejects NUL bytes, `..` components, empty names, any path whose existing components are
/// symlinks (so a planted symlink cannot redirect later writes) and a target that is a
/// symlink. Absolute names are made relative. `base` itself is trusted.
pub fn safe_join(base: &Path, name: &[u8]) -> Result<PathBuf, UnsafePath> {
    let shown = || repr_name(name);
    if name.contains(&0) {
        return Err(UnsafePath(format!("NUL byte in member name {}", shown())));
    }
    let parts = name_parts(name);
    if parts.is_empty() {
        return Err(UnsafePath(format!("empty member name {}", shown())));
    }
    if parts.iter().any(|p| *p == b"..") {
        return Err(UnsafePath(format!(
            "path traversal in member name {}",
            shown()
        )));
    }
    let base_real = realpath(base);
    let mut cur = base_real.clone();
    for part in &parts[..parts.len() - 1] {
        cur.push(os_name(part));
        if is_symlink(&cur) {
            return Err(UnsafePath(format!(
                "member {} goes through symlink {}",
                shown(),
                show(&cur)
            )));
        }
    }
    let target = cur.join(os_name(parts[parts.len() - 1]));
    if is_symlink(&target) {
        return Err(UnsafePath(format!(
            "member {} would overwrite symlink {}",
            shown(),
            show(&target)
        )));
    }
    let parent = target.parent().unwrap_or(&base_real);
    let resolved = if parent.exists() {
        realpath(parent)
    } else {
        parent.to_path_buf()
    };
    if !resolved.starts_with(&base_real) {
        return Err(UnsafePath(format!(
            "member {} resolves outside {}",
            shown(),
            show(base)
        )));
    }
    Ok(target)
}

/// `path` (a directory at or below `root`) after checking it the same way.
///
/// [`safe_join`] trusts its base. This is the check for a base that was derived from
/// extracted content: `path` must lie inside `root` and neither it nor any directory between
/// the two may be a symlink. `root` itself is trusted (the caller chose it).
pub fn safe_dir(root: &Path, path: &Path) -> Result<PathBuf, UnsafePath> {
    let root_real = realpath(root);
    let absolute = abspath(path);
    for anchor in [abspath(root), root_real.clone()] {
        let Ok(rel) = absolute.strip_prefix(&anchor) else {
            continue;
        };
        let mut cur = root_real.clone();
        for part in rel.components() {
            cur.push(part.as_os_str());
            if is_symlink(&cur) {
                return Err(UnsafePath(format!(
                    "directory {} goes through symlink {}",
                    repr_name(show(path).as_bytes()),
                    show(&cur)
                )));
            }
        }
        return Ok(cur);
    }
    Err(UnsafePath(format!(
        "directory {} is outside {}",
        repr_name(show(path).as_bytes()),
        show(root)
    )))
}

/// Python's `Path.mkdir(parents=True, exist_ok=True)`.
pub fn mkdir_p(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match path.parent() {
                Some(parent) if parent != path && !parent.as_os_str().is_empty() => {
                    mkdir_p(parent)?
                }
                _ => return Err(e),
            }
            match fs::create_dir(path) {
                Ok(()) => Ok(()),
                Err(_) if path.is_dir() => Ok(()),
                Err(e) => Err(e),
            }
        }
        Err(_) if path.is_dir() => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_and_refuses() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let real = realpath(base);
        assert_eq!(
            safe_join(base, b"a/b.txt").unwrap(),
            real.join("a").join("b.txt")
        );
        assert_eq!(
            safe_join(base, b"/etc/passwd").unwrap(),
            real.join("etc").join("passwd")
        );
        assert_eq!(safe_join(base, b"./x").unwrap(), real.join("x"));
        assert_eq!(safe_join(base, b"a\\b").unwrap(), real.join("a").join("b"));
        for bad in [
            &b"../x"[..],
            b"a/../../x",
            b"a\x00b",
            b"",
            b".",
            b"//",
            b"x/..",
        ] {
            assert!(safe_join(base, bad).is_err(), "{bad:?}");
        }
        let e = safe_join(base, b"a/../../x").unwrap_err();
        assert_eq!(e.0, "path traversal in member name 'a/../../x'");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        std::os::unix::fs::symlink("/tmp", base.join("link")).unwrap();
        let e = safe_join(base, b"link/x").unwrap_err();
        assert!(e.0.contains("goes through symlink"), "{e}");
        let e = safe_join(base, b"link").unwrap_err();
        assert!(e.0.contains("would overwrite symlink"), "{e}");
        let out = base.join("out");
        fs::create_dir(&out).unwrap();
        std::os::unix::fs::symlink(base, out.join("up")).unwrap();
        assert!(safe_dir(&out, &out.join("up")).is_err());
        assert!(safe_dir(&out, &out.join("up").join("deeper")).is_err());
        assert!(safe_dir(&out, &out.join("..").join("victim")).is_err());
        assert!(safe_dir(&out, base).is_err());
        assert_eq!(safe_dir(&out, &out).unwrap(), realpath(&out));
        assert_eq!(
            safe_dir(&out, &out.join("a").join("b")).unwrap(),
            realpath(&out).join("a").join("b")
        );
    }

    #[test]
    fn mkdir_p_like_python() {
        let tmp = tempfile::tempdir().unwrap();
        let deep = tmp.path().join("a").join("b").join("c");
        mkdir_p(&deep).unwrap();
        mkdir_p(&deep).unwrap();
        fs::write(tmp.path().join("f"), b"").unwrap();
        assert_eq!(
            mkdir_p(&tmp.path().join("f")).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(mkdir_p(&tmp.path().join("f").join("x")).is_err());
    }
}
