//! Signature scanning: find known magic values in a firmware image and validate each hit
//! with a header parser, so that short magics do not flood the result with false matches.

use memchr::memmem;

use crate::crc::mtd_crc32;

/// A value in [`Parsed::info`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Info {
    Int(u64),
    Str(String),
}

/// What a header parser found: a description, the object's size when the header tells it,
/// and extra fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub description: String,
    pub size: Option<u64>,
    pub info: Vec<(String, Info)>,
}

impl Parsed {
    fn new(description: String, size: Option<u64>) -> Self {
        Parsed {
            description,
            size,
            info: Vec::new(),
        }
    }

    fn with(mut self, key: &str, value: Info) -> Self {
        self.info.push((key.to_string(), value));
        self
    }
}

/// A built-in header parser.
pub type BuiltinParser = fn(&[u8], usize) -> Option<Parsed>;

/// How a signature's hits are validated.
pub enum Check {
    /// Every hit of the magic is a match, described by the signature's description.
    None,
    /// A built-in header parser (see [`builtin_parser`]).
    Builtin(BuiltinParser),
    /// A parser supplied by the caller; [`find_signatures`] asks its `custom` callback.
    Custom,
}

/// A magic value to search for.
pub struct Signature {
    pub name: String,
    pub magic: Vec<u8>,
    pub check: Check,
    pub description: String,
    /// One match for the whole object: later hits of this signature inside a sized match are
    /// dropped (every JFFS2 node starts with the magic).
    pub merge: bool,
}

/// A validated hit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    pub offset: usize,
    pub name: String,
    pub description: String,
    pub size: Option<u64>,
    pub info: Vec<(String, Info)>,
}

/// Result of [`find_signatures`]: the matches sorted by offset (then name), and whether the
/// scan stopped at the match limit.
#[derive(Debug, Default)]
pub struct Matches {
    pub matches: Vec<Match>,
    pub truncated: bool,
}

/// Default limit on the number of matches. A blob made of nothing but a short magic would
/// otherwise cost gigabytes of memory for the list of matches.
pub const MAX_MATCHES: usize = 250_000;

fn be32(d: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}

fn rd16(d: &[u8], at: usize, big: bool) -> u16 {
    let b = [d[at], d[at + 1]];
    if big {
        u16::from_be_bytes(b)
    } else {
        u16::from_le_bytes(b)
    }
}

fn rd32(d: &[u8], at: usize, big: bool) -> u32 {
    let b = [d[at], d[at + 1], d[at + 2], d[at + 3]];
    if big {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}

fn rd64(d: &[u8], at: usize, big: bool) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[at..at + 8]);
    if big {
        u64::from_be_bytes(b)
    } else {
        u64::from_le_bytes(b)
    }
}

fn header(data: &[u8], off: usize, len: usize) -> Option<&[u8]> {
    data.get(off..off.checked_add(len)?)
}

/// Bytes as Latin-1 text (every byte is one character), like Python's ``decode("latin-1")``.
pub fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

/// Python's ``str.isspace()`` for Latin-1 characters.
fn py_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\x0b' | '\x0c' | '\r' | '\x1c'..='\x1f' | ' ' | '\u{85}' | '\u{a0}'
    )
}

fn uimage(data: &[u8], off: usize) -> Option<Parsed> {
    let hdr = header(data, off, 64)?;
    let (ts, size, load, ep) = (be32(hdr, 8), be32(hdr, 12), be32(hdr, 16), be32(hdr, 20));
    let (os, arch, typ, comp) = (hdr[28], hdr[29], hdr[30], hdr[31]);
    let raw = &hdr[32..64];
    let name = latin1(&raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())]);
    let compression = match comp {
        0 => "none".to_string(),
        1 => "gzip".to_string(),
        2 => "bzip2".to_string(),
        3 => "lzma".to_string(),
        4 => "lzo".to_string(),
        5 => "lz4".to_string(),
        6 => "zstd".to_string(),
        n => n.to_string(),
    };
    let description =
        format!("uImage \"{name}\", data size {size}, load {load:#x}, compression {compression}");
    Some(
        Parsed::new(description, Some(64 + u64::from(size)))
            .with("name", Info::Str(name))
            .with("load", Info::Int(load.into()))
            .with("entry", Info::Int(ep.into()))
            .with("timestamp", Info::Int(ts.into()))
            .with("os", Info::Int(os.into()))
            .with("arch", Info::Int(arch.into()))
            .with("type", Info::Int(typ.into()))
            .with("compression", Info::Str(compression)),
    )
}

fn fdt(data: &[u8], off: usize) -> Option<Parsed> {
    let hdr = header(data, off, 40)?;
    let (total, struct_off, strings_off, version) =
        (be32(hdr, 4), be32(hdr, 8), be32(hdr, 12), be32(hdr, 20));
    if !((0x40..=0x1000_0000).contains(&total)
        && (1..32).contains(&version)
        && struct_off < total
        && strings_off < total)
    {
        return None;
    }
    Some(
        Parsed::new(
            format!("Flattened device tree / FIT, size {total}, version {version}"),
            Some(total.into()),
        )
        .with("version", Info::Int(version.into())),
    )
}

fn squashfs(data: &[u8], off: usize) -> Option<Parsed> {
    let hdr = header(data, off, 96)?;
    let big = &hdr[..4] == b"sqsh";
    let inodes = rd32(hdr, 4, big);
    let block_size = rd32(hdr, 12, big);
    let (major, minor) = (rd16(hdr, 28, big), rd16(hdr, 30, big));
    let bytes_used = rd64(hdr, 40, big);
    if !(2..=4).contains(&major) || block_size & block_size.wrapping_sub(1) != 0 {
        return None;
    }
    let endian = if big { "big" } else { "little" };
    Some(
        Parsed::new(
            format!(
                "SquashFS v{major}.{minor} ({endian} endian), {inodes} inodes, size {bytes_used}"
            ),
            if major == 4 { Some(bytes_used) } else { None },
        )
        .with("version", Info::Str(format!("{major}.{minor}"))),
    )
}

fn elf(data: &[u8], off: usize) -> Option<Parsed> {
    let hdr = header(data, off, 20)?;
    if !matches!(hdr[4], 1 | 2) || !matches!(hdr[5], 1 | 2) {
        return None;
    }
    let bits: u64 = if hdr[4] == 1 { 32 } else { 64 };
    let big = hdr[5] == 2;
    let machine = rd16(hdr, 18, big);
    let m = match machine {
        3 => "x86".to_string(),
        8 => "MIPS".to_string(),
        20 => "PowerPC".to_string(),
        40 => "ARM".to_string(),
        62 => "x86-64".to_string(),
        94 => "Xtensa".to_string(),
        183 => "AArch64".to_string(),
        243 => "RISC-V".to_string(),
        n => format!("machine {n}"),
    };
    let order = if big { "MSB" } else { "LSB" };
    Some(Parsed::new(format!("ELF {bits}-bit {order} {m}"), None).with("bits", Info::Int(bits)))
}

fn gzip(data: &[u8], off: usize) -> Option<Parsed> {
    let hdr = header(data, off, 10)?;
    if hdr[3] & 0xE0 != 0 {
        return None;
    }
    Some(Parsed::new("gzip compressed data".to_string(), None))
}

fn lzma(data: &[u8], off: usize) -> Option<Parsed> {
    let hdr = header(data, off, 13)?;
    if hdr[0] >= 9 * 5 * 5 {
        return None;
    }
    let dict_size = rd32(hdr, 1, false);
    let usize_ = rd64(hdr, 5, false);
    if dict_size & dict_size.wrapping_sub(1) != 0 || !((1 << 12)..=(1 << 28)).contains(&dict_size) {
        return None;
    }
    if usize_ != u64::MAX && usize_ > 1 << 32 {
        return None;
    }
    Some(
        Parsed::new(format!("LZMA compressed data, dict {dict_size}"), None)
            .with("uncompressed_size", Info::Int(usize_)),
    )
}

/// JFFS2 node types; a node is marked obsolete by clearing the 0x2000 ("accurate") bit.
const JFFS2_TYPES: [u16; 7] = [0xE001, 0xE002, 0x2003, 0x2004, 0x2006, 0xE008, 0xE009];
const JFFS2_MAX_NODE: u32 = 1 << 20;

/// Length of the little-endian JFFS2 node at `off` (padded to 4), or `None` if the header is
/// not a node: magic, known node type, sane length and header CRC must all agree.
pub fn jffs2_node(data: &[u8], off: usize) -> Option<usize> {
    let hdr = header(data, off, 12)?;
    let (magic, nodetype) = (rd16(hdr, 0, false), rd16(hdr, 2, false));
    let (totlen, hdr_crc) = (rd32(hdr, 4, false), rd32(hdr, 8, false));
    if magic != 0x1985 || !JFFS2_TYPES.contains(&(nodetype | 0x2000)) {
        return None;
    }
    if !(12..=JFFS2_MAX_NODE).contains(&totlen) || off.checked_add(totlen as usize)? > data.len() {
        return None;
    }
    if mtd_crc32(&hdr[..8]) != hdr_crc {
        return None;
    }
    Some((totlen as usize + 3) & !3)
}

/// End of a run of 4-byte erased (`ff ff ff ff`) or zeroed words starting at `pos`.
fn skip_gap(data: &[u8], mut pos: usize) -> usize {
    while let Some(w) = data.get(pos..pos + 4) {
        if w == [0xFF; 4] || w == [0; 4] {
            pos += 4;
        } else {
            break;
        }
    }
    pos
}

fn jffs2(data: &[u8], off: usize) -> Option<Parsed> {
    let mut step = jffs2_node(data, off)?;
    let (mut nodes, mut pos) = (0u64, off);
    let end = loop {
        nodes += 1;
        pos += step;
        let end = pos;
        pos = skip_gap(data, pos);
        match jffs2_node(data, pos) {
            Some(s) => step = s,
            None => break end,
        }
    };
    let size = (end - off) as u64;
    Some(
        Parsed::new(
            format!("JFFS2 filesystem (LE), {nodes} nodes, size {size}"),
            Some(size),
        )
        .with("nodes", Info::Int(nodes)),
    )
}

/// The built-in parser called `key` (the names used by [`builtin_signatures`]).
pub fn builtin_parser(key: &str) -> Option<BuiltinParser> {
    Some(match key {
        "uimage" => uimage,
        "fdt" => fdt,
        "squashfs" => squashfs,
        "elf" => elf,
        "gzip" => gzip,
        "lzma" => lzma,
        "jffs2" => jffs2,
        _ => return None,
    })
}

/// `(name, magic, built-in parser key, description, merge)`.
pub type BuiltinEntry = (
    &'static str,
    &'static [u8],
    Option<&'static str>,
    &'static str,
    bool,
);

/// Every built-in signature, in the order they are scanned.
pub const BUILTIN: &[BuiltinEntry] = &[
    (
        "uimage",
        b"\x27\x05\x19\x56",
        Some("uimage"),
        "U-Boot legacy image",
        false,
    ),
    (
        "fdt",
        b"\xd0\x0d\xfe\xed",
        Some("fdt"),
        "Device tree blob / FIT image",
        false,
    ),
    (
        "squashfs",
        b"hsqs",
        Some("squashfs"),
        "SquashFS (LE)",
        false,
    ),
    (
        "squashfs",
        b"sqsh",
        Some("squashfs"),
        "SquashFS (BE)",
        false,
    ),
    ("gzip", b"\x1f\x8b\x08", Some("gzip"), "gzip", false),
    ("xz", b"\xfd7zXZ\x00", None, "xz compressed data", false),
    ("lzma", b"\x5d\x00\x00", Some("lzma"), "LZMA", false),
    ("elf", b"\x7fELF", Some("elf"), "ELF", false),
    (
        "zstd",
        b"\x28\xb5\x2f\xfd",
        None,
        "Zstandard compressed data",
        false,
    ),
    ("bzip2", b"BZh", None, "bzip2 compressed data", false),
    ("lz4", b"\x04\x22\x4d\x18", None, "LZ4 frame", false),
    ("cpio", b"070701", None, "cpio archive (newc)", false),
    ("cramfs", b"\x45\x3d\xcd\x28", None, "CramFS", false),
    (
        "jffs2",
        b"\x85\x19",
        Some("jffs2"),
        "JFFS2 filesystem (LE)",
        true,
    ),
    ("ubi", b"UBI#", None, "UBI erase counter header", false),
    ("ubifs", b"\x31\x18\x10\x06", None, "UBIFS node", false),
    ("zip", b"PK\x03\x04", None, "ZIP archive", false),
    (
        "android_boot",
        b"ANDROID!",
        None,
        "Android boot image",
        false,
    ),
    (
        "pem_key",
        b"-----BEGIN ",
        None,
        "PEM block (key or certificate)",
        false,
    ),
];

/// The built-in signatures as [`Signature`] values.
pub fn builtin_signatures() -> Vec<Signature> {
    BUILTIN
        .iter()
        .map(|&(name, magic, key, description, merge)| Signature {
            name: name.to_string(),
            magic: magic.to_vec(),
            check: match key.and_then(builtin_parser) {
                Some(p) => Check::Builtin(p),
                None => Check::None,
            },
            description: description.to_string(),
            merge,
        })
        .collect()
}

fn pem_description(data: &[u8], off: usize) -> String {
    let window = &data[off..data.len().min(off + 80)];
    let end = match window.iter().position(|&b| b == b'\n') {
        Some(n) => off + n,
        None => data.len().min(off + 40),
    };
    latin1(&data[off..end]).trim_matches(py_space).to_string()
}

/// Scan `data` for `signatures` and return the validated matches, sorted by offset (then name).
///
/// * `wanted`: only these signature names (all when `None`).
/// * `alignment`: only offsets that are multiples of it (1 = every offset).
/// * `limit`: at most this many matches, the ones at the lowest offsets (0 = no limit);
///   [`Matches::truncated`] is set when there were more.
/// * `custom(i, data, off)` validates hits of `signatures[i]` when its check is
///   [`Check::Custom`]; an error stops the scan and is returned.
pub fn find_signatures<E>(
    data: &[u8],
    signatures: &[Signature],
    wanted: Option<&[String]>,
    alignment: usize,
    limit: usize,
    mut custom: impl FnMut(usize, &[u8], usize) -> Result<Option<Parsed>, E>,
) -> Result<Matches, E> {
    let mut out = Matches::default();
    for (i, sig) in signatures.iter().enumerate() {
        if let Some(w) = wanted {
            if !w.contains(&sig.name) {
                continue;
            }
        }
        if sig.magic.is_empty() {
            continue;
        }
        let mut found = 0usize;
        let mut merged_until = 0usize;
        for off in memmem::find_iter(data, &sig.magic) {
            if limit > 0 && found > limit {
                break; // one more than the limit: enough to know
            }
            if alignment > 1 && off % alignment != 0 {
                continue;
            }
            if off < merged_until {
                continue;
            }
            let parsed = match &sig.check {
                Check::None => Some(Parsed::new(sig.description.clone(), None)),
                Check::Builtin(parse) => parse(data, off),
                Check::Custom => custom(i, data, off)?,
            };
            let Some(mut p) = parsed else { continue };
            if sig.name == "pem_key" {
                p.description = pem_description(data, off);
            }
            if sig.merge {
                if let Some(size) = p.size.filter(|&s| s > 0) {
                    merged_until = off.saturating_add(usize::try_from(size).unwrap_or(usize::MAX));
                }
            }
            out.matches.push(Match {
                offset: off,
                name: sig.name.clone(),
                description: p.description,
                size: p.size,
                info: p.info,
            });
            found += 1;
        }
    }
    out.matches
        .sort_by(|a, b| (a.offset, &a.name).cmp(&(b.offset, &b.name)));
    if limit > 0 && out.matches.len() > limit {
        out.matches.truncate(limit);
        out.truncated = true;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(data: &[u8]) -> Vec<Match> {
        find_signatures::<()>(
            data,
            &builtin_signatures(),
            None,
            1,
            MAX_MATCHES,
            |_, _, _| Ok(None),
        )
        .unwrap()
        .matches
    }

    #[test]
    fn rejects_garbage_headers() {
        assert!(scan(&[0x27, 0x05, 0x19, 0x56, 0, 0, 0, 0, 0, 0]).is_empty());
        let mut fdt = vec![0xd0, 0x0d, 0xfe, 0xed];
        fdt.extend([0xff; 60]);
        assert!(scan(&fdt).is_empty());
        let mut lz = vec![0x5d, 0, 0, 0, 0, 0];
        lz.extend([0; 20]);
        assert!(scan(&lz).is_empty());
    }

    #[test]
    fn jffs2_noise_is_not_a_node() {
        let data: Vec<u8> = (0..4000u32)
            .map(|i| {
                if i % 64 == 7 {
                    0x85
                } else if i % 64 == 8 {
                    0x19
                } else {
                    (i * 7) as u8
                }
            })
            .collect();
        assert!(scan(&data).iter().all(|m| m.name != "jffs2"));
    }

    #[test]
    fn limit_and_truncation() {
        let data = b"BZh".repeat(5000);
        let sigs = builtin_signatures();
        let capped = find_signatures::<()>(&data, &sigs, None, 1, 100, |_, _, _| Ok(None)).unwrap();
        assert_eq!(capped.matches.len(), 100);
        assert!(capped.truncated);
        let all = find_signatures::<()>(&data, &sigs, None, 1, 0, |_, _, _| Ok(None)).unwrap();
        assert_eq!(all.matches.len(), 5000);
        assert!(!all.truncated);
    }

    #[test]
    fn pem_description_is_trimmed_like_python() {
        let m = scan(b"xx-----BEGIN RSA PRIVATE KEY-----  \r\nAAAA");
        assert_eq!(m[0].description, "-----BEGIN RSA PRIVATE KEY-----");
    }
}
