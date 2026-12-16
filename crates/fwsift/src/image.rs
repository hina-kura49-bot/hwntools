//! Raw firmware image triage: locate well-known container signatures.
//!
//! This does not extract anything; it reports offsets so the analyst can run
//! binwalk/unblob/dd on the right regions.

use memchr::memmem;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Signature {
    pub offset: u64,
    pub kind: &'static str,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// Fixed-width integer reader at an offset.
type Rd<T> = fn(&[u8], usize) -> Option<T>;

fn be16(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(d.get(o..o + 2)?.try_into().ok()?))
}
fn le16(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?))
}
fn be32(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(o..o + 4)?.try_into().ok()?))
}
fn le32(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
}
fn le64(d: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(o..o + 8)?.try_into().ok()?))
}
fn be64(d: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_be_bytes(d.get(o..o + 8)?.try_into().ok()?))
}

/// Standard CRC-32 (IEEE 802.3), as used by uImage headers.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn cstr(d: &[u8]) -> String {
    let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
    String::from_utf8_lossy(&d[..end])
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

fn squashfs(d: &[u8], o: usize) -> Option<Signature> {
    let le = &d[o..o + 4] == b"hsqs";
    let (r16, r32, r64): (Rd<u16>, Rd<u32>, Rd<u64>) = if le {
        (le16, le32, le64)
    } else {
        (be16, be32, be64)
    };
    let major = r16(d, o + 28)?;
    let minor = r16(d, o + 30)?;
    if !(2..=4).contains(&major) {
        return None;
    }
    let mut size = None;
    let mut desc = format!(
        "SquashFS v{major}.{minor}, {}",
        if le { "little endian" } else { "big endian" }
    );
    if major == 4 {
        let block = r32(d, o + 12)?;
        if !block.is_power_of_two() || !(4096..=1 << 20).contains(&block) {
            return None;
        }
        let comp = match r16(d, o + 20)? {
            1 => "gzip",
            2 => "lzma",
            3 => "lzo",
            4 => "xz",
            5 => "lz4",
            6 => "zstd",
            _ => "unknown compression",
        };
        let used = r64(d, o + 40)?;
        size = Some(used);
        desc.push_str(&format!(", {comp}, block size {block}, {used} bytes"));
    }
    Some(Signature {
        offset: o as u64,
        kind: "squashfs",
        description: desc,
        size,
    })
}

fn cramfs(d: &[u8], o: usize) -> Option<Signature> {
    if d.get(o + 16..o + 32)? != b"Compressed ROMFS" {
        return None;
    }
    let le = d[o] == 0x45;
    let size = if le { le32(d, o + 4)? } else { be32(d, o + 4)? };
    Some(Signature {
        offset: o as u64,
        kind: "cramfs",
        description: format!(
            "CramFS, {}, {size} bytes",
            if le { "little endian" } else { "big endian" }
        ),
        size: Some(size as u64),
    })
}

fn uimage(d: &[u8], o: usize) -> Option<Signature> {
    let hdr = d.get(o..o + 64)?;
    let hcrc = be32(hdr, 4)?;
    let mut copy = hdr.to_vec();
    copy[4..8].fill(0);
    if crc32(&copy) != hcrc {
        return None;
    }
    let size = be32(hdr, 12)?;
    let os = match hdr[28] {
        5 => "Linux",
        17 => "firmware",
        _ => "other OS",
    };
    let arch = match hdr[29] {
        2 => "ARM",
        3 => "x86",
        5 => "MIPS",
        6 => "MIPS64",
        15 => "SuperH",
        20 => "PowerPC",
        22 => "AArch64",
        26 => "RISC-V",
        _ => "other arch",
    };
    let ty = match hdr[30] {
        1 => "standalone",
        2 => "kernel",
        3 => "ramdisk",
        4 => "multi-file",
        5 => "firmware",
        6 => "script",
        8 => "flat_dt",
        _ => "other type",
    };
    let comp = match hdr[31] {
        0 => "none",
        1 => "gzip",
        2 => "bzip2",
        3 => "lzma",
        4 => "lzo",
        5 => "lz4",
        6 => "zstd",
        _ => "unknown",
    };
    let name = cstr(&hdr[32..64]);
    Some(Signature {
        offset: o as u64,
        kind: "uimage",
        description: format!(
            "uImage \"{name}\", {os} {arch} {ty}, {comp} compressed, {size} bytes payload"
        ),
        size: Some(size as u64 + 64),
    })
}

fn fdt(d: &[u8], o: usize) -> Option<Signature> {
    let total = be32(d, o + 4)? as usize;
    let version = be32(d, o + 20)?;
    let last_comp = be32(d, o + 24)?;
    if total < 40 || total > d.len() - o || !(1..=17).contains(&version) || last_comp > version {
        return None;
    }
    let blob = &d[o..o + total];
    let is_fit = memmem::find(blob, b"images\0").is_some()
        && memmem::find(blob, b"configurations\0").is_some();
    let (kind, what) = if is_fit {
        ("fit", "FIT image (Flattened Image Tree)")
    } else {
        ("dtb", "Device tree blob")
    };
    Some(Signature {
        offset: o as u64,
        kind,
        description: format!("{what}, version {version}, {total} bytes"),
        size: Some(total as u64),
    })
}

fn gzip(d: &[u8], o: usize) -> Option<Signature> {
    let flags = *d.get(o + 3)?;
    let xfl = *d.get(o + 8)?;
    let os = *d.get(o + 9)?;
    if flags & 0xe0 != 0 || !matches!(xfl, 0 | 2 | 4) || (os > 13 && os != 255) {
        return None;
    }
    let mut desc = "gzip compressed data".to_string();
    if flags & 0x08 != 0 {
        let mut p = o + 10;
        if flags & 0x04 != 0 {
            p += 2 + le16(d, p)? as usize;
        }
        let name = cstr(d.get(p..(p + 64).min(d.len()))?);
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_graphic()) {
            desc.push_str(&format!(", original name \"{name}\""));
        }
    }
    Some(Signature {
        offset: o as u64,
        kind: "gzip",
        description: desc,
        size: None,
    })
}

fn xz(d: &[u8], o: usize) -> Option<Signature> {
    if *d.get(o + 6)? != 0 || *d.get(o + 7)? > 0x0f {
        return None;
    }
    Some(Signature {
        offset: o as u64,
        kind: "xz",
        description: "xz compressed data".into(),
        size: None,
    })
}

fn lzma(d: &[u8], o: usize) -> Option<Signature> {
    let dict = le32(d, o + 1)?;
    let usize_ = le64(d, o + 5)?;
    if !dict.is_power_of_two() || !(1 << 16..=1 << 26).contains(&dict) {
        return None;
    }
    if usize_ != u64::MAX && (usize_ == 0 || usize_ > 1 << 32) {
        return None;
    }
    let size_desc = if usize_ == u64::MAX {
        "unknown size".to_string()
    } else {
        format!("{usize_} bytes uncompressed")
    };
    Some(Signature {
        offset: o as u64,
        kind: "lzma",
        description: format!("LZMA compressed data, dictionary {dict}, {size_desc}"),
        size: None,
    })
}

/// Collapse runs of per-block headers (UBI erase blocks, JFFS2 nodes) into one entry.
fn runs(offsets: &[usize], max_gap: usize, min_len: usize) -> Vec<(usize, usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < offsets.len() {
        let start = offsets[i];
        let mut j = i;
        while j + 1 < offsets.len() && offsets[j + 1] - offsets[j] <= max_gap {
            j += 1;
        }
        let count = j - i + 1;
        if count >= min_len {
            out.push((start, offsets[j], count));
        }
        i = j + 1;
    }
    out
}

const JFFS2_NODETYPES: &[u16] = &[0xe001, 0xe002, 0x2003, 0x2004, 0x2006, 0xe008, 0xe009];

/// Scan a raw image for container signatures, sorted by offset.
pub fn scan(d: &[u8]) -> Vec<Signature> {
    let mut sigs: Vec<Signature> = Vec::new();
    let each =
        |magic: &[u8], f: fn(&[u8], usize) -> Option<Signature>, sigs: &mut Vec<Signature>| {
            for o in memmem::find_iter(d, magic) {
                if let Some(s) = f(d, o) {
                    sigs.push(s);
                }
            }
        };
    each(b"hsqs", squashfs, &mut sigs);
    each(b"sqsh", squashfs, &mut sigs);
    each(&[0x45, 0x3d, 0xcd, 0x28], cramfs, &mut sigs);
    each(&[0x28, 0xcd, 0x3d, 0x45], cramfs, &mut sigs);
    each(&[0x27, 0x05, 0x19, 0x56], uimage, &mut sigs);
    each(&[0xd0, 0x0d, 0xfe, 0xed], fdt, &mut sigs);
    each(&[0x1f, 0x8b, 0x08], gzip, &mut sigs);
    each(&[0xfd, b'7', b'z', b'X', b'Z', 0x00], xz, &mut sigs);
    each(&[0x5d, 0x00, 0x00], lzma, &mut sigs);

    // UBI: one EC header per physical erase block.
    let ubi: Vec<usize> = memmem::find_iter(d, b"UBI#")
        .filter(|&o| d.get(o + 4) == Some(&1))
        .collect();
    for (start, last, count) in runs(&ubi, 4 << 20, 1) {
        let peb = if count > 1 {
            (last - start) / (count - 1)
        } else {
            0
        };
        let mut desc = format!("UBI image, {count} erase block header(s)");
        if peb > 0 {
            desc.push_str(&format!(", ~{} KiB PEB", peb / 1024));
        }
        sigs.push(Signature {
            offset: start as u64,
            kind: "ubi",
            description: desc,
            size: Some((last - start).saturating_add(peb) as u64),
        });
    }

    // JFFS2: magic 0x1985 followed by a known node type, 4-byte aligned.
    for (le, magic) in [(true, [0x85u8, 0x19]), (false, [0x19u8, 0x85])] {
        let hits: Vec<usize> = memmem::find_iter(d, &magic)
            .filter(|o| o % 4 == 0)
            .filter(|&o| {
                let nt = if le { le16(d, o + 2) } else { be16(d, o + 2) };
                nt.is_some_and(|nt| JFFS2_NODETYPES.contains(&nt))
            })
            .collect();
        for (start, last, count) in runs(&hits, 1 << 20, 2) {
            sigs.push(Signature {
                offset: start as u64,
                kind: "jffs2",
                description: format!(
                    "JFFS2 filesystem, {}, {count} nodes",
                    if le { "little endian" } else { "big endian" }
                ),
                size: Some((last - start) as u64),
            });
        }
    }

    // Drop compression hits that fall inside an identified filesystem region.
    let regions: Vec<(u64, u64)> = sigs
        .iter()
        .filter(|s| matches!(s.kind, "squashfs" | "cramfs" | "ubi" | "jffs2"))
        .filter_map(|s| s.size.map(|sz| (s.offset, s.offset.saturating_add(sz))))
        .collect();
    sigs.retain(|s| {
        !matches!(s.kind, "gzip" | "xz" | "lzma")
            || !regions.iter().any(|(a, b)| s.offset > *a && s.offset < *b)
    });
    sigs.sort_by_key(|s| (s.offset, s.kind));
    sigs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn squashfs_header(size: u64) -> Vec<u8> {
        let mut h = vec![0u8; 96];
        h[0..4].copy_from_slice(b"hsqs");
        h[4..8].copy_from_slice(&10u32.to_le_bytes()); // inodes
        h[12..16].copy_from_slice(&131072u32.to_le_bytes()); // block size
        h[20..22].copy_from_slice(&4u16.to_le_bytes()); // xz
        h[28..30].copy_from_slice(&4u16.to_le_bytes()); // major
        h[30..32].copy_from_slice(&0u16.to_le_bytes()); // minor
        h[40..48].copy_from_slice(&size.to_le_bytes());
        h
    }

    fn uimage_header(name: &str, payload: u32) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(&[0x27, 0x05, 0x19, 0x56]);
        h[12..16].copy_from_slice(&payload.to_be_bytes());
        h[28] = 5; // Linux
        h[29] = 5; // MIPS
        h[30] = 2; // kernel
        h[31] = 3; // lzma
        h[32..32 + name.len()].copy_from_slice(name.as_bytes());
        let crc = crc32(&h);
        h[4..8].copy_from_slice(&crc.to_be_bytes());
        h
    }

    #[test]
    fn crc32_known_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn finds_uimage_and_squashfs_at_offsets() {
        let mut img = vec![0xffu8; 0x100];
        img.extend(uimage_header("Linux-4.14.180", 0x40));
        img.extend(vec![0u8; 0x40]);
        let sq_off = img.len();
        img.extend(squashfs_header(4096));
        img.extend(vec![0u8; 4096]);
        let s = scan(&img);
        let kinds: Vec<_> = s.iter().map(|s| (s.kind, s.offset)).collect();
        assert_eq!(kinds, vec![("uimage", 0x100), ("squashfs", sq_off as u64)]);
        assert!(s[0].description.contains("Linux-4.14.180"));
        assert!(s[0].description.contains("MIPS"));
        assert!(s[1].description.contains("xz"));
    }

    #[test]
    fn uimage_with_bad_crc_is_rejected() {
        let mut h = uimage_header("x", 1);
        h[40] ^= 0xff;
        assert!(scan(&h).is_empty());
    }

    #[test]
    fn compression_inside_squashfs_is_suppressed() {
        let mut img = squashfs_header(1024);
        img.extend(vec![0u8; 100]);
        img.extend([0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3]);
        img.extend(vec![0u8; 1024]);
        let gz_outside = img.len();
        img.extend([0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3]);
        let s = scan(&img);
        let kinds: Vec<_> = s.iter().map(|s| (s.kind, s.offset)).collect();
        assert_eq!(kinds, vec![("squashfs", 0), ("gzip", gz_outside as u64)]);
    }

    #[test]
    fn dtb_vs_fit() {
        let mut blob = vec![0u8; 64];
        blob[0..4].copy_from_slice(&[0xd0, 0x0d, 0xfe, 0xed]);
        blob[4..8].copy_from_slice(&64u32.to_be_bytes());
        blob[20..24].copy_from_slice(&17u32.to_be_bytes());
        blob[24..28].copy_from_slice(&16u32.to_be_bytes());
        assert_eq!(scan(&blob)[0].kind, "dtb");
        blob[40..47].copy_from_slice(b"images\0");
        blob[47..62].copy_from_slice(b"configurations\0");
        assert_eq!(scan(&blob)[0].kind, "fit");
    }

    #[test]
    fn ubi_blocks_are_collapsed() {
        let mut img = vec![0u8; 4 * 0x20000];
        for i in 0..4 {
            let o = i * 0x20000;
            img[o..o + 5].copy_from_slice(b"UBI#\x01");
        }
        let s = scan(&img);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].kind, "ubi");
        assert!(s[0].description.contains("4 erase block"));
        assert!(s[0].description.contains("128 KiB"));
    }

    #[test]
    fn jffs2_requires_multiple_nodes() {
        let mut img = vec![0u8; 256];
        img[0..4].copy_from_slice(&[0x85, 0x19, 0x01, 0xe0]);
        assert!(scan(&img).iter().all(|s| s.kind != "jffs2"));
        img[64..68].copy_from_slice(&[0x85, 0x19, 0x02, 0xe0]);
        let s = scan(&img);
        assert_eq!(s[0].kind, "jffs2");
        assert!(s[0].description.contains("2 nodes"));
    }

    #[test]
    fn cramfs_xz_lzma() {
        let mut img = vec![0u8; 32];
        img[0..4].copy_from_slice(&[0x45, 0x3d, 0xcd, 0x28]);
        img[4..8].copy_from_slice(&4096u32.to_le_bytes());
        img[16..32].copy_from_slice(b"Compressed ROMFS");
        img.extend(vec![0u8; 4096]);
        let xz_off = img.len();
        img.extend([0xfd, b'7', b'z', b'X', b'Z', 0, 0, 4]);
        let lz_off = img.len();
        img.extend([0x5d, 0x00, 0x00, 0x80, 0x00]);
        img.extend(u64::MAX.to_le_bytes());
        let kinds: Vec<_> = scan(&img).iter().map(|s| (s.kind, s.offset)).collect();
        assert_eq!(
            kinds,
            vec![
                ("cramfs", 0),
                ("xz", xz_off as u64),
                ("lzma", lz_off as u64)
            ]
        );
    }

    #[test]
    fn random_zeros_have_no_signatures() {
        assert!(scan(&vec![0u8; 100_000]).is_empty());
    }

    #[test]
    fn image_scan_survives_absurd_sizes() {
        // SquashFS v4 superblock claiming u64::MAX bytes, at a non-zero offset, followed by a
        // gzip header so that the region filter has something to compare against.
        let mut img = vec![0u8; 4096];
        let mut sb = vec![0u8; 96];
        sb[..4].copy_from_slice(b"hsqs");
        sb[12..16].copy_from_slice(&131_072u32.to_le_bytes());
        sb[20..22].copy_from_slice(&1u16.to_le_bytes());
        sb[28..30].copy_from_slice(&4u16.to_le_bytes());
        sb[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        img.extend_from_slice(&sb);
        img.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3]);
        img.extend_from_slice(&[0u8; 64]);
        let sigs = scan(&img);
        assert!(sigs.iter().any(|s| s.kind == "squashfs"));
        // The gzip header lies inside the (saturated) SquashFS region and is dropped.
        assert!(!sigs.iter().any(|s| s.kind == "gzip"), "{sigs:?}");
    }
}
