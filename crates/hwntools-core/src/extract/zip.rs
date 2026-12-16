//! A ZIP reader that opens archives and members the way Python's `zipfile` does (end record
//! search, ZIP64 records, cp437/UTF-8 names, the unicode path extra field, overlap and CRC
//! checks), so the same members are extracted and the same problems reported.

use memchr::memmem;

use super::pystr::{cp437, repr_bytes, repr_str};
use super::stream::{decode_all, Decoder};
use crate::crc::crc32;

const EOCD: &[u8] = b"PK\x05\x06";
const EOCD64_LOCATOR: &[u8] = b"PK\x06\x07";
const EOCD64: &[u8] = b"PK\x06\x06";
const CENTRAL: &[u8] = b"PK\x01\x02";
const LOCAL: &[u8] = b"PK\x03\x04";
const MAX_COMMENT: usize = 65535;
const MAX_EXTRACT_VERSION: u8 = 63;

fn u16le(d: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([d[at], d[at + 1]])
}

fn u32le(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}

fn u64le(d: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[at..at + 8]);
    u64::from_le_bytes(b)
}

/// End of the ZIP archive whose first local header is at `start`: the first
/// end-of-central-directory record whose central directory ends right before it.
pub fn zip_end(data: &[u8], start: usize) -> Option<usize> {
    let mut from = start;
    while let Some(rel) = memmem::find(data.get(from..)?, EOCD) {
        let pos = from + rel;
        let rec = data.get(pos..pos + 22)?;
        let cd_size = u64::from(u32le(rec, 12));
        let cd_off = u64::from(u32le(rec, 16));
        let comment = usize::from(u16le(rec, 20));
        if start as u64 + cd_off + cd_size == pos as u64 {
            return Some(data.len().min(pos + 22 + comment));
        }
        from = pos + 4;
    }
    None
}

/// A central directory entry.
#[derive(Clone, Debug)]
pub struct Entry {
    /// `ZipInfo.orig_filename`: the decoded name.
    pub orig_filename: String,
    /// `ZipInfo.filename`: cut at the first NUL, or from the unicode path extra field.
    pub filename: String,
    pub flag_bits: u16,
    pub compress_type: u16,
    pub crc: u32,
    pub compress_size: u64,
    pub file_size: u64,
    pub external_attr: u32,
    pub header_offset: i128,
    pub end_offset: i128,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.filename.ends_with('/')
    }
}

/// `BadZipFile` (or another error) while reading the directory: not a ZIP archive.
#[derive(Debug)]
pub struct NotZip;

fn sanitize(name: &str) -> String {
    match name.find('\0') {
        Some(n) => name[..n].to_string(),
        None => name.to_string(),
    }
}

struct EndRecord {
    size_cd: i128,
    offset_cd: i128,
    location: i128,
}

fn end_record64(s: &[u8], location: usize, rec: EndRecord) -> Result<EndRecord, NotZip> {
    let Some(offset) = location.checked_sub(20) else {
        return Ok(rec);
    };
    let loc = &s[offset..offset + 20];
    if &loc[..4] != EOCD64_LOCATOR {
        return Ok(rec);
    }
    let diskno = u32le(loc, 4);
    let reloff = u64le(loc, 8);
    let disks = u32le(loc, 16);
    if diskno != 0 || disks > 1 {
        return Err(NotZip);
    }
    let offset = offset as i128 - 56;
    if i128::from(reloff) > offset {
        return Err(NotZip);
    }
    let read56 = |at: i128| -> Result<&[u8], NotZip> {
        let at = usize::try_from(at).map_err(|_| NotZip)?;
        s.get(at..at + 56).ok_or(NotZip)
    };
    let mut extrasz = offset - i128::from(reloff);
    let mut data = read56(i128::from(reloff))?;
    if !data.starts_with(EOCD64) && i128::from(reloff) != offset {
        extrasz = 0;
        data = read56(offset)?;
    }
    if !data.starts_with(EOCD64) {
        return Err(NotZip);
    }
    let sz = i128::from(u64le(data, 4));
    let dirsize = i128::from(u64le(data, 40));
    let diroffset = i128::from(u64le(data, 48));
    if diroffset + dirsize != i128::from(reloff) || sz + 12 != 56 + extrasz {
        return Err(NotZip);
    }
    Ok(EndRecord {
        size_cd: dirsize,
        offset_cd: diroffset,
        location: offset - extrasz,
    })
}

/// `zipfile._EndRecData()`.
fn end_record(s: &[u8]) -> Result<EndRecord, NotZip> {
    if s.len() < 22 {
        return Err(NotZip);
    }
    let tail = &s[s.len() - 22..];
    let parse = |rec: &[u8], location: usize| EndRecord {
        size_cd: i128::from(u32le(rec, 12)),
        offset_cd: i128::from(u32le(rec, 16)),
        location: location as i128,
    };
    if &tail[..4] == EOCD && tail[20..22] == [0, 0] {
        let location = s.len() - 22;
        return end_record64(s, location, parse(tail, location));
    }
    let max_comment_start = s.len().saturating_sub(MAX_COMMENT + 22);
    let window = &s[max_comment_start..];
    let start = memmem::rfind(window, EOCD).ok_or(NotZip)?;
    let rec = window.get(start..start + 22).ok_or(NotZip)?;
    let location = max_comment_start + start;
    end_record64(s, location, parse(rec, location))
}

/// `zipfile.ZipFile(...)` on `s`: the central directory, in order.
pub fn read_directory(s: &[u8]) -> Result<(Vec<Entry>, i128), NotZip> {
    let end = end_record(s)?;
    let concat = end.location - end.size_cd - end.offset_cd;
    let start_dir = end.offset_cd + concat;
    if start_dir < 0 {
        return Err(NotZip);
    }
    let cd_start = usize::try_from(start_dir)
        .unwrap_or(usize::MAX)
        .min(s.len());
    let cd_end = usize::try_from(start_dir + end.size_cd)
        .unwrap_or(usize::MAX)
        .min(s.len());
    let cd = &s[cd_start..cd_end.max(cd_start)];
    let mut entries = Vec::new();
    let mut pos = 0usize;
    let mut total: i128 = 0;
    while total < end.size_cd {
        let hdr = cd.get(pos..pos + 46).ok_or(NotZip)?;
        if &hdr[..4] != CENTRAL {
            return Err(NotZip);
        }
        pos += 46;
        let name_len = usize::from(u16le(hdr, 28));
        let extra_len = usize::from(u16le(hdr, 30));
        let comment_len = usize::from(u16le(hdr, 32));
        let raw_name = &cd[pos.min(cd.len())..(pos + name_len).min(cd.len())];
        pos += name_len;
        let flag_bits = u16le(hdr, 8);
        let orig_filename = if flag_bits & 0x800 != 0 {
            std::str::from_utf8(raw_name)
                .map_err(|_| NotZip)?
                .to_string()
        } else {
            cp437(raw_name)
        };
        let extra = &cd[pos.min(cd.len())..(pos + extra_len).min(cd.len())];
        pos += extra_len + comment_len;
        if hdr[6] > MAX_EXTRACT_VERSION {
            // zipfile raises NotImplementedError here; the archive cannot be read.
            return Err(NotZip);
        }
        let mut e = Entry {
            filename: sanitize(&orig_filename),
            orig_filename,
            flag_bits,
            compress_type: u16le(hdr, 10),
            crc: u32le(hdr, 16),
            compress_size: u64::from(u32le(hdr, 20)),
            file_size: u64::from(u32le(hdr, 24)),
            external_attr: u32le(hdr, 38),
            header_offset: i128::from(u32le(hdr, 42)),
            end_offset: 0,
        };
        decode_extra(&mut e, extra, crc32(raw_name, 0))?;
        e.header_offset += concat;
        entries.push(e);
        total += 46 + (name_len + extra_len + comment_len) as i128;
    }
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| entries[i].header_offset); // stable, like sorted()
    let mut end_offset = start_dir;
    for &i in order.iter().rev() {
        entries[i].end_offset = end_offset;
        end_offset = entries[i].header_offset;
    }
    Ok((entries, start_dir))
}

/// `ZipInfo._decodeExtra()`: ZIP64 sizes and offsets, the unicode path field.
fn decode_extra(e: &mut Entry, mut extra: &[u8], name_crc: u32) -> Result<(), NotZip> {
    while extra.len() >= 4 {
        let tp = u16le(extra, 0);
        let ln = usize::from(u16le(extra, 2));
        if ln + 4 > extra.len() {
            return Err(NotZip);
        }
        let mut data = &extra[4..ln + 4];
        if tp == 0x0001 {
            let mut take = || -> Result<u64, NotZip> {
                let v = data.get(..8).ok_or(NotZip)?;
                let v = u64le(v, 0);
                data = &data[8..];
                Ok(v)
            };
            if e.file_size == 0xFFFF_FFFF {
                e.file_size = take()?;
            }
            if e.compress_size == 0xFFFF_FFFF {
                e.compress_size = take()?;
            }
            if e.header_offset == 0xFFFF_FFFF {
                e.header_offset = i128::from(take()?);
            }
        } else if tp == 0x7075 {
            if data.len() < 5 {
                return Err(NotZip);
            }
            if data[0] == 1 && u32le(data, 1) == name_crc {
                let name = std::str::from_utf8(&data[5..]).map_err(|_| NotZip)?;
                if !name.is_empty() {
                    e.filename = sanitize(name);
                }
            }
        }
        extra = &extra[ln + 4..];
    }
    Ok(())
}

/// Read member `e` of the archive `s` (`ZipFile.open(e).read()`), with at most `limit`
/// output bytes. The error is the message `zipfile` would raise.
pub fn read_member(s: &[u8], e: &Entry, limit: u64) -> Result<Vec<u8>, String> {
    let at = usize::try_from(e.header_offset).map_err(|_| "negative seek value".to_string())?;
    let hdr = s
        .get(at..at.saturating_add(30))
        .ok_or_else(|| "Truncated file header".to_string())?;
    if &hdr[..4] != LOCAL {
        return Err("Bad magic number for file header".into());
    }
    let name_len = usize::from(u16le(hdr, 26));
    let extra_len = usize::from(u16le(hdr, 28));
    let name_start = at + 30;
    let fname = &s[name_start.min(s.len())..(name_start + name_len).min(s.len())];
    let data_start = name_start + name_len + extra_len;
    if e.flag_bits & 0x20 != 0 {
        return Err("compressed patched data (flag bit 5)".into());
    }
    if e.flag_bits & 0x40 != 0 {
        return Err("strong encryption (flag bit 6)".into());
    }
    let fname_str = if u16le(hdr, 6) & 0x800 != 0 {
        std::str::from_utf8(fname)
            .map_err(|_| "'utf-8' codec can't decode the member name".to_string())?
            .to_string()
    } else {
        cp437(fname)
    };
    if fname_str != e.orig_filename {
        return Err(format!(
            "File name in directory {} and header {} differ.",
            repr_str(&e.orig_filename),
            repr_bytes(fname)
        ));
    }
    if data_start as i128 + i128::from(e.compress_size) > e.end_offset
        && e.end_offset != e.header_offset
    {
        return Err(format!(
            "Overlapped entries: {} (possible zip bomb)",
            repr_str(&e.orig_filename)
        ));
    }
    let comp_end = (data_start as u64)
        .saturating_add(e.compress_size)
        .min(s.len() as u64) as usize;
    let comp = &s[data_start.min(comp_end)..comp_end];
    let want = usize::try_from(e.file_size.min(limit)).unwrap_or(usize::MAX);
    let mut out = match e.compress_type {
        0 => comp[..comp.len().min(want)].to_vec(),
        8 => decode_all(Decoder::deflate(comp), want).map_err(|c| c.0)?,
        12 => decode_all(Decoder::bzip2(comp), want).map_err(|c| c.0)?,
        14 => {
            let psize = comp
                .get(2..4)
                .map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])));
            match psize {
                Some(p) if comp.len() > 4 + p => {
                    decode_all(Decoder::zip_lzma(comp).map_err(|c| c.0)?, want).map_err(|c| c.0)?
                }
                _ => Vec::new(), // zipfile waits for the properties and gets nothing
            }
        }
        _ => return Err("That compression method is not supported".into()),
    };
    out.truncate(want);
    if crc32(&out, 0) != e.crc {
        return Err(format!("Bad CRC-32 for file {}", repr_str(&e.filename)));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stored ZIP archive with the given members.
    pub fn stored_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, body) in members {
            let off = out.len() as u32;
            let crc = crc32(body, 0);
            let mut local = Vec::new();
            local.extend_from_slice(LOCAL);
            local.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            local.extend_from_slice(&crc.to_le_bytes());
            local.extend_from_slice(&(body.len() as u32).to_le_bytes());
            local.extend_from_slice(&(body.len() as u32).to_le_bytes());
            local.extend_from_slice(&(name.len() as u16).to_le_bytes());
            local.extend_from_slice(&[0, 0]);
            local.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&local);
            out.extend_from_slice(body);
            central.extend_from_slice(CENTRAL);
            central.extend_from_slice(&[20, 3, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(body.len() as u32).to_le_bytes());
            central.extend_from_slice(&(body.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 8]);
            central.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
            central.extend_from_slice(&off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(EOCD);
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn reads_a_stored_archive() {
        let z = stored_zip(&[("a.txt", b"hello"), ("dir/", b"")]);
        let mut data = vec![0xffu8; 16];
        data.extend_from_slice(&z);
        data.extend_from_slice(&[0xff; 16]);
        let end = zip_end(&data, 16).unwrap();
        assert_eq!(end, 16 + z.len());
        let (entries, _) = read_directory(&data[16..end]).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[1].is_dir());
        assert_eq!(
            read_member(&data[16..end], &entries[0], 100).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn reports_bad_crc_and_names() {
        let mut z = stored_zip(&[("a.txt", b"hello")]);
        z[30 + 5] = b'j'; // body
        let (entries, _) = read_directory(&z).unwrap();
        assert_eq!(
            read_member(&z, &entries[0], 100).unwrap_err(),
            "Bad CRC-32 for file 'a.txt'"
        );
        let mut z = stored_zip(&[("a.txt", b"hello")]);
        z[30] = b'b'; // local name
        let (entries, _) = read_directory(&z).unwrap();
        assert_eq!(
            read_member(&z, &entries[0], 100).unwrap_err(),
            "File name in directory 'a.txt' and header b'b.txt' differ."
        );
        assert!(read_directory(b"PK\x05\x06").is_err());
        assert!(zip_end(b"PK\x03\x04 no end", 0).is_none());
    }
}
