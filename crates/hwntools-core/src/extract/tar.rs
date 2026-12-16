//! A tar reader that walks an archive the way Python's `tarfile` does: ustar, GNU long names
//! and sparse files, pax headers, base-256 numbers, both checksum variants.

use super::pystr::{is_space, py_int};

const BLOCK: usize = 512;

pub const REGTYPE: u8 = b'0';
pub const AREGTYPE: u8 = 0;
pub const LNKTYPE: u8 = b'1';
pub const SYMTYPE: u8 = b'2';
pub const CHRTYPE: u8 = b'3';
pub const BLKTYPE: u8 = b'4';
pub const DIRTYPE: u8 = b'5';
pub const FIFOTYPE: u8 = b'6';
pub const CONTTYPE: u8 = b'7';
const GNU_LONGNAME: u8 = b'L';
const GNU_LONGLINK: u8 = b'K';
const GNU_SPARSE: u8 = b'S';
const XHDTYPE: u8 = b'x';
const XGLTYPE: u8 = b'g';
const SOLARIS_XHDTYPE: u8 = b'X';

/// The header types `tarfile` knows; others are treated as regular files when skipping data.
fn supported(t: u8) -> bool {
    matches!(
        t,
        REGTYPE
            | AREGTYPE
            | LNKTYPE
            | SYMTYPE
            | DIRTYPE
            | FIFOTYPE
            | CONTTYPE
            | CHRTYPE
            | BLKTYPE
            | GNU_LONGNAME
            | GNU_LONGLINK
            | GNU_SPARSE
    )
}

/// `TarInfo.isreg()`: regular files, contiguous files and old GNU sparse files.
pub fn is_reg(t: u8) -> bool {
    matches!(t, REGTYPE | AREGTYPE | CONTTYPE | GNU_SPARSE)
}

fn is_gnu(t: u8) -> bool {
    matches!(t, GNU_LONGNAME | GNU_LONGLINK | GNU_SPARSE)
}

/// One member, after long names and pax headers were applied.
#[derive(Clone, Debug)]
pub struct Member {
    pub name: Vec<u8>,
    pub linkname: Vec<u8>,
    pub kind: u8,
    pub size: i128,
    pub offset_data: usize,
    pub sparse: Option<Vec<(i128, i128)>>,
}

/// Errors of `tarfile`'s header layer.
#[derive(Debug)]
enum HeaderError {
    Empty,
    Truncated,
    Eof,
    Invalid(&'static str),
    /// Any error of the header that follows a long name or pax header: always fatal.
    Subsequent(String),
    /// An error `tarfile` lets through unchanged (a `ValueError`, an `IndexError`, ...).
    Other(String),
}

impl HeaderError {
    fn text(&self) -> String {
        match self {
            HeaderError::Empty => "empty header".into(),
            HeaderError::Truncated => "truncated header".into(),
            HeaderError::Eof => "end of file header".into(),
            HeaderError::Invalid(m) => (*m).into(),
            HeaderError::Subsequent(m) | HeaderError::Other(m) => m.clone(),
        }
    }
}

/// `tarfile.ReadError`: the archive cannot be read on (Python raises it).
#[derive(Debug)]
pub struct ReadError(pub String);

/// `nts()`: up to the first NUL.
fn nts(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

/// `nti()`: an octal or base-256 number field.
fn nti(s: &[u8]) -> Result<i128, HeaderError> {
    if s.first().is_some_and(|&b| b == 0o200 || b == 0o377) {
        let mut n: i128 = 0;
        for &b in &s[1..] {
            n = n
                .checked_mul(256)
                .ok_or(HeaderError::Invalid("invalid header"))?
                + i128::from(b);
        }
        if s[0] == 0o377 {
            let len = u32::try_from(s.len() - 1).unwrap_or(u32::MAX);
            let full = 256i128
                .checked_pow(len)
                .ok_or(HeaderError::Invalid("invalid header"))?;
            n = -(full - n);
        }
        return Ok(n);
    }
    let text = nts(s);
    if !text.is_ascii() {
        return Err(HeaderError::Invalid("invalid header"));
    }
    if text.iter().all(|&b| is_space(b, true)) {
        return Ok(0);
    }
    py_int(text, 8, true).ok_or(HeaderError::Invalid("invalid header"))
}

fn block(count: i128) -> Result<usize, HeaderError> {
    if count < 0 {
        return Err(HeaderError::Invalid("invalid offset"));
    }
    let blocks = (count + (BLOCK as i128 - 1)) / BLOCK as i128;
    usize::try_from(blocks.saturating_mul(BLOCK as i128))
        .map_err(|_| HeaderError::Invalid("invalid offset"))
}

fn checksums(buf: &[u8]) -> (i128, i128) {
    let mut unsigned: i128 = 256;
    let mut signed: i128 = 256;
    for (i, &b) in buf.iter().enumerate() {
        if (148..156).contains(&i) {
            continue;
        }
        unsigned += i128::from(b);
        signed += i128::from(b as i8);
    }
    (unsigned, signed)
}

fn strip_trailing_slashes(name: &mut Vec<u8>) {
    while name.last() == Some(&b'/') {
        name.pop();
    }
}

/// An ordered dict of pax keywords (insertion order, like a Python dict).
#[derive(Clone, Default, Debug)]
struct Pax(Vec<(Vec<u8>, Vec<u8>)>);

impl Pax {
    fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_slice())
    }

    fn set(&mut self, key: Vec<u8>, value: Vec<u8>) {
        if let Some(slot) = self.0.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            self.0.push((key, value));
        }
    }
}

/// Old GNU sparse structures: (offset, size) pairs, "is extended", the real size.
type GnuSparse = (Vec<(i128, i128)>, bool, i128);

struct Raw {
    member: Member,
    /// Header offset (`TarInfo.offset`).
    offset: usize,
    /// Old GNU sparse structures from the header: (structs, isextended, origsize).
    gnu_sparse: Option<GnuSparse>,
}

/// Walks the members of a tar archive held in memory.
pub struct Reader<'a> {
    data: &'a [u8],
    /// Position of the file object (`fileobj.tell()`).
    pos: usize,
    /// Where the next header starts (`TarFile.offset`).
    offset: usize,
    pax_global: Pax,
    first: bool,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader {
            data,
            pos: 0,
            offset: 0,
            pax_global: Pax::default(),
            first: true,
        }
    }

    fn read(&mut self, n: usize) -> &'a [u8] {
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(n).min(self.data.len());
        self.pos = end;
        &self.data[start..end]
    }

    /// `TarFile.next()`: the next member, `None` at the end of the archive.
    pub fn next_member(&mut self) -> Result<Option<Member>, ReadError> {
        if !self.first && self.offset != self.pos {
            if self.offset == 0 {
                return Ok(None);
            }
            if self.offset > self.data.len() {
                return Err(ReadError("unexpected end of data".into()));
            }
            self.pos = self.offset;
        }
        self.first = false;
        let result = self.read_header(true);
        let at_start = self.offset == 0;
        match result {
            Ok(raw) => Ok(Some(raw.member)),
            Err(HeaderError::Eof) => Ok(None),
            Err(HeaderError::Invalid(m)) if at_start => Err(ReadError(m.into())),
            Err(HeaderError::Empty) if at_start => Err(ReadError("empty file".into())),
            Err(HeaderError::Truncated) if at_start => Err(ReadError("truncated header".into())),
            Err(HeaderError::Invalid(_) | HeaderError::Empty | HeaderError::Truncated) => Ok(None),
            Err(e @ (HeaderError::Subsequent(_) | HeaderError::Other(_))) => {
                Err(ReadError(e.text()))
            }
        }
    }

    fn parse_header(buf: &[u8], dircheck: bool) -> Result<Raw, HeaderError> {
        if buf.is_empty() {
            return Err(HeaderError::Empty);
        }
        if buf.len() != BLOCK {
            return Err(HeaderError::Truncated);
        }
        if buf.iter().all(|&b| b == 0) {
            return Err(HeaderError::Eof);
        }
        let chksum = nti(&buf[148..156])?;
        let (u, s) = checksums(buf);
        if chksum != u && chksum != s {
            return Err(HeaderError::Invalid("bad checksum"));
        }
        let mut name = nts(&buf[0..100]).to_vec();
        for range in [100..108, 108..116, 116..124] {
            nti(&buf[range])?;
        }
        let size = nti(&buf[124..136])?;
        nti(&buf[136..148])?;
        let mut kind = buf[156];
        let linkname = nts(&buf[157..257]).to_vec();
        nti(&buf[329..337])?;
        nti(&buf[337..345])?;
        let prefix = nts(&buf[345..500]);
        if dircheck && kind == AREGTYPE && name.last() == Some(&b'/') {
            kind = DIRTYPE;
        }
        let mut gnu_sparse = None;
        if kind == GNU_SPARSE {
            let mut structs = Vec::new();
            let mut pos = 386;
            for _ in 0..4 {
                // tarfile catches ValueError here, which its InvalidHeaderError is not.
                let (offset, numbytes) =
                    (nti(&buf[pos..pos + 12])?, nti(&buf[pos + 12..pos + 24])?);
                structs.push((offset, numbytes));
                pos += 24;
            }
            let isextended = buf[482] != 0;
            let origsize = nti(&buf[483..495])?;
            gnu_sparse = Some((structs, isextended, origsize));
        }
        if kind == DIRTYPE {
            strip_trailing_slashes(&mut name);
        }
        if !prefix.is_empty() && !is_gnu(kind) {
            let mut full = prefix.to_vec();
            full.push(b'/');
            full.extend_from_slice(&name);
            name = full;
        }
        Ok(Raw {
            member: Member {
                name,
                linkname,
                kind,
                size,
                offset_data: 0,
                sparse: None,
            },
            offset: 0,
            gnu_sparse,
        })
    }

    fn read_header(&mut self, dircheck: bool) -> Result<Raw, HeaderError> {
        let buf = self.read(BLOCK);
        let mut raw = Self::parse_header(buf, dircheck)?;
        raw.offset = self.pos - BLOCK;
        self.proc_member(raw)
    }

    fn proc_member(&mut self, raw: Raw) -> Result<Raw, HeaderError> {
        match raw.member.kind {
            GNU_LONGNAME | GNU_LONGLINK => self.proc_gnulong(raw),
            GNU_SPARSE => self.proc_sparse(raw),
            XHDTYPE | XGLTYPE | SOLARIS_XHDTYPE => self.proc_pax(raw),
            _ => self.proc_builtin(raw),
        }
    }

    fn proc_builtin(&mut self, mut raw: Raw) -> Result<Raw, HeaderError> {
        raw.member.offset_data = self.pos;
        let mut offset = self.pos;
        if is_reg(raw.member.kind) || !supported(raw.member.kind) {
            offset = offset.saturating_add(block(raw.member.size)?);
        }
        self.offset = offset;
        let global = self.pax_global.clone();
        apply_pax(&mut raw.member, &global)?;
        if raw.member.kind == DIRTYPE {
            strip_trailing_slashes(&mut raw.member.name);
        }
        Ok(raw)
    }

    fn proc_gnulong(&mut self, raw: Raw) -> Result<Raw, HeaderError> {
        let n = block(raw.member.size)?;
        let buf = self.read(n);
        let mut next = self
            .read_header(false)
            .map_err(|e| HeaderError::Subsequent(e.text()))?;
        next.offset = raw.offset;
        if raw.member.kind == GNU_LONGNAME {
            next.member.name = nts(buf).to_vec();
        } else {
            next.member.linkname = nts(buf).to_vec();
        }
        if next.member.kind == DIRTYPE && next.member.name.last() == Some(&b'/') {
            next.member.name.pop();
        }
        Ok(next)
    }

    fn proc_sparse(&mut self, mut raw: Raw) -> Result<Raw, HeaderError> {
        let (mut structs, mut isextended, origsize) = raw.gnu_sparse.take().unwrap_or_default();
        while isextended {
            let buf = self.read(BLOCK);
            let mut pos = 0;
            for _ in 0..21 {
                let (Some(a), Some(b)) = (buf.get(pos..pos + 12), buf.get(pos + 12..pos + 24))
                else {
                    break;
                };
                let (offset, numbytes) = (nti(a)?, nti(b)?);
                if offset != 0 && numbytes != 0 {
                    structs.push((offset, numbytes));
                }
                pos += 24;
            }
            isextended = match buf.get(504) {
                Some(&b) => b != 0,
                None => return Err(HeaderError::Other("index out of range".into())),
            };
        }
        raw.member.sparse = Some(structs);
        raw.member.offset_data = self.pos;
        self.offset = self.pos.saturating_add(block(raw.member.size)?);
        raw.member.size = origsize;
        Ok(raw)
    }

    fn proc_pax(&mut self, raw: Raw) -> Result<Raw, HeaderError> {
        let n = block(raw.member.size)?;
        let buf = self.read(n);
        let mut pax = self.pax_global.clone();
        let mut raw_headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut pos = 0;
        while pos < buf.len() && buf[pos] != 0 {
            let digits = buf[pos..]
                .iter()
                .take(21)
                .take_while(|b| b.is_ascii_digit())
                .count();
            if digits == 0 || digits > 20 || buf.get(pos + digits) != Some(&b' ') {
                return Err(HeaderError::Invalid("invalid header"));
            }
            let length = std::str::from_utf8(&buf[pos..pos + digits])
                .ok()
                .and_then(|s| s.parse::<u128>().ok())
                .ok_or(HeaderError::Invalid("invalid header"))?;
            if length < 5 || (pos as u128) + length > buf.len() as u128 {
                return Err(HeaderError::Invalid("invalid header"));
            }
            let length = length as usize;
            let end = pos + length - 1;
            let kv_start = pos + digits + 1;
            let kv = if kv_start <= end {
                &buf[kv_start..end]
            } else {
                &[][..]
            };
            let eq = kv.iter().position(|&b| b == b'=');
            let (Some(eq), true) = (eq, buf[end] == b'\n') else {
                return Err(HeaderError::Invalid("invalid header"));
            };
            if eq == 0 {
                return Err(HeaderError::Invalid("invalid header"));
            }
            raw_headers.push((kv[..eq].to_vec(), kv[eq + 1..].to_vec()));
            pos += length;
        }
        for (k, v) in &raw_headers {
            pax.set(k.clone(), v.clone());
        }
        if raw.member.kind == XGLTYPE {
            self.pax_global = pax.clone();
        }
        let mut next = self
            .read_header(false)
            .map_err(|e| HeaderError::Subsequent(e.text()))?;
        if let Some(map) = pax.get(b"GNU.sparse.map") {
            let mut numbers = Vec::new();
            for x in map.split(|&b| b == b',') {
                numbers.push(
                    py_int(x, 10, true)
                        .ok_or_else(|| HeaderError::Other("invalid literal for int()".into()))?,
                );
            }
            next.member.sparse = Some(pairs(&numbers));
        } else if pax.get(b"GNU.sparse.size").is_some() {
            let mut offsets = Vec::new();
            let mut numbytes = Vec::new();
            for (k, v) in &raw_headers {
                let target = match k.as_slice() {
                    b"GNU.sparse.offset" => &mut offsets,
                    b"GNU.sparse.numbytes" => &mut numbytes,
                    _ => continue,
                };
                let text =
                    std::str::from_utf8(v).map_err(|_| HeaderError::Invalid("invalid header"))?;
                target.push(
                    py_int(text.as_bytes(), 10, true)
                        .ok_or(HeaderError::Invalid("invalid header"))?,
                );
            }
            next.member.sparse = Some(offsets.into_iter().zip(numbytes).collect());
        } else if pax.get(b"GNU.sparse.major") == Some(b"1")
            && pax.get(b"GNU.sparse.minor") == Some(b"0")
        {
            let mut buf = self.read(BLOCK).to_vec();
            let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
                return Err(HeaderError::Other("not enough values to unpack".into()));
            };
            let fields = py_int(&buf[..nl], 10, false)
                .ok_or_else(|| HeaderError::Other("invalid literal for int()".into()))?;
            buf.drain(..=nl);
            let mut sparse = Vec::new();
            while (sparse.len() as i128) < fields.saturating_mul(2) {
                if !buf.contains(&b'\n') {
                    let more = self.read(BLOCK);
                    buf.extend_from_slice(more);
                }
                let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
                    return Err(HeaderError::Other("not enough values to unpack".into()));
                };
                sparse.push(
                    py_int(&buf[..nl], 10, false)
                        .ok_or_else(|| HeaderError::Other("invalid literal for int()".into()))?,
                );
                buf.drain(..=nl);
            }
            next.member.offset_data = self.pos;
            next.member.sparse = Some(pairs(&sparse));
        }
        if matches!(raw.member.kind, XHDTYPE | SOLARIS_XHDTYPE) {
            apply_pax(&mut next.member, &pax)?;
            if pax.get(b"size").is_some() {
                let mut offset = next.offset + BLOCK;
                if is_reg(next.member.kind) || !supported(next.member.kind) {
                    let size = pax
                        .get(b"size")
                        .and_then(|v| py_int(v, 10, true))
                        .unwrap_or(0);
                    offset = offset.saturating_add(block(size)?);
                }
                self.offset = offset;
            }
            next.offset = raw.offset;
        }
        Ok(next)
    }
}

/// `zip(v[::2], v[1::2])`.
fn pairs(v: &[i128]) -> Vec<(i128, i128)> {
    v.as_chunks::<2>().0.iter().map(|&[a, b]| (a, b)).collect()
}

/// `TarInfo._apply_pax_info()` for the fields the extractor uses.
fn apply_pax(m: &mut Member, pax: &Pax) -> Result<(), HeaderError> {
    for (k, v) in &pax.0 {
        match k.as_slice() {
            b"GNU.sparse.name" => m.name = v.clone(),
            b"GNU.sparse.size" | b"GNU.sparse.realsize" => {
                m.size = py_int(v, 10, true)
                    .ok_or_else(|| HeaderError::Other("invalid literal for int()".into()))?;
            }
            b"path" => {
                let mut name = v.clone();
                strip_trailing_slashes(&mut name);
                m.name = name;
            }
            b"linkpath" => m.linkname = v.clone(),
            b"size" => m.size = py_int(v, 10, true).unwrap_or(0),
            _ => {}
        }
    }
    Ok(())
}

/// The data of a regular member: at most `n` bytes (`extractfile(m).read(n)`).
pub fn read_data(data: &[u8], m: &Member, n: Option<usize>) -> Result<Vec<u8>, ReadError> {
    let size = usize::try_from(m.size.max(0)).unwrap_or(usize::MAX);
    let want = n.map_or(size, |n| n.min(size));
    let eod = || ReadError("unexpected end of data".into());
    let Some(sparse) = &m.sparse else {
        let end = m.offset_data.checked_add(want).ok_or_else(eod)?;
        return data
            .get(m.offset_data..end)
            .map(<[u8]>::to_vec)
            .ok_or_else(eod);
    };
    // (is data, start, stop, offset in the archive) as tarfile's _FileInFile builds it.
    let mut map: Vec<(bool, i128, i128, i128)> = Vec::new();
    let mut lastpos: i128 = 0;
    let mut realpos = m.offset_data as i128;
    for &(offset, length) in sparse {
        if offset > lastpos {
            map.push((false, lastpos, offset, 0));
        }
        map.push((true, offset, offset + length, realpos));
        realpos += length;
        lastpos = offset + length;
    }
    if lastpos < m.size {
        map.push((false, lastpos, m.size, 0));
    }
    let mut out = Vec::with_capacity(want.min(1 << 24));
    let mut position: i128 = 0;
    let mut left = want as i128;
    while left > 0 {
        let Some(&(is_data, start, stop, offset)) = map
            .iter()
            .find(|(_, start, stop, _)| *start <= position && position < *stop)
        else {
            // tarfile would spin forever on a map with a hole; give zeros instead.
            out.resize(out.len() + left as usize, 0);
            break;
        };
        let length = left.min(stop - position);
        if is_data {
            let from = usize::try_from(offset + (position - start)).map_err(|_| eod())?;
            let to = from.checked_add(length as usize).ok_or_else(eod)?;
            out.extend_from_slice(data.get(from..to).ok_or_else(eod)?);
        } else {
            out.resize(out.len() + length as usize, 0);
        }
        left -= length;
        position += length;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &[u8], kind: u8, size: usize, link: &[u8]) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..name.len()].copy_from_slice(name);
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[156] = kind;
        h[157..157 + link.len()].copy_from_slice(link);
        h[257..263].copy_from_slice(b"ustar\0");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }

    /// (name, type, data, link name)
    type Entry<'a> = (&'a [u8], u8, &'a [u8], &'a [u8]);

    fn archive(entries: &[Entry<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, kind, body, link) in entries {
            out.extend(header(name, *kind, body.len(), link));
            out.extend_from_slice(body);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend([0u8; 1024]);
        out
    }

    fn members(data: &[u8]) -> Result<Vec<Member>, ReadError> {
        let mut r = Reader::new(data);
        let mut out = Vec::new();
        while let Some(m) = r.next_member()? {
            out.push(m);
        }
        Ok(out)
    }

    #[test]
    fn reads_members() {
        let data = archive(&[
            (b"etc/", DIRTYPE, b"", b""),
            (b"etc/passwd", REGTYPE, b"root::0:0\n", b""),
            (b"bin/sh", SYMTYPE, b"", b"busybox"),
        ]);
        let ms = members(&data).unwrap();
        assert_eq!(ms.len(), 3);
        assert_eq!(ms[0].name, b"etc");
        assert_eq!(read_data(&data, &ms[1], None).unwrap(), b"root::0:0\n");
        assert_eq!(ms[2].linkname, b"busybox");
    }

    #[test]
    fn long_names_and_pax() {
        let long = b"d/".repeat(80);
        let mut data = header(b"././@LongLink", GNU_LONGNAME, long.len() + 1, b"");
        data.extend_from_slice(&long);
        data.push(0);
        data.resize(data.len().div_ceil(512) * 512, 0);
        data.extend(archive(&[(b"short", REGTYPE, b"x", b"")]));
        let ms = members(&data).unwrap();
        assert_eq!(ms[0].name, long);

        let rec = b"19 path=pax/name.t\n";
        let mut data = header(b"PaxHeader", XHDTYPE, rec.len(), b"");
        data.extend_from_slice(rec);
        data.resize(1024, 0);
        data.extend(archive(&[(b"short", REGTYPE, b"yz", b"")]));
        let ms = members(&data).unwrap();
        assert_eq!(ms[0].name, b"pax/name.t");
        assert_eq!(read_data(&data, &ms[0], None).unwrap(), b"yz");
    }

    #[test]
    fn bad_headers() {
        assert!(members(&[0x41; 512]).is_err()); // bad checksum at the start
        let mut data = archive(&[(b"a", REGTYPE, b"1", b"")]);
        data[1024..1536].fill(0x41); // garbage after the first member: the end
        assert_eq!(members(&data).unwrap().len(), 1);
        let data = archive(&[(b"a", REGTYPE, &[7u8; 2000], b"")]);
        let m = &members(&data).unwrap()[0];
        assert!(read_data(&data[..1000], m, None).is_err());
        assert_eq!(nti(b"\x80\0\0\0\0\0\0\x01").unwrap(), 1);
        assert_eq!(nti(b"\xff\xff\xff\xff\xff\xff\xff\xff").unwrap(), -1);
        assert_eq!(nti(b"  17 \0").unwrap(), 15);
    }
}
