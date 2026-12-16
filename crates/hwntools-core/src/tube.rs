//! The receive side of a tube: the buffer that `recvuntil()` and friends work on, and the
//! Telnet IAC filter of `remote(strip_telnet=True)`.

use memchr::memmem;

/// Bytes received from a device and not consumed yet.
///
/// Consumed bytes are dropped from the front without moving the rest each time; the storage
/// is compacted once the dead prefix is at least as large as the live data.
#[derive(Debug, Default, Clone)]
pub struct RecvBuffer {
    data: Vec<u8>,
    start: usize,
}

impl RecvBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.data.len() - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data[self.start..]
    }

    /// Append `data` unless the buffer would then hold more than `limit` bytes; returns
    /// whether it was appended.
    pub fn push(&mut self, data: &[u8], limit: Option<usize>) -> bool {
        if let Some(limit) = limit {
            if self.len().saturating_add(data.len()) > limit {
                return false;
            }
        }
        if self.start > 0 && self.start >= self.len() {
            self.data.drain(..self.start);
            self.start = 0;
        }
        self.data.extend_from_slice(data);
        true
    }

    /// Put `data` back at the front.
    pub fn unrecv(&mut self, data: &[u8]) {
        if data.len() <= self.start {
            self.start -= data.len();
            self.data[self.start..self.start + data.len()].copy_from_slice(data);
        } else {
            let mut v = Vec::with_capacity(data.len() + self.len());
            v.extend_from_slice(data);
            v.extend_from_slice(self.as_slice());
            self.data = v;
            self.start = 0;
        }
    }

    /// Remove and return the first `n` bytes (fewer if the buffer is shorter).
    pub fn take(&mut self, n: usize) -> Vec<u8> {
        let n = n.min(self.len());
        let out = self.data[self.start..self.start + n].to_vec();
        self.start += n;
        if self.start == self.data.len() {
            self.data.clear();
            self.start = 0;
        }
        out
    }

    pub fn clear(&mut self) {
        self.data.clear();
        self.start = 0;
    }

    /// The last `n` bytes.
    pub fn tail(&self, n: usize) -> &[u8] {
        let s = self.as_slice();
        &s[s.len().saturating_sub(n)..]
    }

    /// The earliest delimiter in the buffer, as `(index, delimiter length)`.
    ///
    /// `searched` is how much of the buffer an earlier call already looked at: the search
    /// starts far enough before it to catch a delimiter that straddles new and old data. On a
    /// tie the first delimiter in `delims` wins.
    pub fn find_first(&self, delims: &[&[u8]], searched: usize) -> Option<(usize, usize)> {
        let longest = delims.iter().map(|d| d.len()).max()?;
        let hay = self.as_slice();
        let from = searched
            .saturating_sub(longest.saturating_sub(1))
            .min(hay.len());
        let mut best: Option<(usize, usize)> = None;
        for d in delims {
            // Only the part before the best match so far can hold an earlier one.
            let end = match best {
                Some((idx, _)) => (idx + d.len()).min(hay.len()),
                None => hay.len(),
            };
            if end < from {
                continue;
            }
            if let Some(i) = memmem::find(&hay[from..end], d) {
                let idx = from + i;
                if best.is_none_or(|(b, _)| idx < b) {
                    best = Some((idx, d.len()));
                }
            }
        }
        best
    }
}

/// Telnet commands that matter for filtering.
const IAC: u8 = 0xff;
const SB: u8 = 0xfa;
const SE: u8 = 0xf0;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum TelnetState {
    #[default]
    Data,
    /// After IAC.
    Iac,
    /// After IAC WILL/WONT/DO/DONT: the option byte follows.
    Option,
    /// Inside IAC SB ... IAC SE.
    Sub,
    /// Inside a subnegotiation, after IAC.
    SubIac,
}

/// Drops Telnet IAC sequences from a byte stream (option negotiation and subnegotiation);
/// `IAC IAC` is a literal `0xff`.
///
/// The filter keeps its state between calls, so a sequence split across two reads is still
/// removed (hwntools issue #49).
#[derive(Debug, Default, Clone)]
pub struct TelnetFilter {
    state: TelnetState,
}

impl TelnetFilter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Filter the next piece of the stream.
    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut st = self.state;
        let mut i = 0;
        while i < data.len() {
            if st == TelnetState::Data {
                // Copy runs of plain data in one go.
                let run = memchr::memchr(IAC, &data[i..]).unwrap_or(data.len() - i);
                out.extend_from_slice(&data[i..i + run]);
                i += run;
                if i == data.len() {
                    break;
                }
            }
            let b = data[i];
            i += 1;
            st = match st {
                TelnetState::Data => TelnetState::Iac, // b == IAC
                TelnetState::Iac => match b {
                    IAC => {
                        out.push(IAC);
                        TelnetState::Data
                    }
                    0xfb..=0xfe => TelnetState::Option,
                    SB => TelnetState::Sub,
                    _ => TelnetState::Data,
                },
                TelnetState::Option => TelnetState::Data,
                TelnetState::Sub => {
                    if b == IAC {
                        TelnetState::SubIac
                    } else {
                        TelnetState::Sub
                    }
                }
                TelnetState::SubIac => match b {
                    SE => TelnetState::Data,
                    IAC => TelnetState::SubIac,
                    _ => TelnetState::Sub,
                },
            };
        }
        self.state = st;
        out
    }

    /// End of a one-shot filter: an IAC left at the very end counts as data (what
    /// `remote._strip_iac()` always did); other unfinished sequences are dropped.
    pub fn finish(&mut self) -> Vec<u8> {
        let st = std::mem::take(&mut self.state);
        if st == TelnetState::Iac {
            vec![IAC]
        } else {
            Vec::new()
        }
    }
}

/// Filter a whole byte string at once (see [`TelnetFilter::finish`]).
pub fn strip_telnet(data: &[u8]) -> Vec<u8> {
    let mut f = TelnetFilter::new();
    let mut out = f.feed(data);
    out.extend(f.finish());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_take_unrecv_push() {
        let mut b = RecvBuffer::new();
        assert!(b.push(b"hello world", None));
        assert_eq!(b.take(6), b"hello ");
        b.unrecv(b"big ");
        assert_eq!(b.as_slice(), b"big world");
        b.unrecv(b"a very ");
        assert_eq!(b.as_slice(), b"a very big world");
        assert!(!b.push(b"!", Some(16)));
        assert!(b.push(b"!", Some(17)));
        assert_eq!(b.tail(3), b"ld!");
        assert_eq!(b.take(100), b"a very big world!");
        assert!(b.is_empty());
        for _ in 0..1000 {
            assert!(b.push(b"abcdef", None));
            assert_eq!(b.take(5), b"abcde"[..].to_vec().as_slice());
            assert_eq!(b.take(1), b"f");
        }
        b.clear();
        assert_eq!(b.len(), 0);
    }

    #[test]
    fn find_first_delimiter() {
        let mut b = RecvBuffer::new();
        b.push(b"abc=>def#ghi", None);
        assert_eq!(b.find_first(&[b"#", b"=>"], 0), Some((3, 2)));
        assert_eq!(b.find_first(&[b"zz"], 0), None);
        // A tie goes to the first delimiter listed.
        assert_eq!(b.find_first(&[b"=", b"=>"], 0), Some((3, 1)));
        assert_eq!(b.find_first(&[b"=>", b"="], 0), Some((3, 2)));
        // A delimiter that straddles already-searched data is still found.
        assert_eq!(b.find_first(&[b"=>d"], 4), Some((3, 3)));
        assert_eq!(b.find_first(&[b"=>d"], 6), None);
        assert_eq!(b.find_first(&[], 0), None);
    }

    #[test]
    fn telnet_one_shot() {
        assert_eq!(strip_telnet(b"a\xff\xfa\x18\x01\xff\xf0b\xff\xf1c"), b"abc");
        assert_eq!(
            strip_telnet(b"\xff\xfb\x01\xff\xfd\x03welcome\xff\xff\r\n"),
            b"welcome\xff\r\n"
        );
        assert_eq!(strip_telnet(b"x\xff"), b"x\xff");
        assert_eq!(strip_telnet(b"x\xff\xfb"), b"x");
        assert_eq!(strip_telnet(b"x\xff\xfaabc"), b"x");
    }

    #[test]
    fn telnet_split_anywhere() {
        let stream: &[u8] = b"\xff\xfb\x01login\xff\xfa\x18\x01\xff\xff\xf0: \xff\xff!\xff\xf1ok";
        let whole = strip_telnet(stream);
        assert_eq!(whole, b"login: \xff!ok");
        for cut in 0..=stream.len() {
            let mut f = TelnetFilter::new();
            let mut out = f.feed(&stream[..cut]);
            out.extend(f.feed(&stream[cut..]));
            out.extend(f.finish());
            assert_eq!(out, whole, "cut at {cut}");
        }
    }
}
