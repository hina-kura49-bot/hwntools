//! Streaming decompressors with an output bound: gzip, xz, LZMA-alone and bzip2 streams at the
//! start of a buffer, plus the raw codecs that ZIP members use.

use flate2::{Decompress, FlushDecompress, Status};

/// Input is fed to the decompressors in pieces of this size.
pub const FEED: usize = 1 << 20;
/// At most this much output per step, so that the caller can check its clock and budgets.
pub const STEP: usize = 16 * FEED;

/// A compressed stream type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Gzip,
    Xz,
    Lzma,
    Bzip2,
}

impl Kind {
    pub fn from_name(name: &str) -> Option<Kind> {
        Some(match name {
            "gzip" => Kind::Gzip,
            "xz" => Kind::Xz,
            "lzma" => Kind::Lzma,
            "bzip2" => Kind::Bzip2,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Gzip => "gzip",
            Kind::Xz => "xz",
            Kind::Lzma => "lzma",
            Kind::Bzip2 => "bzip2",
        }
    }
}

/// What one [`Decoder::step`] did.
pub enum Step {
    /// More output may come; `bool`: the decoder wants input that is not there (end of data).
    Going { starved: bool },
    /// The stream ended after `consumed` input bytes.
    End { consumed: usize },
}

/// A corrupt stream (the message is the library's).
#[derive(Debug)]
pub struct Corrupt(pub String);

enum Inner {
    Zlib(Box<Decompress>),
    Lzma(Box<liblzma::stream::Stream>),
    Bzip2(Box<bzip2::Decompress>),
}

/// A decoder that reads its input from one slice, piece by piece.
pub struct Decoder<'a> {
    inner: Inner,
    input: &'a [u8],
}

fn lzma_message(e: &liblzma::stream::Error) -> String {
    use liblzma::stream::Error as E;
    match e {
        E::Data => "Corrupt input data".into(),
        E::Format => "Input format not supported by decoder".into(),
        E::Options => "Invalid or unsupported options".into(),
        E::Mem => "Memory allocation failed".into(),
        E::MemLimit => "Memory usage limit was reached".into(),
        E::Program => "Internal error".into(),
        other => format!("{other:?}"),
    }
}

impl<'a> Decoder<'a> {
    /// A decoder for a `kind` stream at the start of `input`.
    pub fn new(kind: Kind, input: &'a [u8]) -> Result<Self, Corrupt> {
        let inner = match kind {
            Kind::Gzip => Inner::Zlib(Box::new(Decompress::new_gzip(15))),
            Kind::Xz => Inner::Lzma(Box::new(
                liblzma::stream::Stream::new_stream_decoder(u64::MAX, 0)
                    .map_err(|e| Corrupt(lzma_message(&e)))?,
            )),
            Kind::Lzma => Inner::Lzma(Box::new(
                liblzma::stream::Stream::new_lzma_decoder(u64::MAX)
                    .map_err(|e| Corrupt(lzma_message(&e)))?,
            )),
            Kind::Bzip2 => Inner::Bzip2(Box::new(bzip2::Decompress::new(false))),
        };
        Ok(Decoder { inner, input })
    }

    /// A raw deflate decoder (ZIP method 8).
    pub fn deflate(input: &'a [u8]) -> Self {
        Decoder {
            inner: Inner::Zlib(Box::new(Decompress::new(false))),
            input,
        }
    }

    /// A raw LZMA1 decoder with ZIP's header (method 14): 2 bytes version, 2 bytes properties
    /// size, the properties, then the data.
    pub fn zip_lzma(input: &'a [u8]) -> Result<Self, Corrupt> {
        let psize = match input.get(2..4) {
            Some(b) => usize::from(u16::from_le_bytes([b[0], b[1]])),
            None => return Err(Corrupt("truncated LZMA header".into())),
        };
        let Some(props) = input.get(4..4 + psize) else {
            return Err(Corrupt("truncated LZMA header".into()));
        };
        let mut filters = liblzma::stream::Filters::new();
        filters
            .lzma1_properties(props)
            .map_err(|e| Corrupt(lzma_message(&e)))?;
        let stream = liblzma::stream::Stream::new_raw_decoder(&filters)
            .map_err(|e| Corrupt(lzma_message(&e)))?;
        Ok(Decoder {
            inner: Inner::Lzma(Box::new(stream)),
            input: &input[4 + psize..],
        })
    }

    /// A bzip2 decoder for a ZIP member (method 12).
    pub fn bzip2(input: &'a [u8]) -> Self {
        Decoder {
            inner: Inner::Bzip2(Box::new(bzip2::Decompress::new(false))),
            input,
        }
    }

    fn total_in(&self) -> usize {
        let n = match &self.inner {
            Inner::Zlib(d) => d.total_in(),
            Inner::Lzma(d) => d.total_in(),
            Inner::Bzip2(d) => d.total_in(),
        };
        usize::try_from(n).unwrap_or(usize::MAX)
    }

    /// One decoder call on the next piece of input: at most `limit` bytes in `out` (and at
    /// most [`STEP`] more than before).
    pub fn step(&mut self, out: &mut Vec<u8>, limit: usize) -> Result<Step, Corrupt> {
        {
            if out.len() >= limit {
                return Ok(Step::Going { starved: false });
            }
            let pos = self.total_in().min(self.input.len());
            let chunk = &self.input[pos..self.input.len().min(pos + FEED)];
            let room = (limit - out.len()).min(STEP);
            let before_in = self.total_in();
            let before_out = out.len();
            out.resize(before_out + room, 0);
            let buf = &mut out[before_out..];
            let result = match &mut self.inner {
                Inner::Zlib(d) => {
                    let start = d.total_out();
                    d.decompress(chunk, buf, FlushDecompress::None)
                        .map(|s| (s == Status::StreamEnd, d.total_out() - start))
                        .map_err(|e| {
                            Corrupt(format!(
                                "Error -3 while decompressing data: {}",
                                e.message().unwrap_or("invalid data")
                            ))
                        })
                }
                Inner::Lzma(d) => {
                    let start = d.total_out();
                    d.process(chunk, buf, liblzma::stream::Action::Run)
                        .map(|s| {
                            (
                                s == liblzma::stream::Status::StreamEnd,
                                d.total_out() - start,
                            )
                        })
                        .map_err(|e| Corrupt(lzma_message(&e)))
                }
                Inner::Bzip2(d) => {
                    let start = d.total_out();
                    d.decompress(chunk, buf)
                        .map(|s| (s == bzip2::Status::StreamEnd, d.total_out() - start))
                        .map_err(|_| Corrupt("Invalid data stream".into()))
                }
            };
            let produced = match &result {
                Ok((_, n)) => usize::try_from(*n).unwrap_or(room).min(room),
                Err(_) => 0,
            };
            out.truncate(before_out + produced);
            let (ended, _) = result?;
            if ended {
                return Ok(Step::End {
                    consumed: self.total_in(),
                });
            }
            let progressed = self.total_in() != before_in || out.len() != before_out;
            if !progressed {
                // No progress with input available and room left: the decoder wants more
                // input than there is (or is stuck); either way the data ends here.
                return Ok(Step::Going { starved: true });
            }
            Ok(Step::Going { starved: false })
        }
    }
}

/// Decode a whole ZIP member: at most `limit` bytes of output. Truncated input is not an error
/// (as for `zipfile`, the CRC check catches it).
pub fn decode_all(mut d: Decoder<'_>, limit: usize) -> Result<Vec<u8>, Corrupt> {
    let mut out = Vec::new();
    loop {
        match d.step(&mut out, limit)? {
            Step::End { .. } => return Ok(out),
            Step::Going { starved: true } => return Ok(out),
            Step::Going { starved: false } if out.len() >= limit => return Ok(out),
            Step::Going { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn run(kind: Kind, input: &[u8], limit: usize) -> Result<(Vec<u8>, Option<usize>), Corrupt> {
        let mut d = Decoder::new(kind, input)?;
        let mut out = Vec::new();
        loop {
            match d.step(&mut out, limit)? {
                Step::End { consumed } => return Ok((out, Some(consumed))),
                Step::Going { starved: true } => return Ok((out, None)),
                Step::Going { .. } if out.len() >= limit => return Ok((out, None)),
                Step::Going { .. } => {}
            }
        }
    }

    #[test]
    fn gzip_stream_and_trailing_data() {
        let mut data = gzip(b"hello world");
        let n = data.len();
        data.extend_from_slice(b"trailing");
        let (out, used) = run(Kind::Gzip, &data, 1 << 20).unwrap();
        assert_eq!(out, b"hello world");
        assert_eq!(used, Some(n));
        assert!(run(Kind::Gzip, b"\x1f\x8b\x08\xe0\xff\xff\xff\xff\x00\x03", 100).is_err());
        let (_, used) = run(Kind::Gzip, &data[..n - 4], 100).unwrap();
        assert_eq!(used, None); // truncated: no end
    }

    #[test]
    fn output_is_bounded() {
        let data = gzip(&vec![0u8; 1 << 20]);
        let (out, used) = run(Kind::Gzip, &data, 1000).unwrap();
        assert_eq!(out.len(), 1000);
        assert_eq!(used, None);
    }

    #[test]
    fn xz_lzma_bzip2() {
        use std::io::Write;
        let payload = b"vendor blob ".repeat(50);
        let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 6);
        xz.write_all(&payload).unwrap();
        let xz = xz.finish().unwrap();
        let (out, used) = run(Kind::Xz, &xz, 1 << 20).unwrap();
        assert_eq!((out.as_slice(), used), (payload.as_slice(), Some(xz.len())));

        let opts = liblzma::stream::LzmaOptions::new_preset(6).unwrap();
        let mut st = liblzma::stream::Stream::new_lzma_encoder(&opts).unwrap();
        let mut alone = Vec::with_capacity(4096);
        st.process_vec(&payload, &mut alone, liblzma::stream::Action::Finish)
            .unwrap();
        let (out, _) = run(Kind::Lzma, &alone, 1 << 20).unwrap();
        assert_eq!(out, payload);

        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        bz.write_all(&payload).unwrap();
        let bz = bz.finish().unwrap();
        let (out, used) = run(Kind::Bzip2, &bz, 1 << 20).unwrap();
        assert_eq!((out.as_slice(), used), (payload.as_slice(), Some(bz.len())));
        assert!(run(Kind::Bzip2, b"BZh9garbagegarbage", 100).is_err());
    }
}
