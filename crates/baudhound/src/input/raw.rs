//! Raw packed logic samples (what `sigrok-cli -O binary` writes).

use std::io::Read;

use anyhow::{Result, bail};

use crate::capture::{Capture, EdgeBuilder};
use crate::limits::Limits;

/// Fails when the builders together hold more edges than `limits.max_edges`.
pub(crate) fn check_edges(builders: &[EdgeBuilder], limits: &Limits) -> Result<()> {
    let edges: u64 = builders.iter().map(|b| b.edge_count() as u64).sum();
    if edges > limits.max_edges {
        bail!(
            "capture has more than {} edges; analyse a shorter capture or fewer channels",
            limits.max_edges
        );
    }
    Ok(())
}

/// Reads little-endian `unitsize`-byte words; bit `n` is channel `Dn`.
pub fn read_raw<R: Read>(r: R, samplerate: f64, unitsize: usize) -> Result<Capture> {
    read_raw_with(r, samplerate, unitsize, &Limits::default())
}

/// [`read_raw`] with explicit [`Limits`].
pub fn read_raw_with<R: Read>(
    mut r: R,
    samplerate: f64,
    unitsize: usize,
    limits: &Limits,
) -> Result<Capture> {
    if !(1..=8).contains(&unitsize) {
        bail!("unitsize must be 1..=8 bytes");
    }
    let nch = unitsize * 8;
    let mut builders = vec![EdgeBuilder::default(); nch];
    let mut buf = vec![0u8; unitsize * 65536];
    let mut carry: Vec<u8> = Vec::new();
    let mut idx: u64 = 0;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        carry.extend_from_slice(&buf[..n]);
        let whole = carry.len() / unitsize * unitsize;
        for word in carry[..whole].chunks_exact(unitsize) {
            push_word(&mut builders, word, idx);
            idx += 1;
        }
        carry.drain(..whole);
        check_edges(&builders, limits)?;
    }
    if idx == 0 {
        bail!("no samples");
    }
    let channels = builders
        .into_iter()
        .enumerate()
        .map(|(i, b)| b.finish(format!("D{i}")))
        .collect();
    Ok(Capture {
        samplerate,
        num_samples: idx,
        channels,
    })
}

/// Feeds one sample word into per-channel builders.
pub(crate) fn push_word(builders: &mut [EdgeBuilder], word: &[u8], idx: u64) {
    // This runs once per sample. `word` is at most 8 bytes and `builders` at most 64; the
    // mask states the latter so that the shift needs no overflow check in release builds.
    let mut le = [0u8; 8];
    for (dst, &src) in le.iter_mut().zip(word) {
        *dst = src;
    }
    let v = u64::from_le_bytes(le);
    for (bit, b) in builders.iter_mut().enumerate() {
        b.push(idx, (v >> (bit & 63)) & 1 == 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_bits_per_channel() {
        let data = [0b01u8, 0b01, 0b10, 0b11];
        let cap = read_raw(&data[..], 1e6, 1).unwrap();
        assert_eq!(cap.channels.len(), 8);
        assert_eq!(cap.num_samples, 4);
        assert!(cap.channels[0].initial);
        assert_eq!(cap.channels[0].edges, vec![2, 3]);
        assert_eq!(cap.channels[1].edges, vec![2]);
        assert!(cap.channels[7].edges.is_empty());
    }

    #[test]
    fn reads_two_byte_units() {
        let data = [0x00u8, 0x80, 0x00, 0x00];
        let cap = read_raw(&data[..], 1e6, 2).unwrap();
        assert_eq!(cap.channels.len(), 16);
        assert!(cap.channels[15].initial);
        assert_eq!(cap.channels[15].edges, vec![1]);
    }

    #[test]
    fn stops_at_the_edge_limit() {
        // Every channel toggles on every sample: 8 edges per input byte.
        let data: Vec<u8> = (0..200_000)
            .map(|i| if i % 2 == 0 { 0xff } else { 0 })
            .collect();
        let limits = Limits {
            max_edges: 100_000,
            ..Limits::default()
        };
        let err = read_raw_with(&data[..], 1e6, 1, &limits).unwrap_err();
        assert!(err.to_string().contains("more than 100000 edges"), "{err}");
        // The same data is fine under the default limit.
        assert_eq!(read_raw(&data[..], 1e6, 1).unwrap().num_samples, 200_000);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(read_raw(&[][..], 1e6, 1).is_err());
        assert!(read_raw(&[1u8][..], 1e6, 0).is_err());
    }
}
