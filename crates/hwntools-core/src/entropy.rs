//! Shannon entropy of byte strings.

/// Shannon entropy of `data` in bits per byte (0.0 to 8.0).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    // Neumaier's compensated sum, as Python's sum() does for floats since 3.12, so that the
    // result matches the original Python implementation bit for bit.
    let (mut sum, mut comp) = (0.0f64, 0.0f64);
    for &c in counts.iter() {
        if c != 0 {
            let p = c as f64 / n;
            let x = p * p.log2();
            let t = sum + x;
            if sum.abs() >= x.abs() {
                comp += (sum - t) + x;
            } else {
                comp += (x - t) + sum;
            }
            sum = t;
        }
    }
    if comp != 0.0 && comp.is_finite() {
        sum += comp;
    }
    -sum
}

/// One block of [`entropy_map`]: `(offset, size, entropy)`.
pub type Block = (usize, usize, f64);

/// Entropy of every `block_size` block of `data` (the last one may be shorter).
///
/// # Panics
/// If `block_size` is 0; callers check it first.
pub fn entropy_map(data: &[u8], block_size: usize) -> Vec<Block> {
    assert!(block_size > 0, "block_size must be > 0");
    data.chunks(block_size)
        .enumerate()
        .map(|(i, chunk)| (i * block_size, chunk.len(), shannon_entropy(chunk)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(&[0u8; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-12);
        let m = entropy_map(b"aaaaaaaaaa", 4);
        assert_eq!(m.len(), 3);
        assert_eq!((m[2].0, m[2].1), (8, 2));
    }
}
