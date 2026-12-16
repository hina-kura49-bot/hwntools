//! CRCs: a generic Rocksoft/Williams model for any width from 1 to 64 bits, and a fast
//! table-driven CRC-32 (zlib, IEEE 802.3) as used by U-Boot environments and uImage headers.

/// Parameters of a CRC in the Rocksoft/Williams model.
#[derive(Clone, Copy, Debug)]
pub struct CrcParams {
    pub width: u32,
    pub poly: u64,
    pub init: u64,
    pub refin: bool,
    pub refout: bool,
    pub xorout: u64,
}

fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn reflect(mut value: u64, width: u32) -> u64 {
    let mut out = 0u64;
    for _ in 0..width {
        out = (out << 1) | (value & 1);
        value >>= 1;
    }
    out
}

/// Bitwise CRC of `data` (any width 1..=64). Returns `None` for an invalid width.
pub fn crc_generic(data: &[u8], p: CrcParams) -> Option<u64> {
    if !(1..=64).contains(&p.width) {
        return None;
    }
    let width = p.width;
    let mask = mask(width);
    let top = 1u64 << (width - 1);
    let poly = p.poly & mask;
    let mut crc = p.init & mask;
    for &byte in data {
        let byte = if p.refin {
            reflect(byte as u64, 8)
        } else {
            byte as u64
        };
        if width >= 8 {
            crc ^= byte << (width - 8);
            for _ in 0..8 {
                crc = if crc & top != 0 {
                    (crc << 1) ^ poly
                } else {
                    crc << 1
                };
                crc &= mask;
            }
        } else {
            for i in (0..8).rev() {
                let bit = (byte >> i) & 1 != 0;
                let fb = (crc & top != 0) ^ bit;
                crc = ((crc << 1) & mask) ^ if fb { poly } else { 0 };
            }
        }
    }
    if p.refout {
        crc = reflect(crc, width);
    }
    Some((crc ^ p.xorout) & mask)
}

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = crc32_table();

/// CRC-32 like `zlib.crc32(data, init)`: `init` is the CRC of the data before (0 to start).
pub fn crc32(data: &[u8], init: u32) -> u32 {
    let mut c = !init;
    for &b in data {
        c = CRC32_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// JFFS2/MTD CRC-32: the same polynomial with no pre- or post-inversion.
pub fn mtd_crc32(data: &[u8]) -> u32 {
    !crc32(data, 0xFFFF_FFFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_values() {
        // The standard "123456789" check values.
        let d = b"123456789";
        assert_eq!(crc32(d, 0), 0xCBF4_3926);
        assert_eq!(crc32(b"6789", crc32(b"12345", 0)), 0xCBF4_3926);
        let c32c = CrcParams {
            width: 32,
            poly: 0x1EDC_6F41,
            init: 0xFFFF_FFFF,
            refin: true,
            refout: true,
            xorout: 0xFFFF_FFFF,
        };
        assert_eq!(crc_generic(d, c32c), Some(0xE306_9283));
        let ccitt = CrcParams {
            width: 16,
            poly: 0x1021,
            init: 0xFFFF,
            refin: false,
            refout: false,
            xorout: 0,
        };
        assert_eq!(crc_generic(d, ccitt), Some(0x29B1));
        let crc5 = CrcParams {
            width: 5,
            poly: 0x05,
            init: 0x1F,
            refin: true,
            refout: true,
            xorout: 0x1F,
        };
        assert_eq!(crc_generic(d, crc5), Some(0x19)); // CRC-5/USB
        let crc64 = CrcParams {
            width: 64,
            poly: 0x42F0_E1EB_A9EA_3693,
            init: 0,
            refin: false,
            refout: false,
            xorout: 0,
        };
        assert_eq!(crc_generic(d, crc64), Some(0x6C40_DF5F_0B49_7347)); // CRC-64/ECMA-182
        assert_eq!(crc_generic(d, CrcParams { width: 0, ..ccitt }), None);
    }
}
