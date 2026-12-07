// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! CRC from TS 38.212 clause 5.1, over unpacked bits (one bit
//! per byte, first bit = highest power). gCRC24C(D) = D^24 + D^23 + D^21 +
//! D^20 + D^17 + D^15 + D^13 + D^12 + D^8 + D^4 + D^2 + D + 1.

pub const CRC24C: u32 = 0xB2_B117; // the polynomial without the D^24 term
/// gCRC24A(D) = D^24 + D^23 + D^18 + D^17 + D^14 + D^11 + D^10 + D^7 + D^6 + D^5 + D^4 + D^3 + D + 1
pub const CRC24A: u32 = 0x86_4CFB;
/// gCRC24B(D) = D^24 + D^23 + D^6 + D^5 + D + 1
pub const CRC24B: u32 = 0x80_0063;
/// gCRC16(D) = D^16 + D^12 + D^5 + 1
pub const CRC16: u32 = 0x1021;

/// Parity bits p_0..p_{L-1} of `bits` for an L-bit generator `poly`
/// (initial register 0): the remainder of a(D) D^L / g(D). The four
/// generators above run a byte at a time from a table; any other is
/// bit-serial. Both give the same remainder.
pub fn parity(bits: &[u8], poly: u32, l: u32) -> u32 {
    let Some(t) = table(poly, l) else { return serial(0, bits, poly, l) };
    let mask = if l == 32 { u32::MAX } else { (1u32 << l) - 1 };
    let chunks = bits.chunks_exact(8);
    let rest = chunks.remainder();
    let mut r = 0u32;
    for c in chunks {
        r = ((r << 8) & mask) ^ t[(((r >> (l - 8)) ^ pack8(c)) & 0xff) as usize];
    }
    serial(r, rest, poly, l)
}

/// The register after shifting `bits` in, one at a time, from `r`.
fn serial(r: u32, bits: &[u8], poly: u32, l: u32) -> u32 {
    let top = 1u32 << (l - 1);
    let mask = if l == 32 { u32::MAX } else { (1u32 << l) - 1 };
    bits.iter().fold(r, |r, &b| {
        let fb = ((r & top) != 0) as u32 ^ (b as u32 & 1);
        ((r << 1) & mask) ^ (poly & fb.wrapping_neg())
    })
}

/// Eight unpacked bits (first = most significant) as one byte. Read
/// little-endian, bit i of the word is c[i/8]'s bit 0; the multiplier
/// moves bit 8i to bit 63 - i, and no two partial products share a bit,
/// so nothing carries into the top byte.
fn pack8(c: &[u8]) -> u32 {
    let x = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]) & 0x0101_0101_0101_0101;
    (x.wrapping_mul(0x8040_2010_0804_0201) >> 56) as u32
}

/// T[i]: the register after eight zero bits, starting from i in its top byte.
const fn make_table(poly: u32, l: u32) -> [u32; 256] {
    let top = 1u32 << (l - 1);
    let mask = if l == 32 { u32::MAX } else { (1u32 << l) - 1 };
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = (i as u32) << (l - 8);
        let mut j = 0;
        while j < 8 {
            r = if r & top != 0 { ((r << 1) & mask) ^ poly } else { (r << 1) & mask };
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    t
}

static T24A: [u32; 256] = make_table(CRC24A, 24);
static T24B: [u32; 256] = make_table(CRC24B, 24);
static T24C: [u32; 256] = make_table(CRC24C, 24);
static T16: [u32; 256] = make_table(CRC16, 16);

fn table(poly: u32, l: u32) -> Option<&'static [u32; 256]> {
    match (poly, l) {
        (CRC24A, 24) => Some(&T24A),
        (CRC24B, 24) => Some(&T24B),
        (CRC24C, 24) => Some(&T24C),
        (CRC16, 16) => Some(&T16),
        _ => None,
    }
}

/// True when `bits` (payload followed by L parity bits, MSB first) has a
/// zero remainder.
pub fn check(bits: &[u8], poly: u32, l: u32) -> bool {
    if bits.len() < l as usize {
        return false;
    }
    let (a, p) = bits.split_at(bits.len() - l as usize);
    let got = p.iter().fold(0u32, |acc, &b| (acc << 1) | b as u32);
    parity(a, poly, l) == got
}

/// Append the parity bits of `bits` (MSB first).
pub fn attach(bits: &mut Vec<u8>, poly: u32, l: u32) {
    let p = parity(bits, poly, l);
    for i in (0..l).rev() {
        bits.push(((p >> i) & 1) as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_one_gives_the_polynomial() {
        // a = [1]: remainder of D^24 mod g(D) is g(D) - D^24
        assert_eq!(parity(&[1], CRC24C, 24), CRC24C);
        assert_eq!(parity(&[0, 0, 0], CRC24C, 24), 0);
    }

    #[test]
    fn attach_then_check() {
        let mut b: Vec<u8> = (0..32).map(|i| ((i * 13 + 5) % 3 == 0) as u8).collect();
        attach(&mut b, CRC24C, 24);
        assert_eq!(b.len(), 56);
        assert!(check(&b, CRC24C, 24));
        for i in 0..56 {
            let mut c = b.clone();
            c[i] ^= 1;
            assert!(!check(&c, CRC24C, 24), "flip {i} undetected");
        }
    }

    #[test]
    fn table_matches_bit_serial() {
        let mut x = 12345u32;
        for (poly, l) in [(CRC24A, 24), (CRC24B, 24), (CRC24C, 24), (CRC16, 16)] {
            for n in [0usize, 1, 7, 8, 9, 63, 64, 65, 1000, 29_728] {
                let b: Vec<u8> = (0..n)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 17;
                        x ^= x << 5;
                        (x & 1) as u8
                    })
                    .collect();
                assert_eq!(parity(&b, poly, l), serial(0, &b, poly, l), "poly {poly:x} n {n}");
            }
        }
    }

    #[test]
    #[ignore]
    fn bench_crc() {
        let b: Vec<u8> = (0..29_728u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 31) as u8).collect();
        let n = 200;
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(parity(std::hint::black_box(&b), CRC24A, 24));
        }
        let tab = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(serial(0, std::hint::black_box(&b), CRC24A, 24));
        }
        let ser = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        println!("bench crc bits=29728 table_us={tab:.1} serial_us={ser:.1}");
    }
}
