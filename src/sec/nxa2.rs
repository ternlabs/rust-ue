// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! 128-NEA2 and 128-NIA2 (TS 33.501 Annex D.2.1, D.3.1: "128-EEA2" and
//! "128-EIA2" of TS 33.401 Annex B.1.3, B.2.3), for byte-aligned
//! messages, which every NAS and PDCP message is.
//! - NEA2: AES-128 in CTR mode; counter block T1 = COUNT (32) | BEARER (5)
//!   | DIRECTION (1) | 26 zero bits | 64 zero bits; the low 64 bits count
//!   up by one per block (B.1.3).
//! - NIA2: AES-CMAC (RFC 4493 §2.3, §2.4) over COUNT | BEARER | DIRECTION
//!   | 26 zero bits | MESSAGE, truncated to the first 32 bits (B.2.3).
//!
//! DIRECTION is 0 for uplink, 1 for downlink (B.2.1). BEARER for NAS is
//! the 33.501 §6.4.3.1 / §6.4.4.1 value; for PDCP it is the bearer
//! identity of 38.323 §5.8, §5.9.

use super::aes::{xor16, Aes128};

pub const UPLINK: u8 = 0;
pub const DOWNLINK: u8 = 1;

/// The first 64 bits of T1 and of the NIA2 input.
fn iv(count: u32, bearer: u8, dir: u8) -> [u8; 8] {
    let mut v = [0u8; 8];
    v[..4].copy_from_slice(&count.to_be_bytes());
    v[4] = ((bearer & 0x1f) << 3) | ((dir & 1) << 2);
    v
}

/// NEA2 en- or deciphering of `data` in place.
pub fn nea2(key: &[u8; 16], count: u32, bearer: u8, dir: u8, data: &mut [u8]) {
    let aes = Aes128::new(key);
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&iv(count, bearer, dir));
    for (i, chunk) in data.chunks_mut(16).enumerate() {
        t[8..].copy_from_slice(&(i as u64).to_be_bytes());
        let ks = aes.encrypt(&t);
        chunk.iter_mut().zip(ks).for_each(|(d, k)| *d ^= k);
    }
}

/// RFC 4493 §2.3: K1, K2 from L = AES(K, 0).
fn subkeys(aes: &Aes128) -> ([u8; 16], [u8; 16]) {
    let dbl = |x: [u8; 16]| {
        let v = u128::from_be_bytes(x);
        ((v << 1) ^ if v >> 127 == 1 { 0x87 } else { 0 }).to_be_bytes()
    };
    let k1 = dbl(aes.encrypt(&[0; 16]));
    (k1, dbl(k1))
}

/// AES-CMAC of RFC 4493 §2.4 over the concatenation of `parts`.
pub fn cmac_parts(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let aes = Aes128::new(key);
    let (k1, k2) = subkeys(&aes);
    let m: Vec<u8> = parts.concat();
    let n = m.len().div_ceil(16).max(1);
    let complete = !m.is_empty() && m.len().is_multiple_of(16);
    let mut x = [0u8; 16];
    for c in m.chunks(16).take(n - 1) {
        xor16(&mut x, c.try_into().expect("16"));
        x = aes.encrypt(&x);
    }
    let mut last = [0u8; 16];
    let tail = &m[16 * (n - 1)..];
    last[..tail.len()].copy_from_slice(tail);
    if complete {
        xor16(&mut last, &k1);
    } else {
        last[tail.len()] = 0x80;
        xor16(&mut last, &k2);
    }
    xor16(&mut x, &last);
    aes.encrypt(&x)
}

/// NIA2 MAC-I / NAS-MAC of `msg`.
pub fn nia2(key: &[u8; 16], count: u32, bearer: u8, dir: u8, msg: &[u8]) -> [u8; 4] {
    let t = cmac_parts(key, &[&iv(count, bearer, dir), msg]);
    [t[0], t[1], t[2], t[3]]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sec::aes::{h16, hex};

    #[test]
    fn rfc_4493_examples() {
        let k = h16("2b7e151628aed2a6abf7158809cf4f3c");
        let (k1, k2) = subkeys(&Aes128::new(&k));
        assert_eq!(k1, h16("fbeed618357133667c85e08f7236a8de"));
        assert_eq!(k2, h16("f7ddac306ae266ccf90bc11ee46d513b"));
        let m = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
        for (len, t) in [
            (0, "bb1d6929e95937287fa37d129b756746"),
            (16, "070a16b46b4d4144f79bdd9dd04a287c"),
            (40, "dfa66747de9ae63030ca32611497c827"),
            (64, "51f0bebf7e3b9d92fc49741779363cfe"),
        ] {
            assert_eq!(cmac_parts(&k, &[&m[..len]]), h16(t), "len {len}");
        }
    }

    #[test]
    fn eia2_byte_aligned_sets_of_33_401_c2() {
        // C.2.2 (64 bits) and C.2.5 (768 bits)
        let m5 = hex("35c68716633c66fb750c266865d53c11ea05b1e9fa49c8398d48e1efa5909d39\
             47902837f5ae96d5a05bc8d61ca8dbef1b13a4b4abfe4fb1006045b674bb5472\
             9304c382be53a5af05556176f6eaa2ef1d05e4b083181ee674cda5a485f74d7a");
        assert_eq!(m5.len() * 8, 768);
        type Set<'a> = (&'a str, u32, u8, u8, Vec<u8>, &'a str);
        let sets: [Set; 2] = [
            ("d3c5d592327fb11c4035c6680af8c6d1", 0x398a59b4, 0x1a, 1, hex("484583d5afe082ae"), "b93787e6"),
            ("83fd23a244a74cf358da3019f1722635", 0x36af6144, 0x0f, 1, m5, "e657e182"),
        ];
        for (k, c, b, d, m, mac) in sets {
            assert_eq!(nia2(&h16(k), c, b, d, &m).to_vec(), hex(mac));
        }
    }

    /// Compare all whole bytes, and the top `bits mod 8` bits of the last.
    fn eq_bits(a: &[u8], b: &[u8], bits: usize) -> bool {
        let n = bits / 8;
        let r = bits % 8;
        a[..n] == b[..n] && (r == 0 || (a[n] ^ b[n]) & (0xff << (8 - r)) == 0)
    }

    #[test]
    fn eea2_sets_of_33_401_c1() {
        type Set<'a> = (&'a str, u32, u8, u8, usize, &'a str, &'a str);
        let sets: [Set; 3] = [
            (
                "d3c5d592327fb11c4035c6680af8c6d1",
                0x398a59b4,
                0x15,
                1,
                253,
                "981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0",
                "e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e78",
            ),
            (
                "2bd6459f82c440e0952c49104805ff48",
                0xc675a64b,
                0x0c,
                1,
                798,
                "7ec61272743bf1614726446a6c38ced166f6ca76eb5430044286346cef130f92\
                 922b03450d3a9975e5bd2ea0eb55ad8e1b199e3ec4316020e9a1b285e7627953\
                 59b7bdfd39bef4b2484583d5afe082aee638bf5fd5a606193901a08f4ab41aab\
                 9b134880",
                "5961605353c64bdca15b195e288553a910632506d6200aa790c4c806c99904cf\
                 2445cc50bb1cf168a49673734e081b57e324ce5259c0e78d4cd97b870976503c\
                 0943f2cb5ae8f052c7b7d392239587b8956086bcab18836042e2e6ce42432a17\
                 105c53d0",
            ),
            (
                "0a8b6bd8d9b08b08d64e32d1817777fb",
                0x544d49cd,
                0x04,
                0,
                310,
                "fd40a41d370a1f65745095687d47ba1d36d2349e23f644392c8ea9c49d40c132\
                 71aff264d0f24800",
                "75750d37b4bba2a4dedb34235bd68c6645acdaaca48138a3b0c471e2a7041a57\
                 6423d2927287f000",
            ),
        ];
        for (k, c, b, d, bits, p, ct) in sets {
            let mut x = hex(p);
            nea2(&h16(k), c, b, d, &mut x);
            assert!(eq_bits(&x, &hex(ct), bits), "count {c:08x}");
            nea2(&h16(k), c, b, d, &mut x);
            assert!(eq_bits(&x, &hex(p), bits));
        }
    }
}
