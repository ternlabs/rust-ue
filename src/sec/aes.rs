// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! AES-128 encryption (Rijndael, 128-bit block and key), byte oriented,
//! as TS 35.206 Annex 2 specifies it: the state is 4x4 bytes, byte n at
//! row n mod 4, column n / 4 (A2.2); ten rounds of SubBytes, ShiftRows,
//! MixColumns (left out in round 10) and AddRoundKey (A2.3-A2.7); the key
//! schedule of A2.8. Only encryption: Milenage, CTR and CMAC need no more.
//!
//! Table lookups depend on the data, so this is not constant time. It is
//! a test UE whose keys are test keys; side channels are out of scope
//! (35.206 §5.4 names them for a USIM).

/// The S-box of 35.206 Annex 2, A2.9.
const SBOX: [u8; 256] = [
    99, 124, 119, 123, 242, 107, 111, 197, 48, 1, 103, 43, 254, 215, 171, 118, 202, 130, 201, 125, 250, 89, 71, 240,
    173, 212, 162, 175, 156, 164, 114, 192, 183, 253, 147, 38, 54, 63, 247, 204, 52, 165, 229, 241, 113, 216, 49, 21,
    4, 199, 35, 195, 24, 150, 5, 154, 7, 18, 128, 226, 235, 39, 178, 117, 9, 131, 44, 26, 27, 110, 90, 160, 82, 59,
    214, 179, 41, 227, 47, 132, 83, 209, 0, 237, 32, 252, 177, 91, 106, 203, 190, 57, 74, 76, 88, 207, 208, 239, 170,
    251, 67, 77, 51, 133, 69, 249, 2, 127, 80, 60, 159, 168, 81, 163, 64, 143, 146, 157, 56, 245, 188, 182, 218, 33,
    16, 255, 243, 210, 205, 12, 19, 236, 95, 151, 68, 23, 196, 167, 126, 61, 100, 93, 25, 115, 96, 129, 79, 220, 34,
    42, 144, 136, 70, 238, 184, 20, 222, 94, 11, 219, 224, 50, 58, 10, 73, 6, 36, 92, 194, 211, 172, 98, 145, 149, 228,
    121, 231, 200, 55, 109, 141, 213, 78, 169, 108, 86, 244, 234, 101, 122, 174, 8, 186, 120, 37, 46, 28, 166, 180,
    198, 232, 221, 116, 31, 75, 189, 139, 138, 112, 62, 181, 102, 72, 3, 246, 14, 97, 53, 87, 185, 134, 193, 29, 158,
    225, 248, 152, 17, 105, 217, 142, 148, 155, 30, 135, 233, 206, 85, 40, 223, 140, 161, 137, 13, 191, 230, 66, 104,
    65, 153, 45, 15, 176, 84, 187, 22,
];

/// T2 of A2.6: multiplication by 2 modulo x^8 + x^4 + x^3 + x + 1 (283).
fn t2(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

/// An expanded AES-128 key: the 11 round keys of A2.8.
#[derive(Clone)]
pub struct Aes128 {
    rk: [[u8; 16]; 11],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Self {
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;
        let mut rc = 1u8;
        for r in 1..11 {
            let p = rk[r - 1];
            let mut k = [0u8; 16];
            // column 0: rk[r][i][0] = rk[r-1][i][0] ^ S(rk[r-1][(i+1) mod 4][3]) (^ round_const on row 0)
            for i in 0..4 {
                k[i] = p[i] ^ SBOX[p[12 + (i + 1) % 4] as usize];
            }
            k[0] ^= rc;
            // columns 1..3: rk[r][i][j] = rk[r-1][i][j] ^ rk[r][i][j-1]
            for j in 1..4 {
                for i in 0..4 {
                    k[4 * j + i] = p[4 * j + i] ^ k[4 * (j - 1) + i];
                }
            }
            rk[r] = k;
            rc = t2(rc);
        }
        Aes128 { rk }
    }

    /// E[x]k of 35.206 §4.2.
    pub fn encrypt(&self, x: &[u8; 16]) -> [u8; 16] {
        let mut s = *x;
        xor16(&mut s, &self.rk[0]);
        for r in 1..11 {
            s.iter_mut().for_each(|b| *b = SBOX[*b as usize]);
            // A2.5: row i (bytes i, i+4, i+8, i+12) shifted left by i
            let t = s;
            for i in 1..4 {
                for j in 0..4 {
                    s[i + 4 * j] = t[i + 4 * ((j + i) % 4)];
                }
            }
            if r < 10 {
                for j in 0..4 {
                    let a = [s[4 * j], s[4 * j + 1], s[4 * j + 2], s[4 * j + 3]];
                    let t3 = |v: u8| t2(v) ^ v;
                    s[4 * j] = t2(a[0]) ^ t3(a[1]) ^ a[2] ^ a[3];
                    s[4 * j + 1] = a[0] ^ t2(a[1]) ^ t3(a[2]) ^ a[3];
                    s[4 * j + 2] = a[0] ^ a[1] ^ t2(a[2]) ^ t3(a[3]);
                    s[4 * j + 3] = t3(a[0]) ^ a[1] ^ a[2] ^ t2(a[3]);
                }
            }
            xor16(&mut s, &self.rk[r]);
        }
        s
    }
}

pub fn xor16(a: &mut [u8; 16], b: &[u8; 16]) {
    a.iter_mut().zip(b).for_each(|(x, y)| *x ^= y);
}

#[cfg(test)]
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[cfg(test)]
pub(crate) fn h16(s: &str) -> [u8; 16] {
    hex(s).try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rijndael_sets_of_35_208_section_3() {
        // (plaintext, ciphertext, key) from TS 35.208 §3.3.2 sets 1-3
        let sets = [
            (
                "ee36f7cf037d37d3692f7f0399e7949a",
                "9e2980c59739da67b136355e3cede6a2",
                "465b5ce8b199b49faa5f0a2ee238a6bc",
            ),
            (
                "93cc3640c5d6a521d81235bd0882bf0a",
                "009a9e0996561525f611667bbf79e226",
                "0396eb317b6d1c36f19c1c84cd6ffd16",
            ),
            (
                "8f7a8f0d108b7f2d97a53eacc1d958d9",
                "5d9bce854decaf0da93d28b7e35f608c",
                "fec86ba6eb707ed08905757b1bb44b8f",
            ),
        ];
        for (p, c, k) in sets {
            assert_eq!(Aes128::new(&h16(k)).encrypt(&h16(p)), h16(c));
        }
    }

    #[test]
    fn rfc_4493_subkey_input() {
        // RFC 4493 §4: AES-128(K, 0)
        let k = h16("2b7e151628aed2a6abf7158809cf4f3c");
        assert_eq!(Aes128::new(&k).encrypt(&[0; 16]), h16("7df76b0c1ab899b33e42f047b91b546f"));
    }
}
