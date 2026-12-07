// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! MILENAGE f1, f1*, f2, f3, f4, f5, f5* (TS 35.206 §4.1), on the
//! AES-128 kernel of `aes.rs` (§4.2):
//! - OPc = OP ^ E[OP]K; TEMP = E[RAND ^ OPc]K; IN1 = SQN | AMF | SQN | AMF.
//! - OUT1 = E[TEMP ^ rot(IN1 ^ OPc, r1) ^ c1]K ^ OPc.
//! - OUTi = E[rot(TEMP ^ OPc, ri) ^ ci]K ^ OPc for i = 2..5.
//! - r1..r5 = 64, 0, 32, 64, 96; c1 = 0, c2..c5 = 1, 2, 4, 8 (the low
//!   bits); rot is a cyclic left rotation by r bits.
//! - f1 = OUT1[0..63], f1* = OUT1[64..127], f5 = OUT2[0..47],
//!   f2 = OUT2[64..127], f3 = OUT3, f4 = OUT4, f5* = OUT5[0..47].

use super::aes::Aes128;

/// OPc of §4.1 from the operator variant OP.
pub fn opc(k: &[u8; 16], op: &[u8; 16]) -> [u8; 16] {
    let e = Aes128::new(k).encrypt(op);
    std::array::from_fn(|i| e[i] ^ op[i])
}

/// The outputs of one RAND.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vector {
    /// f2: RES
    pub res: [u8; 8],
    /// f3: CK
    pub ck: [u8; 16],
    /// f4: IK
    pub ik: [u8; 16],
    /// f5: AK
    pub ak: [u8; 6],
    /// f5*: AK for resynchronisation
    pub ak_star: [u8; 6],
}

pub struct Milenage {
    aes: Aes128,
    opc: u128,
}

impl Milenage {
    pub fn new(k: &[u8; 16], opc: &[u8; 16]) -> Self {
        Milenage { aes: Aes128::new(k), opc: u128::from_be_bytes(*opc) }
    }

    fn e(&self, x: u128) -> u128 {
        u128::from_be_bytes(self.aes.encrypt(&x.to_be_bytes()))
    }

    fn temp(&self, rand: &[u8; 16]) -> u128 {
        self.e(u128::from_be_bytes(*rand) ^ self.opc)
    }

    fn out(&self, temp: u128, r: u32, c: u128) -> u128 {
        self.e((temp ^ self.opc).rotate_left(r) ^ c) ^ self.opc
    }

    /// f1 and f1*: (MAC-A, MAC-S).
    pub fn f1(&self, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> ([u8; 8], [u8; 8]) {
        let mut in1 = [0u8; 16];
        for h in 0..2 {
            in1[8 * h..8 * h + 6].copy_from_slice(sqn);
            in1[8 * h + 6..8 * h + 8].copy_from_slice(amf);
        }
        let o = self.e(self.temp(rand) ^ (u128::from_be_bytes(in1) ^ self.opc).rotate_left(64)) ^ self.opc;
        let b = o.to_be_bytes();
        (b[..8].try_into().expect("8"), b[8..].try_into().expect("8"))
    }

    /// f2, f3, f4, f5, f5*.
    pub fn f2345(&self, rand: &[u8; 16]) -> Vector {
        let t = self.temp(rand);
        let o2 = self.out(t, 0, 1).to_be_bytes();
        let o3 = self.out(t, 32, 2).to_be_bytes();
        let o4 = self.out(t, 64, 4).to_be_bytes();
        let o5 = self.out(t, 96, 8).to_be_bytes();
        Vector {
            res: o2[8..].try_into().expect("8"),
            ck: o3,
            ik: o4,
            ak: o2[..6].try_into().expect("6"),
            ak_star: o5[..6].try_into().expect("6"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sec::aes::{h16, hex};

    /// (K, RAND, SQN, AMF, OP, OPc, f1, f1*, f2, f5, f3, f4, f5*)
    type Set = [&'static str; 13];

    /// TS 35.208 §4.3 test sets 1 and 3 (set 3's K is the third Rijndael key).
    const SETS: [Set; 2] = [
        [
            "465b5ce8b199b49faa5f0a2ee238a6bc",
            "23553cbe9637a89d218ae64dae47bf35",
            "ff9bb4d0b607",
            "b9b9",
            "cdc202d5123e20f62b6d676ac72cb318",
            "cd63cb71954a9f4e48a5994e37a02baf",
            "4a9ffac354dfafb3",
            "01cfaf9ec4e871e9",
            "a54211d5e3ba50bf",
            "aa689c648370",
            "b40ba9a3c58b2a05bbf0d987b21bf8cb",
            "f769bcd751044604127672711c6d3441",
            "451e8beca43b",
        ],
        [
            "fec86ba6eb707ed08905757b1bb44b8f",
            "9f7c8d021accf4db213ccff0c7f71a6a",
            "9d0277595ffc",
            "725c",
            "dbc59adcb6f9a0ef735477b7fadf8374",
            "1006020f0a478bf6b699f15c062e42b3",
            "9cabc3e99baf7281",
            "95814ba2b3044324",
            "8011c48c0c214ed2",
            "33484dc2136b",
            "5dbdbb2954e8f3cde665b046179a5098",
            "59a92d3b476a0443487055cf88b2307b",
            "deacdd848cc6",
        ],
    ];

    #[test]
    fn test_sets_of_35_208() {
        for s in SETS {
            let k = h16(s[0]);
            let rand = h16(s[1]);
            let c = opc(&k, &h16(s[4]));
            assert_eq!(c, h16(s[5]), "OPc of {}", s[0]);
            let m = Milenage::new(&k, &c);
            let (mac_a, mac_s) = m.f1(&rand, &hex(s[2]).try_into().unwrap(), &hex(s[3]).try_into().unwrap());
            assert_eq!(mac_a.to_vec(), hex(s[6]));
            assert_eq!(mac_s.to_vec(), hex(s[7]));
            let v = m.f2345(&rand);
            assert_eq!(v.res.to_vec(), hex(s[8]));
            assert_eq!(v.ak.to_vec(), hex(s[9]));
            assert_eq!(v.ck, h16(s[10]));
            assert_eq!(v.ik, h16(s[11]));
            assert_eq!(v.ak_star.to_vec(), hex(s[12]));
        }
    }
}
