// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! 5G-AKA on the UE side and the 5G key hierarchy.
//! - The generic KDF of TS 33.220 Annex B.2.0: S = FC | P0 | L0 | P1 | L1
//!   ..., each L the 2-octet length of its P; derived key =
//!   HMAC-SHA-256(Key, S).
//! - TS 33.501 Annex A: KAUSF (A.2, FC 0x6A), RES* (A.4, FC 0x6B, the 128
//!   least significant bits), HRES* (A.5), KSEAF (A.6, FC 0x6C), KAMF
//!   (A.7, FC 0x6D), algorithm keys (A.8, FC 0x69, the 128 least
//!   significant bits), KgNB (A.9, FC 0x6E).
//! - The serving network name of §6.1.1.4: "5G:" and the SN Id of
//!   TS 24.501 §9.12.1, "mnc<MNC>.mcc<MCC>.3gppnetwork.org" with a
//!   three-digit MNC.
//! - AUTN = SQN ^ AK | AMF | MAC (TS 33.102 §6.3.2), checked as 33.501
//!   §6.1.3.2 asks: MAC = f1, and the AMF separation bit (bit 0) set.
//!   SQN freshness is not checked: the UE keeps no SQN store, so it
//!   accepts any SQN and never sends a synchronisation failure.

use super::milenage::Milenage;
use super::sha256::{hmac_sha256, sha256_parts};

/// 33.220 B.2.0.
pub fn kdf(key: &[u8], fc: u8, params: &[&[u8]]) -> [u8; 32] {
    let mut s = vec![fc];
    for p in params {
        s.extend_from_slice(p);
        s.extend_from_slice(&(p.len() as u16).to_be_bytes());
    }
    hmac_sha256(key, &s)
}

fn low128(x: [u8; 32]) -> [u8; 16] {
    x[16..].try_into().expect("16")
}

/// Serving network name of 33.501 §6.1.1.4.1.
pub fn snn(mcc: &str, mnc: &str) -> String {
    format!("5G:mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org")
}

/// Algorithm type distinguishers of A.8, Table A.8-1.
pub const NAS_ENC: u8 = 0x01;
pub const NAS_INT: u8 = 0x02;
pub const RRC_ENC: u8 = 0x03;
pub const RRC_INT: u8 = 0x04;
pub const UP_ENC: u8 = 0x05;
pub const UP_INT: u8 = 0x06;

/// Algorithm identities (33.501 §5.11.1.1, §5.11.1.2): NEA2 / NIA2.
pub const ALG_2: u8 = 2;

/// A.8: a 128-bit NAS, RRC or UP key from KAMF or KgNB.
pub fn alg_key(key: &[u8; 32], distinguisher: u8, alg: u8) -> [u8; 16] {
    low128(kdf(key, 0x69, &[&[distinguisher], &[alg]]))
}

/// A.9: KgNB from KAMF and the uplink NAS COUNT, for 3GPP access.
pub fn kgnb(kamf: &[u8; 32], ul_nas_count: u32) -> [u8; 32] {
    kdf(kamf, 0x6E, &[&ul_nas_count.to_be_bytes(), &[0x01]])
}

/// What a successful authentication leaves the UE with.
#[derive(Clone, Debug)]
pub struct AkaResult {
    pub res_star: [u8; 16],
    pub kausf: [u8; 32],
    pub kseaf: [u8; 32],
    pub kamf: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub enum AkaError {
    /// MAC failure (24.501 cause #20)
    Mac,
    /// AMF separation bit 0 (cause #26, "non-5G authentication unacceptable")
    Separation,
}

/// 5G-AKA in the UE (33.501 §6.1.3.2): check AUTN, derive RES* and the
/// keys down to KAMF. `supi` is the IMSI as digits; `abba` from the
/// Authentication Request.
pub fn aka(
    m: &Milenage,
    rand: &[u8; 16],
    autn: &[u8; 16],
    snn: &str,
    supi: &str,
    abba: &[u8],
) -> Result<AkaResult, AkaError> {
    let v = m.f2345(rand);
    let sqn_ak: [u8; 6] = autn[..6].try_into().expect("6");
    let sqn: [u8; 6] = std::array::from_fn(|i| sqn_ak[i] ^ v.ak[i]);
    let amf: [u8; 2] = autn[6..8].try_into().expect("2");
    if m.f1(rand, &sqn, &amf).0 != autn[8..] {
        return Err(AkaError::Mac);
    }
    if amf[0] & 0x80 == 0 {
        return Err(AkaError::Separation);
    }
    let ck_ik = [v.ck, v.ik].concat();
    let snn = snn.as_bytes();
    let kausf = kdf(&ck_ik, 0x6A, &[snn, &sqn_ak]);
    let res_star = low128(kdf(&ck_ik, 0x6B, &[snn, rand, &v.res]));
    let kseaf = kdf(&kausf, 0x6C, &[snn]);
    let kamf = kdf(&kseaf, 0x6D, &[supi.as_bytes(), abba]);
    Ok(AkaResult { res_star, kausf, kseaf, kamf })
}

/// A.5: HRES* (what the SEAF compares; the UE does not need it, the
/// tests do).
pub fn hres_star(rand: &[u8; 16], res_star: &[u8; 16]) -> [u8; 16] {
    low128(sha256_parts(&[rand, res_star]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sec::aes::{h16, hex};
    use crate::sec::milenage::opc;

    #[test]
    fn kdf_input_string_layout() {
        // S = 0x6B | "ab" | 0x0002 | 0x01 0x02 0x03 | 0x0003
        let s = hex("6b616200020102030003");
        assert_eq!(kdf(b"k", 0x6B, &[b"ab", &[1, 2, 3]]), hmac_sha256(b"k", &s));
    }

    #[test]
    fn serving_network_name() {
        // the example of 33.501 §6.1.1.4.1
        assert_eq!(snn("234", "15"), "5G:mnc015.mcc234.3gppnetwork.org");
        assert_eq!(snn("001", "01"), "5G:mnc001.mcc001.3gppnetwork.org");
    }

    /// A network side built from the same functions: the UE accepts the
    /// AUTN it makes and rejects a flipped MAC bit or a cleared
    /// separation bit. Values invented; Python's hmac/hashlib computed
    /// the expected RES* and KAMF from the same layout as an oracle.
    #[test]
    fn aka_round_trip() {
        let k = h16("000102030405060708090a0b0c0d0e0f");
        let m = Milenage::new(&k, &opc(&k, &h16("f0e0d0c0b0a090807060504030201000")));
        let rand = h16("55555555555555555555555555555555");
        let sqn = [0, 0, 0, 0, 0, 0x21];
        let autn = |amf: [u8; 2], flip: u8| {
            let v = m.f2345(&rand);
            let mut a = [0u8; 16];
            (0..6).for_each(|i| a[i] = sqn[i] ^ v.ak[i]);
            a[6..8].copy_from_slice(&amf);
            a[8..].copy_from_slice(&m.f1(&rand, &sqn, &amf).0);
            a[15] ^= flip;
            a
        };
        let net = snn("001", "01");
        let r = aka(&m, &rand, &autn([0x80, 0], 0), &net, "001010000000042", &[0, 0]).unwrap();
        assert_eq!(aka(&m, &rand, &autn([0x80, 0], 1), &net, "001010000000042", &[0, 0]).unwrap_err(), AkaError::Mac);
        assert_eq!(
            aka(&m, &rand, &autn([0x00, 0], 0), &net, "001010000000042", &[0, 0]).unwrap_err(),
            AkaError::Separation
        );
        assert_eq!(r.res_star.to_vec(), hex(RES_STAR));
        assert_eq!(r.kamf.to_vec(), hex(KAMF));
        assert_eq!(hres_star(&rand, &r.res_star).to_vec(), hex(HRES_STAR));
        let k_nas_int = alg_key(&r.kamf, NAS_INT, ALG_2);
        assert_eq!(k_nas_int.to_vec(), hex(K_NAS_INT));
        assert_eq!(kgnb(&r.kamf, 0).to_vec(), hex(KGNB));
    }

    const RES_STAR: &str = "93b361ce57bb08d4513aede322fabee2";
    const HRES_STAR: &str = "08b34d0206e6f10e8a44a800916de298";
    const KAMF: &str = "a20fadd5f8209b4b34de00651cb016937f8b9e1d4e27bc30074fd9150d01054d";
    const K_NAS_INT: &str = "8c35f12e12267e19a4e4f75d4dbe4c2d";
    const KGNB: &str = "33c983354bc8fb95c956d2238cfc59f30ed237dd4ec09aee6248286774349c53";
}
