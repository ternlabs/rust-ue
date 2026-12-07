// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! BCCH-BCH-Message / MIB, TS 38.331 clause 6.2.2 (ASN.1), unaligned PER
//! (X.691) by hand. The message is a CHOICE of two (1 bit: 0 = mib), then
//! the MIB SEQUENCE with no optional fields and no extension marker:
//!
//! | field                         | ASN.1                         | bits |
//! |-------------------------------|-------------------------------|------|
//! | systemFrameNumber             | BIT STRING (SIZE (6)), 6 MSBs | 6    |
//! | subCarrierSpacingCommon       | ENUMERATED {scs15or60, scs30or120} | 1 |
//! | ssb-SubcarrierOffset          | INTEGER (0..15)               | 4    |
//! | dmrs-TypeA-Position           | ENUMERATED {pos2, pos3}       | 1    |
//! | pdcch-ConfigSIB1              | controlResourceSetZero (0..15), searchSpaceZero (0..15) | 8 |
//! | cellBarred                    | ENUMERATED {barred, notBarred} | 1   |
//! | intraFreqReselection          | ENUMERATED {allowed, notAllowed} | 1 |
//! | spare                         | BIT STRING (SIZE (1))         | 1    |
//!
//! 24 bits in all, a_0 first (TS 38.212 7.1.1).

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mib {
    /// the 6 most significant bits of the SFN
    pub sfn_msb6: u8,
    /// false = scs15or60, true = scs30or120
    pub scs30or120: bool,
    /// ssb-SubcarrierOffset: the 4 LSBs of k_SSB
    pub ssb_subcarrier_offset: u8,
    /// 2 or 3
    pub dmrs_type_a_position: u8,
    pub coreset0: u8,
    pub search_space0: u8,
    pub cell_barred: bool,
    pub intra_freq_reselection_allowed: bool,
    pub spare: u8,
}

pub const MIB_BITS: usize = 24;

fn take(bits: &[u8], pos: &mut usize, n: usize) -> u8 {
    let v = bits[*pos..*pos + n].iter().fold(0u8, |acc, &b| (acc << 1) | (b & 1));
    *pos += n;
    v
}

impl Mib {
    /// Decode a 24-bit BCCH-BCH-Message. Err for messageClassExtension.
    pub fn decode(bits: &[u8]) -> Result<Mib, String> {
        if bits.len() != MIB_BITS {
            return Err(format!("BCCH-BCH-Message is {MIB_BITS} bits, got {}", bits.len()));
        }
        let mut p = 0;
        if take(bits, &mut p, 1) != 0 {
            return Err("BCCH-BCH-Message is messageClassExtension, not mib".into());
        }
        let sfn_msb6 = take(bits, &mut p, 6);
        let scs30or120 = take(bits, &mut p, 1) == 1;
        let ssb_subcarrier_offset = take(bits, &mut p, 4);
        let dmrs_type_a_position = 2 + take(bits, &mut p, 1);
        let coreset0 = take(bits, &mut p, 4);
        let search_space0 = take(bits, &mut p, 4);
        let cell_barred = take(bits, &mut p, 1) == 0; // barred is the first value
        let intra_freq_reselection_allowed = take(bits, &mut p, 1) == 0;
        let spare = take(bits, &mut p, 1);
        debug_assert_eq!(p, MIB_BITS);
        Ok(Mib {
            sfn_msb6,
            scs30or120,
            ssb_subcarrier_offset,
            dmrs_type_a_position,
            coreset0,
            search_space0,
            cell_barred,
            intra_freq_reselection_allowed,
            spare,
        })
    }

    /// Encode (for tests and synthetic signals).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MIB_BITS);
        let mut put = |v: u8, n: usize| {
            for i in (0..n).rev() {
                out.push((v >> i) & 1);
            }
        };
        put(0, 1);
        put(self.sfn_msb6, 6);
        put(self.scs30or120 as u8, 1);
        put(self.ssb_subcarrier_offset, 4);
        put(self.dmrs_type_a_position - 2, 1);
        put(self.coreset0, 4);
        put(self.search_space0, 4);
        put(!self.cell_barred as u8, 1);
        put(!self.intra_freq_reselection_allowed as u8, 1);
        put(self.spare, 1);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn by_hand() {
        // choice 0 | sfn 100101 | scs 0 | offset 0110 | pos3 1 | cs0 0110 | ss0 0000 | notBarred 1 | notAllowed 1 | spare 0
        let s = "0 100101 0 0110 1 0110 0000 1 1 0";
        let bits: Vec<u8> = s.chars().filter(|c| !c.is_whitespace()).map(|c| (c == '1') as u8).collect();
        let m = Mib::decode(&bits).unwrap();
        assert_eq!(m.sfn_msb6, 0b100101);
        assert!(!m.scs30or120);
        assert_eq!(m.ssb_subcarrier_offset, 6);
        assert_eq!(m.dmrs_type_a_position, 3);
        assert_eq!((m.coreset0, m.search_space0), (6, 0));
        assert!(!m.cell_barred);
        assert!(!m.intra_freq_reselection_allowed);
        assert_eq!(m.encode(), bits);
        let mut ext = bits.clone();
        ext[0] = 1;
        assert!(Mib::decode(&ext).is_err());
    }
}
