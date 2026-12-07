// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Physical layer, written from TS 38.211 / 38.212 / 38.213 (clauses
//! cited per module). SS/PBCH block receive, PDCCH in CORESET#0.

pub mod cellsearch;
pub mod cplx;
pub mod crc;
pub mod csirs;
pub mod dci;
pub mod fft;
#[cfg(test)]
mod fft_ref;
pub mod ldpc;
pub mod ofdm;
pub mod pbch;
pub mod pdcch;
pub mod pdsch;
pub mod polar;
pub mod prach;
pub mod prach_tables;
pub mod pucch;
pub mod pucch_tables;
pub mod pusch;
pub mod seq;
pub mod slots;
pub mod ssb;
pub mod tables;
pub mod uci;

/// The SNR in dB per data RE from pilot channel estimates (TS 38.214
/// §5.2.2.1 measures the CQI's channel on reference signals). `sig` is the
/// summed power of the per-RE estimates, so signal plus noise; `noise` the
/// noise power in the same estimates; `pilot_over_data_db` how much more
/// power each pilot RE has than a data RE. (sig - noise) / noise is the
/// pilot's SNR; less the pilot's extra power it is the data's. Without the
/// minus one, the estimate reads (S + N) / N: 3 dB high at a true 0 dB.
/// 99 dB with no noise measured; floored at -30 dB.
pub fn data_snr_db(sig: f32, noise: f32, pilot_over_data_db: f32) -> f32 {
    if noise <= 0.0 {
        return 99.0;
    }
    let pilot = (sig / noise - 1.0).max(1e-3);
    (10.0 * pilot.log10() - pilot_over_data_db).max(-30.0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn data_snr_from_pilots() {
        // pilot power 2 (S + N) over noise 1: pilot SNR 1 (0 dB)
        assert!((super::data_snr_db(2.0, 1.0, 0.0)).abs() < 1e-5);
        // a 3 dB boosted pilot at 0 dB pilot SNR: data at -3 dB
        assert!((super::data_snr_db(2.0, 1.0, 3.0) + 3.0).abs() < 1e-5);
        // noise above signal (a bad estimate) and no noise
        assert_eq!(super::data_snr_db(0.5, 1.0, 0.0), -30.0);
        assert_eq!(super::data_snr_db(1.0, 0.0, 0.0), 99.0);
    }
}
