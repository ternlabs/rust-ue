// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Samples on the wire: complex float32, I then Q, host byte order (the test
//! hosts are little-endian x86_64), 8 bytes per sample. No header.

/// Bytes per complex sample (cf32).
pub const BYTES_PER_SAMPLE: usize = 8;

/// The test cell's sample rate: 52 PRB at 15 kHz SCS, FFT size 768.
pub const BASE_SRATE: u64 = 11_520_000;

/// Samples in one 1 ms slot at 15 kHz SCS and `BASE_SRATE`.
pub const SAMPLES_PER_SLOT: u64 = 11_520;

/// Sample count of a byte buffer, or None when it is not whole samples.
pub fn n_samples(bytes: usize) -> Option<usize> {
    bytes.is_multiple_of(BYTES_PER_SAMPLE).then_some(bytes / BYTES_PER_SAMPLE)
}

/// The samples of a raw cf32 buffer as (I, Q) pairs. A trailing partial
/// sample is ignored.
pub fn samples(b: &[u8]) -> impl Iterator<Item = (f32, f32)> + '_ {
    b.chunks_exact(BYTES_PER_SAMPLE).map(|c| {
        let i = f32::from_ne_bytes([c[0], c[1], c[2], c[3]]);
        let q = f32::from_ne_bytes([c[4], c[5], c[6], c[7]]);
        (i, q)
    })
}

/// Sum of |x|^2 over a raw cf32 buffer (for "is there signal" status lines).
pub fn energy(b: &[u8]) -> f64 {
    samples(b).map(|(i, q)| (i as f64) * (i as f64) + (q as f64) * (q as f64)).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_pairs() {
        let mut b = Vec::new();
        for v in [1.0f32, -2.0, 0.5, 0.25] {
            b.extend_from_slice(&v.to_ne_bytes());
        }
        assert_eq!(n_samples(b.len()), Some(2));
        assert_eq!(n_samples(b.len() - 1), None);
        let s: Vec<_> = samples(&b).collect();
        assert_eq!(s, vec![(1.0, -2.0), (0.5, 0.25)]);
        assert_eq!(energy(&b), 1.0 + 4.0 + 0.25 + 0.0625);
    }

    #[test]
    fn slot_size_matches_rate() {
        assert_eq!(BASE_SRATE / 1000, SAMPLES_PER_SLOT);
    }
}
