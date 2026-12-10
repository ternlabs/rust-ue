// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only

//! A small seeded pseudo-random generator for the UE's own random choices:
//! the RRCSetupRequest ue-Identity (TS 38.331 §5.3.3.3, a 39-bit random
//! value), and the random access preamble and backoff selection (TS 38.321
//! §5.1.2, §5.1.4). The seed comes from the USIM's MSIN and `--seed`, never
//! from the wall clock: two runs with the same seed make the same choices,
//! which keeps replays and the virtual-clock comparison exact, and two UEs
//! with different MSINs make different ones.
//!
//! SplitMix64 (Steele, Lea and Flood, "Fast splittable pseudorandom number
//! generators", OOPSLA 2014): a 64-bit counter stepped by the golden-ratio
//! constant, then a mixing function. Not for cryptography.

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    /// The seed for a UE: its MSIN read as a number, mixed with `seed`.
    pub fn for_ue(msin: &str, seed: u64) -> Rng {
        let m = msin
            .bytes()
            .filter(u8::is_ascii_digit)
            .fold(0u64, |a, c| a.wrapping_mul(10).wrapping_add((c - b'0') as u64));
        let mut r = Rng(m);
        let x = r.next_u64() ^ seed;
        Rng(x)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in 0..=max, each equally likely (TS 38.321 §5.1.2 "randomly
    /// with equal probability"): rejection of the biased top range.
    pub fn upto(&mut self, max: u64) -> u64 {
        if max == u64::MAX {
            return self.next_u64();
        }
        let n = max + 1;
        let zone = u64::MAX - (u64::MAX % n + 1) % n;
        loop {
            let v = self.next_u64();
            if v <= zone {
                return v % n;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_reference_values() {
        // the first outputs from seed 0, as the algorithm defines them
        let mut r = Rng::new(0);
        assert_eq!(r.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(r.next_u64(), 0x6e78_9e6a_a1b9_65f4);
        assert_eq!(r.next_u64(), 0x06c4_5d18_8009_454f);
    }

    #[test]
    fn same_seed_same_choices_other_msin_other_choices() {
        let four = |msin: &str| {
            let mut r = Rng::for_ue(msin, 0);
            [r.next_u64(), r.next_u64(), r.next_u64(), r.next_u64()]
        };
        let (a, b) = (four("0000000042"), four("0000000042"));
        let c = Rng::for_ue("0000000043", 0).next_u64();
        let d = Rng::for_ue("0000000042", 1).next_u64();
        assert_eq!(a, b);
        assert_ne!(a[0], c);
        assert_ne!(a[0], d);
    }

    #[test]
    fn upto_stays_in_range_and_covers_it() {
        let mut r = Rng::new(7);
        let mut seen = [0u32; 64];
        for _ in 0..64_000 {
            let v = r.upto(63) as usize;
            seen[v] += 1;
        }
        assert!(seen.iter().all(|&n| (800..1200).contains(&n)), "{seen:?}");
        assert_eq!(r.upto(0), 0);
        let _ = r.upto(u64::MAX);
    }
}
