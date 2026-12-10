// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only

//! The random access choices of the MAC entity (TS 38.321 V15 §5.1): which
//! contention-based preamble each transmission uses (§5.1.2), and how long
//! to hold off after a failed attempt, from the Backoff Indicator (§5.1.4,
//! §5.1.5, Table 7.2-1). Time is in slots (ms at 15 kHz), counted from the
//! received stream; the randomness comes from a seeded `Rng`, so the same
//! run makes the same choices.
//!
//! With one SSB, SSB 0's contention-based preambles are 0..n_cb, where n_cb
//! is from `ssb-perRACH-OccasionAndCB-PreamblesPerSSB` (TS 38.331
//! RACH-ConfigCommon; TS 38.213 §8.1).

use crate::rand::Rng;

/// How the preamble index is chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    /// the same index every time (a test setup)
    Fixed(u8),
    /// "randomly with equal probability" among the CB preambles (§5.1.2)
    Random,
    /// this index for the first transmission, then random (forces a first
    /// collision between UEs that share it)
    FirstThenRandom(u8),
}

impl Pick {
    /// `41`, `random` or `41+random`.
    pub fn parse(s: &str) -> Result<Pick, String> {
        let idx = |t: &str| -> Result<u8, String> {
            t.parse::<u8>().ok().filter(|&p| p < 64).ok_or(format!("preamble index {t:?}: 0 to 63"))
        };
        match s {
            "random" => Ok(Pick::Random),
            _ => match s.strip_suffix("+random") {
                Some(p) => Ok(Pick::FirstThenRandom(idx(p)?)),
                None => Ok(Pick::Fixed(idx(s)?)),
            },
        }
    }
}

/// PREAMBLE_BACKOFF for a Backoff Indicator value (TS 38.321 Table 7.2-1),
/// ms. The reserved values 14 and 15 are taken as the largest, 1920.
pub fn backoff_ms(bi: u8) -> u32 {
    const T: [u32; 14] = [5, 10, 20, 30, 40, 60, 80, 120, 160, 240, 320, 480, 960, 1920];
    T[(bi as usize).min(T.len() - 1)]
}

pub struct Ra {
    rng: Rng,
    pick: Pick,
    /// contention-based preambles of SSB 0 (§5.1.1, from SIB1)
    n_cb: u8,
    /// PREAMBLE_BACKOFF, ms (0 until a RAR carries a BI)
    backoff: u32,
    /// no preamble before this slot (the backoff time drawn on a failure)
    hold_until: u32,
    sent: u32,
}

impl Ra {
    pub fn new(rng: Rng, pick: Pick) -> Ra {
        Ra { rng, pick, n_cb: 64, backoff: 0, hold_until: 0, sent: 0 }
    }

    /// SIB1's number of contention-based preambles for SSB 0.
    pub fn set_cb_preambles(&mut self, n: u8) {
        self.n_cb = n.clamp(1, 64);
    }

    /// §5.1.1: a new Random Access procedure sets PREAMBLE_BACKOFF to 0 ms
    /// (a hold already drawn stays).
    pub fn new_procedure(&mut self) {
        self.backoff = 0;
    }

    /// A RAR on our RA-RNTI (§5.1.4): its BI subheader sets
    /// PREAMBLE_BACKOFF; without one it is 0 ms.
    pub fn on_rar(&mut self, bi: Option<u8>) {
        self.backoff = bi.map_or(0, backoff_ms);
    }

    /// The attempt failed at slot `now`: no RAR with our RAPID in the window
    /// (§5.1.4), or contention resolution lost (§5.1.5). The next preamble
    /// waits a backoff time drawn uniformly in 0..=PREAMBLE_BACKOFF.
    /// Returns the drawn wait, slots.
    pub fn failed(&mut self, now: u32) -> u32 {
        let wait = if self.backoff == 0 { 0 } else { self.rng.upto(self.backoff as u64) as u32 };
        self.hold_until = self.hold_until.max(now + wait);
        wait
    }

    /// The earliest slot the next preamble may go in.
    pub fn hold_until(&self) -> u32 {
        self.hold_until
    }

    /// The preamble index for the next transmission (§5.1.2).
    pub fn next_preamble(&mut self) -> u8 {
        let n = self.sent;
        self.sent += 1;
        match self.pick {
            Pick::Fixed(p) => p,
            Pick::FirstThenRandom(p) if n == 0 => p,
            Pick::Random | Pick::FirstThenRandom(_) => self.rng.upto(self.n_cb as u64 - 1) as u8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_parses() {
        assert_eq!(Pick::parse("41"), Ok(Pick::Fixed(41)));
        assert_eq!(Pick::parse("random"), Ok(Pick::Random));
        assert_eq!(Pick::parse("41+random"), Ok(Pick::FirstThenRandom(41)));
        assert!(Pick::parse("64").is_err());
        assert!(Pick::parse("x+random").is_err());
    }

    #[test]
    fn table_7_2_1() {
        assert_eq!(backoff_ms(0), 5);
        assert_eq!(backoff_ms(5), 60);
        assert_eq!(backoff_ms(13), 1920);
        assert_eq!(backoff_ms(15), 1920);
    }

    #[test]
    fn fixed_first_then_random_within_the_cb_preambles() {
        let mut r = Ra::new(Rng::new(1), Pick::FirstThenRandom(41));
        r.set_cb_preambles(8);
        assert_eq!(r.next_preamble(), 41);
        let rest: Vec<u8> = (0..200).map(|_| r.next_preamble()).collect();
        assert!(rest.iter().all(|&p| p < 8));
        assert!((0..8).all(|p| rest.contains(&p)), "every CB preamble comes up");
        let mut f = Ra::new(Rng::new(1), Pick::Fixed(11));
        assert!((0..5).all(|_| f.next_preamble() == 11));
    }

    #[test]
    fn two_ues_pick_differently() {
        let mut a = Ra::new(Rng::for_ue("0000000042", 0), Pick::Random);
        let mut b = Ra::new(Rng::for_ue("0000000043", 0), Pick::Random);
        let (pa, pb): (Vec<u8>, Vec<u8>) = (0..8).map(|_| (a.next_preamble(), b.next_preamble())).unzip();
        assert_ne!(pa, pb);
    }

    #[test]
    fn backoff_only_after_a_bi_and_reset_by_a_new_procedure() {
        let mut r = Ra::new(Rng::new(3), Pick::Random);
        assert_eq!(r.failed(100), 0, "no BI: PREAMBLE_BACKOFF 0 ms");
        assert_eq!(r.hold_until(), 100);
        r.on_rar(Some(5)); // 60 ms
        let waits: Vec<u32> = (0..500).map(|_| r.failed(1_000)).collect();
        assert!(waits.iter().all(|&w| w <= 60));
        assert!(waits.iter().any(|&w| w > 40) && waits.iter().any(|&w| w < 20));
        assert!(r.hold_until() >= 1_000 && r.hold_until() <= 1_060);
        r.on_rar(None);
        assert_eq!(r.failed(2_000), 0, "a RAR without BI: 0 ms again");
        r.on_rar(Some(5));
        r.new_procedure();
        let h = r.hold_until();
        assert_eq!(r.failed(1_001), 0);
        assert_eq!(r.hold_until(), h, "the hold already drawn stays");
        assert_eq!(h, 2_000);
    }
}
