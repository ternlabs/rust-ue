// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Radio link monitoring and radio link failure, TS 38.331 V15.5.0 §5.3.10:
//! - N310 consecutive "out-of-sync" indications start T310 (§5.3.10.1);
//!   N311 consecutive "in-sync" indications while it runs stop it
//!   (§5.3.10.2); its expiry is a radio link failure (§5.3.10.3).
//! - T310, N310 and N311 are rlf-TimersAndConstants of the cell group when
//!   it has them, else ue-TimersAndConstants of SIB1 (§5.2.2.4.2, §5.3.5.5.6).
//! - The indications (TS 38.133 §8.1) come from the physical layer: here one
//!   per channel measurement on our NZP CSI-RS, out-of-sync when its SNR is
//!   below `q_out_db`, in-sync when above `q_in_db`, neither between. 38.133
//!   sets Qout and Qin as the levels at which a hypothetical PDCCH has 10% and
//!   2% BLER; we take an SNR for each instead (`Rlm::with`), our choice: the
//!   defaults sit below the lowest SNR at which our own link has held.
//!
//! Time is the slot count (1 ms per slot at 15 kHz).

/// T310 in ms, N310, N311.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timers {
    pub t310: u64,
    pub n310: u32,
    pub n311: u32,
}

impl Timers {
    /// From the ASN.1 enumeration names (`ms1000`, `n1`, ...).
    pub fn from_names(t310: &str, n310: &str, n311: &str) -> Option<Timers> {
        let num = |s: &str, p: &str| s.strip_prefix(p)?.parse::<u32>().ok();
        Some(Timers { t310: num(t310, "ms")?.into(), n310: num(n310, "n")?, n311: num(n311, "n")? })
    }
}

/// The default out-of-sync and in-sync SNRs, dB.
pub const Q_OUT_DB: f32 = -8.0;
pub const Q_IN_DB: f32 = -6.0;

#[derive(Clone, Debug)]
pub struct Rlm {
    pub timers: Timers,
    pub q_out_db: f32,
    pub q_in_db: f32,
    oos: u32,
    ins: u32,
    t310: Option<u64>,
    /// T310 starts so far
    pub t310_starts: u32,
    pub log: Vec<String>,
}

impl Rlm {
    #[cfg(test)]
    pub fn new(timers: Timers) -> Rlm {
        Rlm::with(timers, Q_OUT_DB, Q_IN_DB)
    }

    pub fn with(timers: Timers, q_out_db: f32, q_in_db: f32) -> Rlm {
        Rlm { timers, q_out_db, q_in_db, oos: 0, ins: 0, t310: None, t310_starts: 0, log: vec![] }
    }

    pub fn t310_running(&self) -> bool {
        self.t310.is_some()
    }

    /// One channel measurement at slot `now`.
    pub fn measure(&mut self, now: u64, snr_db: f32) {
        if snr_db < self.q_out_db {
            self.ins = 0;
            self.oos += 1;
            if self.t310.is_none() && self.oos >= self.timers.n310 {
                self.t310 = Some(now + self.timers.t310);
                self.t310_starts += 1;
                self.log.push(format!("rlm t310_start slot={now} snr_db={snr_db:.1}"));
            }
        } else if snr_db > self.q_in_db {
            self.oos = 0;
            self.ins += 1;
            if self.t310.is_some() && self.ins >= self.timers.n311 {
                self.t310 = None;
                self.log.push(format!("rlm t310_stop slot={now} snr_db={snr_db:.1}"));
            }
        }
    }

    /// True once T310 has expired at slot `now`: a radio link failure.
    pub fn expired(&mut self, now: u64) -> bool {
        if self.t310.is_some_and(|t| now >= t) {
            self.t310 = None;
            self.oos = 0;
            self.log.push(format!("rlm rlf slot={now} cause=t310-Expiry"));
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Timers = Timers { t310: 1000, n310: 3, n311: 2 };

    #[test]
    fn names() {
        assert_eq!(Timers::from_names("ms1000", "n10", "n1"), Some(Timers { t310: 1000, n310: 10, n311: 1 }));
        assert_eq!(Timers::from_names("1000", "n10", "n1"), None);
    }

    #[test]
    fn n310_starts_t310_and_expiry_is_rlf() {
        let mut r = Rlm::new(T);
        r.measure(0, -10.0);
        r.measure(40, -10.0);
        assert!(!r.t310_running());
        r.measure(80, -7.0); // between Qout and Qin: no indication, the count holds
        r.measure(120, -10.0);
        assert!(r.t310_running());
        assert!(!r.expired(1119));
        assert!(r.expired(1120));
        assert!(!r.t310_running());
    }

    #[test]
    fn n311_in_sync_stops_t310() {
        let mut r = Rlm::new(T);
        for t in 0..3 {
            r.measure(t * 40, -12.0);
        }
        r.measure(200, 3.0);
        r.measure(240, -12.0); // breaks the in-sync run
        r.measure(280, 3.0);
        assert!(r.t310_running());
        r.measure(320, 3.0);
        assert!(!r.t310_running());
        assert!(!r.expired(5000));
        assert_eq!(r.t310_starts, 1);
    }
}
