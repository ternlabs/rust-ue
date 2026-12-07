// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Cell search and SSB tracking on a sample stream, block by block. The
//! same code serves a capture file and the live DL: positions are stream
//! positions (samples since the first one pushed), never wall time.
//!
//! States: `Search` (PSS over a window, SSS, PBCH until one CRC passes),
//! `Probe` (which of the 4 Case A candidates are sent, and the period, from
//! 8 half frames), `Track` (decode each sent SSB at its expected position
//! and check CRC, SFN step, MIB and timing). Too many misses in a row go
//! back to `Search`.

use super::cplx::C32;
use super::fft::Fft;
use super::ofdm::{bin, FFT_SIZE};
use super::seq::pss;
use super::ssb::{self, pss_offset_in_half_frame, PssPeak, SsbRx, FRAME, HALF_FRAME, SYM_STEP, SYNC_K};
use crate::phy::pbch::Payload;
use crate::rrc::mib::Mib;

/// Samples an SSB decode needs from its PSS start, plus the timing check.
const SSB_SPAN: usize = 4 * SYM_STEP + TIMING_SPAN;
/// Timing check: PSS lag search over +-TIMING_SPAN samples.
const TIMING_SPAN: usize = 32;
/// A decode is good when the PSS lag is within this many samples.
const TIMING_TOL: i64 = 2;
/// Misses in a row before tracking gives up and searches again.
const LOST_AFTER: usize = 20;

#[derive(Clone, Debug)]
pub struct Config {
    /// SSB subcarrier 0 offsets from DC to search
    pub k0s: Vec<i32>,
    /// samples per search window (>= one SSB period + one symbol)
    pub search_samples: usize,
    pub threshold: f32,
}

/// What tracking has seen so far.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub searches: usize,
    /// all-zero windows, skipped
    pub silent_windows: usize,
    pub acquisitions: usize,
    pub losses: usize,
    pub total: usize,
    pub good: usize,
    pub crc_fail: usize,
    pub sfn_err: usize,
    pub mib_err: usize,
    pub timing_err: usize,
    pub run: usize,
    pub longest_run: usize,
    pub snr_min: f32,
    pub snr_sum: f32,
    pub timing_max_abs: i64,
    pub timing_sum_abs: i64,
}

/// The cell as acquired.
#[derive(Clone, Debug)]
pub struct Acquired {
    pub pci: u16,
    pub n_id1: u16,
    pub n_id2: u16,
    pub k0: i32,
    pub sfn: u16,
    pub hrf: u8,
    pub i_ssb: usize,
    pub k_ssb_msb: u8,
    pub mib: Mib,
    /// stream position of the start of frame `sfn` (may be < 0)
    pub frame_start: i64,
    /// stream position of the PSS that was decoded
    pub pss_pos: u64,
}

enum State {
    Search,
    Probe { acq: Acquired },
    Track(Track),
}

struct Track {
    acq: Acquired,
    idx: Vec<usize>,
    period_hf: i64,
    /// next half frame to decode, counted from `acq.frame_start`
    hf: i64,
    misses: usize,
    replica: Vec<C32>,
}

pub struct CellSearch {
    cfg: Config,
    buf: Vec<C32>,
    /// stream position of buf[0]
    base: u64,
    state: State,
    rx: Option<SsbRx>,
    pub stats: Stats,
    /// key=value report lines, drained by the caller
    pub log: Vec<String>,
    /// the last acquisition, kept after a loss for the report
    pub acquired: Option<Acquired>,
    pub ssb_indices: Vec<usize>,
    pub ssb_period_ms: i64,
}

fn mib_static(m: &Mib) -> Mib {
    Mib { sfn_msb6: 0, ..m.clone() }
}

impl CellSearch {
    pub fn new(cfg: Config) -> Self {
        assert!(cfg.search_samples > FFT_SIZE + SSB_SPAN);
        CellSearch {
            cfg,
            buf: Vec::new(),
            base: 0,
            state: State::Search,
            rx: None,
            stats: Stats { snr_min: f32::MAX, ..Stats::default() },
            log: Vec::new(),
            acquired: None,
            ssb_indices: Vec::new(),
            ssb_period_ms: 0,
        }
    }

    /// Stream position just past the last sample pushed.
    pub fn pos(&self) -> u64 {
        self.base + self.buf.len() as u64
    }

    pub fn tracking(&self) -> bool {
        matches!(self.state, State::Track(_))
    }

    /// Samples held (for the report: the buffer must stay bounded).
    pub fn held(&self) -> usize {
        self.buf.len()
    }

    pub fn push(&mut self, block: &[C32]) {
        self.buf.extend_from_slice(block);
        loop {
            let state = std::mem::replace(&mut self.state, State::Search);
            let (next, progressed) = match state {
                State::Search => self.search(),
                State::Probe { acq } => self.probe(acq),
                State::Track(t) => self.track(t),
            };
            self.state = next;
            if !progressed {
                break;
            }
        }
    }

    /// Drop samples before stream position `p`.
    fn discard_before(&mut self, p: u64) {
        if p > self.base {
            let n = ((p - self.base) as usize).min(self.buf.len());
            self.buf.drain(..n);
            self.base += n as u64;
        }
    }

    fn search(&mut self) -> (State, bool) {
        let w = self.cfg.search_samples;
        if self.buf.len() < w {
            return (State::Search, false);
        }
        // silence (before the gNB sends) costs nothing to search
        let silent = self.buf[..w].iter().all(|v| v.re == 0.0 && v.im == 0.0);
        let peaks = if silent {
            self.stats.silent_windows += 1;
            Vec::new()
        } else {
            self.stats.searches += 1;
            let p = ssb::pss_search(&self.buf[..w], &self.cfg.k0s, self.cfg.threshold);
            self.log.push(format!("search at={} pss_peaks={}", self.base, p.len()));
            p
        };
        let mut found = None;
        for p in &peaks {
            if p.pos + SSB_SPAN > self.buf.len() {
                continue;
            }
            if let Some(a) = self.try_acquire(p) {
                found = Some(a);
                break;
            }
        }
        match found {
            Some(acq) => {
                self.stats.acquisitions += 1;
                self.log.push(format!(
                    "cell pci={} n_id1={} n_id2={} k0={} sfn={} hrf={} i_ssb={} k_ssb_msb={} pss_at={}",
                    acq.pci, acq.n_id1, acq.n_id2, acq.k0, acq.sfn, acq.hrf, acq.i_ssb, acq.k_ssb_msb, acq.pss_pos
                ));
                self.log.push(format!("mib {}", mib_line(&acq.mib)));
                self.log.push(format!(
                    "frame_start={} frame_offset={}",
                    acq.frame_start,
                    acq.frame_start.rem_euclid(FRAME as i64)
                ));
                self.acquired = Some(acq.clone());
                (State::Probe { acq }, true)
            }
            None => {
                // keep the tail so a PSS across the boundary is not lost
                let keep = FFT_SIZE + SSB_SPAN;
                self.discard_before(self.base + (w - keep) as u64);
                (State::Search, true)
            }
        }
    }

    fn try_acquire(&mut self, p: &PssPeak) -> Option<Acquired> {
        let rx = self.rx.get_or_insert_with(|| SsbRx::new(p.k0));
        rx.k0 = p.k0;
        let cell = rx.detect_cell(&self.buf, p.pos, p.n_id2)?;
        let r = rx.decode_pbch(&self.buf, p.pos, cell.pci)?;
        self.log.push(format!(
            "ssb at={} pci={} metric={:.3} sss_ratio={:.2} i_ssb_bar={} dmrs_corr={:.2} snr_db={:.1} crc={}",
            self.base + p.pos as u64,
            cell.pci,
            p.metric,
            cell.sss_ratio,
            r.i_ssb_bar,
            r.dmrs_corr,
            r.snr_db,
            if r.payload.is_some() { "ok" } else { "fail" }
        ));
        let pl: Payload = r.payload?;
        let mib = Mib::decode(&pl.mib).ok()?;
        let i_ssb = (r.i_ssb_bar % 4) as usize;
        if r.i_ssb_bar / 4 != pl.hrf {
            self.log.push(format!("warn dmrs_n_hf={} hrf={}", r.i_ssb_bar / 4, pl.hrf));
        }
        let pss_pos = self.base + p.pos as u64;
        let back = pl.hrf as usize * HALF_FRAME + pss_offset_in_half_frame(i_ssb);
        Some(Acquired {
            pci: cell.pci,
            n_id1: cell.n_id1,
            n_id2: cell.n_id2,
            k0: p.k0,
            sfn: pl.sfn,
            hrf: pl.hrf,
            i_ssb,
            k_ssb_msb: pl.k_ssb_msb,
            mib,
            frame_start: pss_pos as i64 - back as i64,
            pss_pos,
        })
    }

    /// Try all 4 candidates in half frames 0..8 of the acquired frame.
    fn probe(&mut self, acq: Acquired) -> (State, bool) {
        let last = acq.frame_start + 7 * HALF_FRAME as i64 + pss_offset_in_half_frame(3) as i64;
        if last + SSB_SPAN as i64 > self.pos() as i64 {
            return (State::Probe { acq }, false);
        }
        let rx = self.rx.as_mut().expect("acquired");
        let mut sent = Vec::new();
        for hf in 0..8i64 {
            for i in 0..4 {
                let p = acq.frame_start + hf * HALF_FRAME as i64 + pss_offset_in_half_frame(i) as i64;
                let Some(b) = (p - self.base as i64 >= 0).then_some((p - self.base as i64) as usize) else {
                    continue;
                };
                if rx.decode_pbch(&self.buf, b, acq.pci).is_some_and(|r| r.payload.is_some()) {
                    sent.push((hf, i));
                }
            }
        }
        let mut idx: Vec<usize> = sent.iter().map(|&(_, i)| i).collect();
        idx.sort();
        idx.dedup();
        let mut hfs: Vec<i64> = sent.iter().map(|&(h, _)| h).collect();
        hfs.dedup();
        let period_hf = hfs.windows(2).map(|w| w[1] - w[0]).min().unwrap_or(4).max(1);
        self.ssb_indices = idx.clone();
        self.ssb_period_ms = period_hf * 5;
        self.log.push(format!("ssb_indices={idx:?} ssb_period_ms={} probe_half_frames={hfs:?}", period_hf * 5));
        if idx.is_empty() {
            self.stats.losses += 1;
            self.log.push("lost reason=probe_found_nothing".into());
            return (State::Search, true);
        }
        let mut fft = Fft::new(FFT_SIZE).unwrap();
        let replica = pss_time(&mut fft, acq.n_id2, acq.k0);
        let hf = hfs[0];
        (State::Track(Track { acq, idx, period_hf, hf, misses: 0, replica }), true)
    }

    fn track(&mut self, mut t: Track) -> (State, bool) {
        let hf_start = t.acq.frame_start + t.hf * HALF_FRAME as i64;
        let last = hf_start + pss_offset_in_half_frame(*t.idx.last().unwrap()) as i64;
        if last + SSB_SPAN as i64 > self.pos() as i64 {
            return (State::Track(t), false); // not all here yet
        }
        let rx = self.rx.as_mut().expect("acquired");
        for &i in &t.idx {
            let p = hf_start + pss_offset_in_half_frame(i) as i64;
            let b = p - self.base as i64;
            if b < TIMING_SPAN as i64 {
                continue; // before the stream (or the kept buffer) began
            }
            let b = b as usize;
            let s = &mut self.stats;
            s.total += 1;
            let dt = pss_lag(&self.buf, b, &t.replica, TIMING_SPAN);
            s.timing_max_abs = s.timing_max_abs.max(dt.abs());
            s.timing_sum_abs += dt.abs();
            let ok = match rx.decode_pbch(&self.buf, b, t.acq.pci) {
                Some(r) => match &r.payload {
                    None => {
                        s.crc_fail += 1;
                        false
                    }
                    Some(pl) => {
                        // hf counts half frames from the start of frame acq.sfn
                        let want_sfn = (t.acq.sfn as i64 + t.hf.div_euclid(2)).rem_euclid(1024);
                        let want_hrf = t.hf.rem_euclid(2);
                        let sfn_ok = pl.sfn as i64 == want_sfn
                            && pl.hrf as i64 == want_hrf
                            && r.i_ssb_bar as usize == i + 4 * pl.hrf as usize;
                        let mib_ok = Mib::decode(&pl.mib)
                            .map(|m| mib_static(&m) == mib_static(&t.acq.mib) && m.sfn_msb6 as u16 == pl.sfn >> 4)
                            .unwrap_or(false);
                        let timing_ok = dt.abs() <= TIMING_TOL;
                        s.sfn_err += !sfn_ok as usize;
                        s.mib_err += !mib_ok as usize;
                        s.timing_err += !timing_ok as usize;
                        s.snr_min = s.snr_min.min(r.snr_db);
                        s.snr_sum += r.snr_db;
                        sfn_ok && mib_ok && timing_ok
                    }
                },
                None => {
                    s.crc_fail += 1;
                    false
                }
            };
            if ok {
                s.good += 1;
                s.run += 1;
                s.longest_run = s.longest_run.max(s.run);
                t.misses = 0;
            } else {
                s.run = 0;
                t.misses += 1;
            }
        }
        t.hf += t.period_hf;
        if t.misses >= LOST_AFTER {
            self.stats.losses += 1;
            self.log.push(format!("lost at={} misses={}", self.pos(), t.misses));
            return (State::Search, true);
        }
        // keep from the next expected SSB on
        let next = t.acq.frame_start + t.hf * HALF_FRAME as i64 + pss_offset_in_half_frame(t.idx[0]) as i64;
        self.discard_before((next - 2 * TIMING_SPAN as i64).max(0) as u64);
        (State::Track(t), true)
    }
}

pub fn mib_line(m: &Mib) -> String {
    format!(
        "scs_common={} ssb_subcarrier_offset={} dmrs_type_a_position={} coreset0={} search_space0={} cell_barred={} intra_freq_reselection={}",
        if m.scs30or120 { "scs30or120" } else { "scs15or60" },
        m.ssb_subcarrier_offset,
        m.dmrs_type_a_position,
        m.coreset0,
        m.search_space0,
        if m.cell_barred { "barred" } else { "notBarred" },
        if m.intra_freq_reselection_allowed { "allowed" } else { "notAllowed" },
    )
}

/// Time-domain PSS (one useful symbol) for the cell's N_ID2.
fn pss_time(fft: &mut Fft, n_id2: u16, k0: i32) -> Vec<C32> {
    let mut g = vec![C32::ZERO; FFT_SIZE];
    for (n, &d) in pss(n_id2).iter().enumerate() {
        g[bin(k0 + (SYNC_K + n) as i32)] = C32::new(d, 0.0);
    }
    fft.inverse(&mut g);
    g
}

/// Lag in -span..=span where the PSS correlation peaks, around buffer
/// index `b`. Direct correlation: 2 span + 1 lags of one symbol.
fn pss_lag(x: &[C32], b: usize, replica: &[C32], span: usize) -> i64 {
    let (mut best, mut arg) = (-1f32, 0i64);
    for d in 0..=2 * span {
        let s = b + d - span;
        let Some(w) = x.get(s..s + replica.len()) else { break };
        let mut acc = C32::ZERO;
        for (v, r) in w.iter().zip(replica) {
            acc += v.mul_conj(*r);
        }
        let m = acc.norm_sqr();
        if m > best {
            best = m;
            arg = d as i64 - span as i64;
        }
    }
    arg
}
