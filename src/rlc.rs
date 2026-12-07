// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! An RLC AM entity, TS 38.322 V15.5.0, for SRB1, SRB2 and an AM DRB:
//! - SN of 12 or 18 bits (sn-FieldLength, 38.331); the AM modulus is
//!   2^bits and AM_Window_Size half of it (§7.1, §7.2).
//! - AMD PDU (§6.2.2.4, Figures 6.2.2.4-1..4): D/C = 1, P, SI (Table
//!   6.2.3.4-1: 00 whole SDU, 01 first segment, 10 last, 11 middle), the
//!   SN in the rest of the 2 (12-bit: 4 bits + 8) or 3 (18-bit: R R, 2
//!   bits + 16) header octets, and SO (16 bits, §6.2.3.5) when SI is 10
//!   or 11.
//! - STATUS PDU (§6.2.2.5, Figures 6.2.2.5-1/2): D/C = 0, CPT = 000,
//!   ACK_SN, E1, R to the octet; per NACK: NACK_SN, E1, E2, E3, R to the
//!   octet; SOstart and SOend (16 each) when E2; NACK range (8) when E3.
//!   ACK_SN is the SN of the next not
//!   received RLC SDU that is not reported missing (§6.2.3.10); an SOend
//!   of 0xFFFF means the end of the SDU (§6.2.3.16).
//! - Receive (§5.2.3.2): the window [RX_Next, RX_Next + 2048); PDUs out
//!   of it or duplicate bytes are dropped; SDUs are reassembled from
//!   their segments by SO and delivered as they complete, in any order
//!   (§5.2.3.2.3); RX_Next moves to the lowest SN not yet complete.
//!   t-Reassembly starts and stops by the rules of §5.2.3.2.3; at expiry
//!   (§5.2.3.2.4) RX_Highest_Status moves to the first SN at or above
//!   RX_Next_Status_Trigger not complete, and a STATUS report is triggered.
//! - Status reporting (§5.3.4): triggered by a PDU with the poll bit and
//!   by t-Reassembly expiry; while t-StatusProhibit runs (started when a
//!   STATUS PDU goes out) a triggered report waits for its expiry. The
//!   report covers [RX_Next, RX_Highest_Status) only, so a gap that HARQ
//!   may still repair is not reported before t-Reassembly expires; an SDU
//!   with no bytes yet is NACKed whole, a partly received one by its
//!   missing byte ranges only (SOstart, SOend), or the transmitter would
//!   send again the segments already here.
//! - Transmit (§5.2.3.1): SDUs get consecutive SNs; segments as the
//!   grant allows (§5.4.2.1). A STATUS PDU's ACK_SN acknowledges every
//!   SN below it not listed as missing (§5.3.3.3); a NACK puts the SDU,
//!   or the bytes SOstart..SOend, up for retransmission (§5.3.2), counted
//!   against maxRetxThreshold.
//! - Polling (§5.3.3.2): PDU_WITHOUT_POLL and BYTE_WITHOUT_POLL count new
//!   AMD PDUs and their data bytes; the poll bit is set when either
//!   reaches pollPDU / pollByte, when the PDU empties both the new and
//!   the retransmission buffers, when the transmit window stalls, and on
//!   the retransmission after t-PollRetransmit expires (§5.3.3.4), which
//!   puts the highest-SN unacknowledged SDU up again.
//! - [`Config::srb`] is the SRB default of 38.331 §9.2.1; a DRB's values
//!   come from its RLC-BearerConfig.
//!
//! Time is the slot count (1 ms per slot at 15 kHz); there is no wall clock.

use std::collections::{BTreeMap, HashMap, VecDeque};

/// SRB1 defaults, 38.331 §9.2.1, in slots of 1 ms
pub const T_POLL_RETRANSMIT: u64 = 45;
pub const T_REASSEMBLY: u64 = 35;
pub const MAX_RETX: u32 = 8;

/// One AM entity's RRC parameters; times in slots of 1 ms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// 12 or 18
    pub sn_bits: u8,
    pub t_poll_retransmit: u64,
    /// None = infinity
    pub poll_pdu: Option<u32>,
    pub poll_byte: Option<u64>,
    pub max_retx: u32,
    pub t_reassembly: u64,
    pub t_status_prohibit: u64,
}

impl Config {
    /// 38.331 §9.2.1, the SRB RLC configuration
    pub fn srb() -> Self {
        Config {
            sn_bits: 12,
            t_poll_retransmit: T_POLL_RETRANSMIT,
            poll_pdu: None,
            poll_byte: None,
            max_retx: MAX_RETX,
            t_reassembly: T_REASSEMBLY,
            t_status_prohibit: 0,
        }
    }
}

/// A small MSB-first bit writer for the STATUS PDU.
struct Bits(Vec<u8>, usize);

impl Bits {
    fn put(&mut self, v: u32, n: usize) {
        for i in (0..n).rev() {
            if self.1.is_multiple_of(8) {
                self.0.push(0);
            }
            let last = self.0.len() - 1;
            self.0[last] |= ((v >> i) as u8 & 1) << (7 - self.1 % 8);
            self.1 += 1;
        }
    }
    /// R bits to the octet
    fn align(&mut self) {
        self.1 = self.1.div_ceil(8) * 8;
    }
}

fn get_bits(p: &[u8], at: usize, n: usize) -> Option<u32> {
    if (at + n).div_ceil(8) > p.len() {
        return None;
    }
    Some((at..at + n).fold(0, |v, i| (v << 1) | ((p[i / 8] >> (7 - i % 8)) & 1) as u32))
}

/// A segment info value, Table 6.2.3.4-1.
fn si(first: bool, last: bool) -> u8 {
    match (first, last) {
        (true, true) => 0b00,
        (true, false) => 0b01,
        (false, true) => 0b10,
        (false, false) => 0b11,
    }
}

fn amd(bits: u8, poll: bool, sn: u32, so: usize, last: bool, data: &[u8]) -> Vec<u8> {
    let s = 0x80 | (u8::from(poll) << 6) | (si(so == 0, last) << 4);
    let mut p = if bits == 12 {
        vec![s | ((sn >> 8) as u8 & 0x0f), sn as u8]
    } else {
        vec![s | ((sn >> 16) as u8 & 0x03), (sn >> 8) as u8, sn as u8]
    };
    if so > 0 {
        p.extend_from_slice(&(so as u16).to_be_bytes());
    }
    p.extend_from_slice(data);
    p
}

/// One NACK of a STATUS PDU: an SN, a byte range, a run of SNs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nack {
    pub sn: u32,
    /// (SOstart, SOend) with 0xFFFF for "to the end"
    pub so: Option<(u16, u16)>,
    pub range: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub ack_sn: u32,
    pub nacks: Vec<Nack>,
}

impl Status {
    /// The STATUS PDU for SNs of `bits` bits.
    pub fn encode(&self, bits: u8) -> Vec<u8> {
        let n = bits as usize;
        let mut w = Bits(vec![], 0);
        w.put(0, 4); // D/C, CPT
        w.put(self.ack_sn, n);
        w.put(u32::from(!self.nacks.is_empty()), 1);
        w.align();
        for (i, k) in self.nacks.iter().enumerate() {
            w.put(k.sn, n);
            w.put(u32::from(i + 1 < self.nacks.len()), 1);
            w.put(u32::from(k.so.is_some()), 1);
            w.put(u32::from(k.range.is_some()), 1);
            w.align();
            if let Some((a, b)) = k.so {
                w.put(a as u32, 16);
                w.put(b as u32, 16);
            }
            if let Some(r) = k.range {
                w.put(r as u32, 8);
            }
        }
        w.0
    }

    pub fn decode(p: &[u8], bits: u8) -> Result<Status, String> {
        let n = bits as usize;
        if p.len() < 3 || p[0] & 0xf0 != 0 {
            return Err(format!("not a STATUS PDU: {p:02x?}"));
        }
        let short = || "STATUS PDU truncated".to_string();
        let ack_sn = get_bits(p, 4, n).ok_or_else(short)?;
        let mut more = get_bits(p, 4 + n, 1).ok_or_else(short)? == 1;
        let mut at = (4 + n + 1).div_ceil(8) * 8;
        let mut nacks = vec![];
        while more {
            let sn = get_bits(p, at, n).ok_or_else(short)?;
            let f = get_bits(p, at + n, 3).ok_or_else(short)?;
            more = f & 4 != 0;
            at = (at + n + 3).div_ceil(8) * 8;
            let so = if f & 2 != 0 {
                let a = get_bits(p, at, 16).ok_or_else(short)? as u16;
                let b = get_bits(p, at + 16, 16).ok_or_else(short)? as u16;
                at += 32;
                Some((a, b))
            } else {
                None
            };
            let range = if f & 1 != 0 {
                at += 8;
                Some(get_bits(p, at - 8, 8).ok_or_else(short)? as u8)
            } else {
                None
            };
            nacks.push(Nack { sn, so, range });
        }
        Ok(Status { ack_sn, nacks })
    }
}

/// The bytes of one SN received so far.
#[derive(Default)]
struct Partial {
    segs: BTreeMap<usize, Vec<u8>>,
    /// the SDU length, known once the last segment came
    len: Option<usize>,
}

impl Partial {
    fn complete(&self) -> Option<Vec<u8>> {
        let len = self.len?;
        let mut out = Vec::with_capacity(len);
        for (&so, d) in &self.segs {
            if so > out.len() {
                return None;
            }
            if so + d.len() > out.len() {
                out.extend_from_slice(&d[out.len() - so..]);
            }
        }
        (out.len() == len).then_some(out)
    }

    /// The missing byte ranges, SOstart..=SOend; an SOend of 0xFFFF is the
    /// open range after the last byte received while the length is unknown.
    fn holes(&self) -> Vec<(usize, usize)> {
        let mut h = vec![];
        let mut c = 0;
        for (&so, d) in &self.segs {
            if so > c {
                h.push((c, so - 1));
            }
            c = c.max(so + d.len());
        }
        match self.len {
            Some(len) if c < len => h.push((c, len - 1)),
            None => h.push((c, 0xFFFF)),
            _ => {}
        }
        h
    }

    /// A byte missing before the last byte received (§5.2.3.2.3).
    fn gap_before_last(&self) -> bool {
        self.holes().iter().any(|&(_, b)| b != 0xFFFF)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub rx_pdus: u64,
    pub rx_dropped: u64,
    pub rx_sdus: u64,
    pub status_rx: u64,
    pub status_tx: u64,
    pub tx_pdus: u64,
    pub tx_sdus: u64,
    pub retx_pdus: u64,
    pub acked: u64,
    pub poll_retx: u64,
}

pub struct Am {
    pub cfg: Config,
    /// the AM modulus and AM_Window_Size
    m: u32,
    window: u32,
    // receive
    rx_next: u32,
    rx_next_highest: u32,
    /// the highest SN a STATUS report may cover (§7.1)
    rx_highest_status: u32,
    rx_buf: HashMap<u32, Partial>,
    /// SNs complete but above RX_Next
    rx_done: HashMap<u32, ()>,
    t_reassembly: Option<u64>,
    reassembly_trigger: u32,
    status_due: bool,
    t_status_prohibit: Option<u64>,
    // transmit
    tx_next: u32,
    tx_next_ack: u32,
    new: VecDeque<Vec<u8>>,
    /// the SDU being segmented: SN, SDU, bytes sent
    cur: Option<(u32, Vec<u8>, usize)>,
    unacked: HashMap<u32, Vec<u8>>,
    retx: VecDeque<(u32, usize, usize)>,
    retx_count: HashMap<u32, u32>,
    poll_sn: Option<u32>,
    t_poll: Option<u64>,
    pdu_without_poll: u32,
    byte_without_poll: u64,
    pub failed: bool,
    pub counters: Counters,
    pub log: Vec<String>,
}

impl Default for Am {
    fn default() -> Self {
        Self::new()
    }
}

impl Am {
    /// An SRB's entity (38.331 §9.2.1).
    pub fn new() -> Self {
        Self::with(Config::srb())
    }

    pub fn with(cfg: Config) -> Self {
        let m = 1u32 << cfg.sn_bits;
        Am {
            cfg,
            m,
            window: m / 2,
            rx_next: 0,
            rx_next_highest: 0,
            rx_highest_status: 0,
            rx_buf: HashMap::new(),
            rx_done: HashMap::new(),
            t_reassembly: None,
            reassembly_trigger: 0,
            status_due: false,
            t_status_prohibit: None,
            tx_next: 0,
            tx_next_ack: 0,
            new: VecDeque::new(),
            cur: None,
            unacked: HashMap::new(),
            retx: VecDeque::new(),
            retx_count: HashMap::new(),
            poll_sn: None,
            t_poll: None,
            pdu_without_poll: 0,
            byte_without_poll: 0,
            failed: false,
            counters: Counters::default(),
            log: vec![],
        }
    }

    fn add(&self, sn: u32, n: u32) -> u32 {
        (sn + n) % self.m
    }

    /// `sn - base` modulo the AM modulus.
    fn rel(&self, sn: u32, base: u32) -> u32 {
        (sn + self.m - base) % self.m
    }

    /// The AMD PDU header length without SO.
    fn hdr(&self) -> usize {
        if self.cfg.sn_bits == 12 {
            2
        } else {
            3
        }
    }

    /// Queue an SDU for transmission.
    pub fn push(&mut self, sdu: Vec<u8>) {
        self.new.push_back(sdu);
    }

    fn status_ready(&self) -> bool {
        self.status_due && self.t_status_prohibit.is_none()
    }

    /// Bytes waiting (with their headers), for a buffer status report.
    pub fn buffered(&self) -> usize {
        let h = self.hdr();
        let status = if self.status_ready() { self.report(usize::MAX).encode(self.cfg.sn_bits).len() } else { 0 };
        let retx: usize = self.retx.iter().map(|&(_, a, b)| b - a + h + 2).sum();
        let new: usize = self.new.iter().map(|s| s.len() + h).sum();
        let cur = self.cur.as_ref().map_or(0, |(_, s, o)| s.len() - o + h + 2);
        status + retx + new + cur
    }

    pub fn pending(&self) -> bool {
        self.buffered() > 0
    }

    fn in_rx_window(&self, sn: u32) -> bool {
        self.rel(sn, self.rx_next) < self.window
    }

    /// The first SN at or above `sn` (in the window, from RX_Next) not complete.
    fn first_incomplete(&self, sn: u32) -> u32 {
        let mut x = if self.in_rx_window(sn) { sn } else { self.rx_next };
        while self.rx_done.contains_key(&x) {
            x = self.add(x, 1);
        }
        x
    }

    /// SN `sn` has a byte missing before the last byte received of it.
    fn gap_in(&self, sn: u32) -> bool {
        self.rx_buf.get(&sn).is_some_and(Partial::gap_before_last)
    }

    /// A received RLC PDU (data or control): the SDUs it completes.
    pub fn rx(&mut self, pdu: &[u8], now: u64) -> Vec<Vec<u8>> {
        self.counters.rx_pdus += 1;
        if pdu.is_empty() {
            return vec![];
        }
        if pdu[0] & 0x80 == 0 {
            match Status::decode(pdu, self.cfg.sn_bits) {
                Ok(s) => self.on_status(&s),
                Err(e) => self.log.push(format!("rlc {e}")),
            }
            return vec![];
        }
        let h = self.hdr();
        if pdu.len() < h {
            self.counters.rx_dropped += 1;
            return vec![];
        }
        let poll = pdu[0] & 0x40 != 0;
        let s = (pdu[0] >> 4) & 0x03;
        let sn = if h == 2 {
            (((pdu[0] & 0x0f) as u32) << 8) | pdu[1] as u32
        } else {
            (((pdu[0] & 0x03) as u32) << 16) | ((pdu[1] as u32) << 8) | pdu[2] as u32
        };
        let (so, data) = if s & 0b10 != 0 {
            match pdu.get(h..h + 2) {
                Some(b) => (u16::from_be_bytes([b[0], b[1]]) as usize, &pdu[h + 2..]),
                None => {
                    self.counters.rx_dropped += 1;
                    return vec![];
                }
            }
        } else {
            (0, &pdu[h..])
        };
        if poll {
            self.status_due = true;
        }
        if !self.in_rx_window(sn) || self.rx_done.contains_key(&sn) {
            self.counters.rx_dropped += 1;
            return vec![];
        }
        let last = s & 0b01 == 0; // 00 or 10
        let part = self.rx_buf.entry(sn).or_default();
        if last {
            part.len = Some(so + data.len());
        }
        part.segs
            .entry(so)
            .and_modify(|d| {
                if data.len() > d.len() {
                    *d = data.to_vec()
                }
            })
            .or_insert(data.to_vec());
        if self.rel(sn, self.rx_next) >= self.rel(self.rx_next_highest, self.rx_next) {
            self.rx_next_highest = self.add(sn, 1);
        }
        let mut out = vec![];
        if let Some(sdu) = self.rx_buf.get(&sn).and_then(Partial::complete) {
            self.rx_buf.remove(&sn);
            self.rx_done.insert(sn, ());
            self.counters.rx_sdus += 1;
            out.push(sdu);
            if sn == self.rx_highest_status {
                self.rx_highest_status = self.first_incomplete(self.add(sn, 1));
            }
            while self.rx_done.remove(&self.rx_next).is_some() {
                self.rx_next = self.add(self.rx_next, 1);
            }
        }
        self.reassembly_timer(now);
        out
    }

    /// Stop or start t-Reassembly after a PDU is placed (§5.2.3.2.3).
    fn reassembly_timer(&mut self, now: u64) {
        if self.t_reassembly.is_some() {
            let t = self.reassembly_trigger;
            let d = self.rel(t, self.rx_next);
            if d == 0
                || (d == 1 && !self.gap_in(self.rx_next))
                || (!self.in_rx_window(t) && t != self.add(self.rx_next, self.window))
            {
                self.t_reassembly = None;
            }
        }
        if self.t_reassembly.is_none() {
            let d = self.rel(self.rx_next_highest, self.rx_next);
            if d > 1 && d <= self.window || (d == 1 && self.gap_in(self.rx_next)) {
                self.t_reassembly = Some(now + self.cfg.t_reassembly);
                self.reassembly_trigger = self.rx_next_highest;
            }
        }
    }

    /// t-Reassembly expired (§5.2.3.2.4).
    fn reassembly_expired(&mut self, now: u64) {
        self.rx_highest_status = self.first_incomplete(self.reassembly_trigger);
        self.status_due = true;
        let d = self.rel(self.rx_next_highest, self.rx_highest_status);
        if d > 1 && d <= self.window || (d == 1 && self.gap_in(self.rx_highest_status)) {
            self.t_reassembly = Some(now + self.cfg.t_reassembly);
            self.reassembly_trigger = self.rx_next_highest;
        }
    }

    /// Run the timers.
    pub fn tick(&mut self, now: u64) {
        if self.t_status_prohibit.is_some_and(|t| now >= t) {
            self.t_status_prohibit = None;
        }
        if self.t_reassembly.is_some_and(|t| now >= t) {
            self.t_reassembly = None;
            self.reassembly_expired(now);
        }
        if self.t_poll.is_some_and(|t| now >= t) {
            self.t_poll = None;
            self.counters.poll_retx += 1;
            // §5.3.3.4: consider the highest-SN unacknowledged SDU for retransmission
            let top = (0..self.rel(self.tx_next, self.tx_next_ack))
                .rev()
                .map(|i| self.add(self.tx_next_ack, i))
                .find(|sn| self.unacked.contains_key(sn));
            if let Some(sn) = top {
                if !self.retx.iter().any(|r| r.0 == sn) {
                    self.queue_retx(sn, 0, usize::MAX);
                }
            }
            // a poll goes with the next PDU sent
            self.poll_sn = None;
        }
    }

    fn queue_retx(&mut self, sn: u32, a: usize, b: usize) {
        let Some(sdu) = self.unacked.get(&sn) else { return };
        let b = b.min(sdu.len());
        if a >= b {
            return;
        }
        let n = self.retx_count.entry(sn).or_insert(0);
        *n += 1;
        if *n > self.cfg.max_retx && !self.failed {
            self.failed = true;
            self.log.push(format!("rlc sn={sn} reached maxRetxThreshold"));
        }
        self.retx.push_back((sn, a, b));
    }

    fn on_status(&mut self, s: &Status) {
        self.counters.status_rx += 1;
        let span = self.rel(s.ack_sn, self.tx_next_ack);
        if span > self.rel(self.tx_next, self.tx_next_ack) {
            self.log.push(format!("rlc status ack_sn={} outside [{}, {}]", s.ack_sn, self.tx_next_ack, self.tx_next));
            return;
        }
        let mut nacked = vec![];
        for n in &s.nacks {
            for k in 0..n.range.unwrap_or(1).max(1) as u32 {
                let sn = self.add(n.sn, k);
                nacked.push(sn);
                let (a, b) = match (n.so, k) {
                    (Some((a, b)), 0) if n.range.is_none() => {
                        (a as usize, if b == 0xffff { usize::MAX } else { b as usize + 1 })
                    }
                    _ => (0, usize::MAX),
                };
                if !self.retx.iter().any(|r| r.0 == sn && r.1 <= a) {
                    self.queue_retx(sn, a, b);
                }
            }
        }
        for i in 0..span {
            let sn = self.add(self.tx_next_ack, i);
            if !nacked.contains(&sn) && self.unacked.remove(&sn).is_some() {
                self.retx_count.remove(&sn);
                self.retx.retain(|r| r.0 != sn);
                self.counters.acked += 1;
            }
        }
        let old_ack = self.tx_next_ack;
        while self.tx_next_ack != s.ack_sn && !self.unacked.contains_key(&self.tx_next_ack) {
            self.tx_next_ack = self.add(self.tx_next_ack, 1);
        }
        // §5.3.3.3: stop t-PollRetransmit once POLL_SN is acknowledged or NACKed
        if let Some(p) = self.poll_sn {
            if nacked.contains(&p) || self.rel(p, old_ack) < span {
                self.t_poll = None;
            }
        }
    }

    /// The STATUS PDU of §5.3.4, at most `max` bytes: NACKs for the SNs in
    /// [RX_Next, RX_Highest_Status) not complete, an SN's NACKs all or none;
    /// ACK_SN is the first SN not reported.
    fn report(&self, max: usize) -> Status {
        let nack = if self.cfg.sn_bits == 12 { 2 } else { 3 };
        let mut room = max.saturating_sub(3);
        let mut nacks = vec![];
        let mut ack_sn = self.rx_highest_status;
        for i in 0..self.rel(self.rx_highest_status, self.rx_next) {
            let sn = self.add(self.rx_next, i);
            if self.rx_done.contains_key(&sn) {
                continue;
            }
            let these: Vec<Nack> = match self.rx_buf.get(&sn) {
                Some(p) => p
                    .holes()
                    .into_iter()
                    .map(|(a, b)| Nack { sn, so: Some((a as u16, b as u16)), range: None })
                    .collect(),
                None => vec![Nack { sn, so: None, range: None }],
            };
            let size: usize = these.iter().map(|k| nack + if k.so.is_some() { 4 } else { 0 }).sum();
            if size > room {
                ack_sn = sn;
                break;
            }
            room -= size;
            nacks.extend(these);
        }
        Status { ack_sn, nacks }
    }

    fn status_pdu(&mut self, max: usize, now: u64) -> Vec<u8> {
        let s = self.report(max);
        self.status_due = false;
        if self.cfg.t_status_prohibit > 0 {
            self.t_status_prohibit = Some(now + self.cfg.t_status_prohibit);
        }
        self.counters.status_tx += 1;
        s.encode(self.cfg.sn_bits)
    }

    fn empty_after(&self) -> bool {
        self.retx.is_empty() && self.new.is_empty() && self.cur.is_none()
    }

    fn set_poll(&mut self, now: u64) -> bool {
        self.poll_sn = Some(self.add(self.tx_next, self.m - 1));
        self.t_poll = Some(now + self.cfg.t_poll_retransmit);
        self.pdu_without_poll = 0;
        self.byte_without_poll = 0;
        true
    }

    /// The next PDU that fits in `max` bytes, or None.
    pub fn pull(&mut self, max: usize, now: u64) -> Option<Vec<u8>> {
        if self.status_ready() && max >= 3 {
            return Some(self.status_pdu(max, now));
        }
        let h = self.hdr();
        let poll_forced = self.t_poll.is_none() && self.poll_sn.is_none() && !self.unacked.is_empty();
        if let Some((sn, a, b)) = self.retx.pop_front() {
            let sdu = self.unacked.get(&sn)?.clone();
            let hdr = if a == 0 { h } else { h + 2 };
            if max <= hdr {
                self.retx.push_front((sn, a, b));
                return None;
            }
            let end = b.min(a + max - hdr);
            if end < b {
                self.retx.push_front((sn, end, b));
            }
            let poll = (self.empty_after() || poll_forced) && self.set_poll(now);
            self.counters.retx_pdus += 1;
            return Some(amd(self.cfg.sn_bits, poll, sn, a, end == sdu.len(), &sdu[a..end]));
        }
        let mut stalled = false;
        if self.cur.is_none() {
            if self.rel(self.tx_next, self.tx_next_ack) >= self.window {
                return None;
            }
            let sdu = self.new.pop_front()?;
            let sn = self.tx_next;
            self.tx_next = self.add(sn, 1);
            stalled = self.rel(self.tx_next, self.tx_next_ack) >= self.window;
            self.unacked.insert(sn, sdu.clone());
            self.counters.tx_sdus += 1;
            self.cur = Some((sn, sdu, 0));
        }
        let (sn, sdu, off) = self.cur.take()?;
        let hdr = if off == 0 { h } else { h + 2 };
        if max <= hdr {
            self.cur = Some((sn, sdu, off));
            return None;
        }
        let end = sdu.len().min(off + max - hdr);
        let pdu_data = sdu[off..end].to_vec();
        let last = end == sdu.len();
        if !last {
            self.cur = Some((sn, sdu, end));
        }
        // §5.3.3.2: the counters, then the poll conditions
        self.pdu_without_poll += 1;
        self.byte_without_poll += pdu_data.len() as u64;
        let by_count = self.cfg.poll_pdu.is_some_and(|n| self.pdu_without_poll >= n)
            || self.cfg.poll_byte.is_some_and(|n| self.byte_without_poll >= n);
        let poll = (by_count || self.empty_after() || stalled) && self.set_poll(now);
        self.counters.tx_pdus += 1;
        Some(amd(self.cfg.sn_bits, poll, sn, off, last, &pdu_data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_round_trip() {
        let s = Status {
            ack_sn: 0x123,
            nacks: vec![
                Nack { sn: 0x0ab, so: None, range: None },
                Nack { sn: 0x0ad, so: Some((10, 0xffff)), range: None },
                Nack { sn: 0x100, so: None, range: Some(3) },
            ],
        };
        let e = s.encode(12);
        assert_eq!(&e[..3], &[0x01, 0x23, 0x80]);
        assert_eq!(&e[3..5], &[0x0a, 0xb8], "NACK_SN 0x0ab, E1 set");
        assert_eq!(Status::decode(&e, 12).unwrap(), s);
        assert_eq!(Status { ack_sn: 5, nacks: vec![] }.encode(12), vec![0, 5, 0]);
    }

    /// Two entities joined back to back, `drop` losing chosen PDUs.
    fn pump(a: &mut Am, b: &mut Am, max: usize, now: u64, drop: &mut dyn FnMut(&[u8]) -> bool) -> Vec<Vec<u8>> {
        let mut got = vec![];
        while let Some(p) = a.pull(max, now) {
            if !drop(&p) {
                got.extend(b.rx(&p, now));
            }
        }
        while let Some(p) = b.pull(max, now) {
            a.rx(&p, now);
        }
        got
    }

    #[test]
    fn whole_sdu_poll_status_ack() {
        let (mut ue, mut gnb) = (Am::new(), Am::new());
        ue.push(vec![1, 2, 3]);
        let p = ue.pull(100, 0).unwrap();
        assert_eq!(p, vec![0xc0, 0x00, 1, 2, 3], "SI 00, poll on the last PDU in the buffer");
        assert_eq!(gnb.rx(&p, 0), vec![vec![1, 2, 3]]);
        let st = gnb.pull(100, 0).unwrap();
        assert_eq!(st, vec![0x00, 0x01, 0x00], "ACK_SN 1");
        ue.rx(&st, 1);
        assert!(ue.unacked.is_empty() && ue.t_poll.is_none());
        assert!(!ue.pending() && !gnb.pending());
    }

    #[test]
    fn segmentation_and_reassembly() {
        let (mut ue, mut gnb) = (Am::new(), Am::new());
        let sdu: Vec<u8> = (0..50).collect();
        ue.push(sdu.clone());
        let p1 = ue.pull(20, 0).unwrap();
        assert_eq!(&p1[..2], &[0x90, 0x00], "SI 01, no poll");
        let p2 = ue.pull(20, 0).unwrap();
        assert_eq!(&p2[..4], &[0xb0, 0x00, 0x00, 18], "SI 11, SO 18");
        let p3 = ue.pull(100, 0).unwrap();
        assert_eq!(&p3[..4], &[0xe0, 0x00, 0x00, 34], "SI 10 with poll, SO 34");
        // out of order arrival
        assert!(gnb.rx(&p3, 0).is_empty());
        assert!(gnb.rx(&p1, 0).is_empty());
        assert_eq!(gnb.rx(&p2, 0), vec![sdu]);
    }

    #[test]
    fn loss_nack_retransmission() {
        let (mut ue, mut gnb) = (Am::new(), Am::new());
        for i in 0..4u8 {
            ue.push(vec![i; 10]);
        }
        // lose SN 1
        let got = pump(&mut ue, &mut gnb, 100, 0, &mut |p| p[1] == 1 && p[0] & 0x80 != 0);
        assert_eq!(got.len(), 3);
        // the poll on SN 3 made a STATUS with ACK_SN 1 (SN 1 may still come by
        // HARQ); at t-Reassembly expiry: ACK_SN 4, NACK 1, and the UE resends SN 1
        assert!(ue.retx.is_empty());
        gnb.tick(T_REASSEMBLY);
        pump(&mut ue, &mut gnb, 100, T_REASSEMBLY, &mut |_| false);
        assert_eq!(ue.retx.len(), 1);
        let got = pump(&mut ue, &mut gnb, 100, T_REASSEMBLY + 1, &mut |_| false);
        assert_eq!(got, vec![vec![1; 10]]);
        assert!(ue.unacked.is_empty(), "all acknowledged");
        assert_eq!(gnb.rx_next, 4);
    }

    #[test]
    fn poll_retransmit_on_lost_status() {
        let (mut ue, mut gnb) = (Am::new(), Am::new());
        ue.push(vec![7; 5]);
        let p = ue.pull(100, 0).unwrap();
        gnb.rx(&p, 0);
        let _lost_status = gnb.pull(100, 0).unwrap();
        ue.tick(T_POLL_RETRANSMIT - 1);
        assert!(!ue.pending());
        ue.tick(T_POLL_RETRANSMIT);
        let r = ue.pull(100, T_POLL_RETRANSMIT).unwrap();
        assert_eq!(r[0] & 0x40, 0x40, "retransmission carries a poll");
        assert!(gnb.rx(&r, T_POLL_RETRANSMIT).is_empty(), "duplicate dropped");
        let st = gnb.pull(100, T_POLL_RETRANSMIT).unwrap();
        ue.rx(&st, T_POLL_RETRANSMIT);
        assert!(ue.unacked.is_empty());
    }

    #[test]
    fn reassembly_timer_triggers_status() {
        let mut gnb = Am::new();
        // SN 0 lost, SN 1 arrives without poll
        gnb.rx(&amd(12, false, 1, 0, true, &[1]), 10);
        assert!(!gnb.status_due);
        gnb.tick(10 + T_REASSEMBLY);
        let st = Status::decode(&gnb.pull(100, 45).unwrap(), 12).unwrap();
        assert_eq!(st, Status { ack_sn: 2, nacks: vec![Nack { sn: 0, so: None, range: None }] });
    }

    #[test]
    fn poll_before_reassembly_expiry_reports_no_fresh_gap() {
        // §5.3.4: the report stops at RX_Highest_Status, which moves only at
        // t-Reassembly expiry, so a gap HARQ may still repair is not NACKed
        let mut ue = Am::new();
        ue.rx(&amd(12, false, 0, 0, true, &[0]), 10);
        ue.rx(&amd(12, true, 2, 0, true, &[2]), 11); // SN 1 late, poll
        let st = Status::decode(&ue.pull(100, 12).unwrap(), 12).unwrap();
        assert_eq!(st, Status { ack_sn: 1, nacks: vec![] });
        ue.rx(&amd(12, false, 1, 0, true, &[1]), 20); // HARQ brought it
        ue.tick(11 + T_REASSEMBLY);
        assert!(!ue.status_due, "nothing missing, timer stopped");
        assert_eq!(ue.rx_next, 3);
    }

    #[test]
    fn partly_received_sdu_nacked_by_byte_range() {
        // §5.3.4: a partly received SDU is NACKed by its missing bytes only
        let mut ue = Am::new();
        let sdu: Vec<u8> = (0..30).collect();
        ue.rx(&amd(12, false, 0, 0, false, &sdu[..10]), 10); // first segment
        ue.rx(&amd(12, false, 0, 20, true, &sdu[20..]), 11); // last; 10..20 lost
        ue.rx(&amd(12, false, 2, 0, false, &sdu[..10]), 12); // SN 1 lost, SN 2 head only
        ue.rx(&amd(12, false, 3, 0, true, &[3]), 13);
        // the timer started at 11 with SN 0's gap, RX_Next_Status_Trigger 1:
        // its expiry reports SN 0 only and restarts it for the rest
        ue.tick(11 + T_REASSEMBLY);
        let st = Status::decode(&ue.pull(100, 50).unwrap(), 12).unwrap();
        let n = |sn, so| Nack { sn, so, range: None };
        assert_eq!(st, Status { ack_sn: 1, nacks: vec![n(0, Some((10, 19)))] });
        ue.tick(11 + 2 * T_REASSEMBLY);
        let st = Status::decode(&ue.pull(100, 90).unwrap(), 12).unwrap();
        assert_eq!(st, Status { ack_sn: 4, nacks: vec![n(0, Some((10, 19))), n(1, None), n(2, Some((10, 0xffff)))] });
        // too small for SN 2's NACK: ACK_SN stops there
        ue.status_due = true;
        ue.t_status_prohibit = None;
        let st = Status::decode(&ue.pull(3 + 6 + 2, 100).unwrap(), 12).unwrap();
        assert_eq!(st, Status { ack_sn: 2, nacks: vec![n(0, Some((10, 19))), n(1, None)] });
        // the retransmitted bytes complete SN 0 and nothing is dropped
        let out = ue.rx(&amd(12, false, 0, 10, false, &sdu[10..20]), 110);
        assert_eq!(out, vec![sdu]);
        assert_eq!(ue.counters.rx_dropped, 0);
    }

    #[test]
    fn sn_wraps() {
        let (mut ue, mut gnb) = (Am::new(), Am::new());
        for i in 0..(4096 + 10) {
            ue.push(vec![i as u8]);
            let got = pump(&mut ue, &mut gnb, 100, i as u64, &mut |_| false);
            assert_eq!(got, vec![vec![i as u8]]);
        }
        assert_eq!(ue.tx_next, 10);
        assert!(ue.unacked.is_empty());
    }

    /// The test cell's DRB values (an RLC-BearerConfig of AM with 18-bit SNs).
    fn drb() -> Config {
        Config {
            sn_bits: 18,
            t_poll_retransmit: 100,
            poll_pdu: Some(16),
            poll_byte: None,
            max_retx: 32,
            t_reassembly: 20,
            t_status_prohibit: 10,
        }
    }

    #[test]
    fn sn18_layouts() {
        // Figure 6.2.2.4-2/4: D/C P SI R R SN(2) | SN | SN [| SO SO]
        assert_eq!(amd(18, true, 0x2_abcd, 0, true, &[9]), vec![0xc2, 0xab, 0xcd, 9]);
        assert_eq!(amd(18, false, 0x1_0000, 300, false, &[]), vec![0xb1, 0x00, 0x00, 0x01, 0x2c]);
        // Figure 6.2.2.5-2: D/C CPT ACK_SN(4) | ACK_SN(8) | ACK_SN(6) E1 R | NACK_SN(8) | (8) | (2) E1 E2 E3 R R R
        let st = Status {
            ack_sn: 0x3_ffff,
            nacks: vec![
                Nack { sn: 0x2_0001, so: Some((5, 0xffff)), range: None },
                Nack { sn: 7, so: None, range: Some(4) },
            ],
        };
        let e = st.encode(18);
        assert_eq!(&e[..3], &[0x0f, 0xff, 0xfe]);
        assert_eq!(&e[3..6], &[0x80, 0x00, 0x40 | 0x20 | 0x10]);
        assert_eq!(&e[6..10], &[0, 5, 0xff, 0xff]);
        assert_eq!(&e[10..14], &[0, 1, 0xc0 | 0x08, 4]);
        assert_eq!(Status::decode(&e, 18).unwrap(), st);
        assert_eq!(Status { ack_sn: 1, nacks: vec![] }.encode(18), vec![0, 0, 4]);
    }

    #[test]
    fn sn18_wraps_and_segments() {
        let (mut ue, mut gnb) = (Am::with(drb()), Am::with(drb()));
        let top = (1u32 << 18) - 3;
        (ue.tx_next, ue.tx_next_ack, gnb.rx_next, gnb.rx_next_highest, gnb.rx_highest_status) =
            (top, top, top, top, top);
        for i in 0..8u32 {
            let sdu: Vec<u8> = (0..40).map(|k| (k + i) as u8).collect();
            ue.push(sdu.clone());
            let mut got = vec![];
            for t in 0..20 {
                got.extend(pump(&mut ue, &mut gnb, 17, (400 * i + 20 * t) as u64, &mut |_| false));
                ue.tick((400 * i + 20 * t) as u64);
                gnb.tick((400 * i + 20 * t) as u64);
            }
            assert_eq!(got, vec![sdu], "sdu {i}");
        }
        assert_eq!(ue.tx_next, 5);
        assert!(ue.unacked.is_empty());
        assert_eq!(gnb.rx_next, 5);
    }

    #[test]
    fn poll_pdu_and_status_prohibit() {
        let mut ue = Am::with(drb());
        for i in 0..20u8 {
            ue.push(vec![i; 4]);
        }
        let polls: Vec<bool> = (0..20).map(|_| ue.pull(100, 0).unwrap()[0] & 0x40 != 0).collect();
        let at: Vec<usize> = polls.iter().enumerate().filter(|p| *p.1).map(|p| p.0).collect();
        assert_eq!(at, vec![15, 19], "pollPDU 16, then the empty buffer");
        let mut gnb = Am::with(drb());
        gnb.rx(&amd(18, true, 0, 0, true, &[1]), 0);
        assert!(gnb.pull(100, 0).is_some(), "the first STATUS goes");
        gnb.rx(&amd(18, true, 1, 0, true, &[2]), 1);
        assert!(gnb.pull(100, 1).is_none(), "t-StatusProhibit holds the next");
        gnb.tick(10);
        let st = Status::decode(&gnb.pull(100, 10).unwrap(), 18).unwrap();
        assert_eq!(st.ack_sn, 2);
    }
}
