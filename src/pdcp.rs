// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! A PDCP entity for an SRB, TS 38.323 V15.8.0:
//! - Data PDU for SRBs (§6.2.2.1): R R R R, a 12-bit SN, the data, MAC-I
//!   (4 octets). With integrity off, MAC-I is all zero (§6.3.4).
//! - Transmit (§5.2.1): COUNT = TX_NEXT, SN = COUNT mod 4096; integrity
//!   over the header and the data (§5.9), then ciphering of the data and
//!   MAC-I (§5.8).
//! - Receive (§5.2.2.1): RCVD_HFN from RX_DELIV with the window of 2048;
//!   RCVD_COUNT = RCVD_HFN | RCVD_SN; decipher, then verify (§5.9: on a
//!   failure the PDU is dropped and the failure reported up); a COUNT
//!   below RX_DELIV is a duplicate and dropped. An SRB here delivers at
//!   once and sets RX_DELIV past the COUNT; no t-Reordering, as RLC AM
//!   below delivers SRB1's few SDUs in order in practice.
//! - Security inputs (33.501 Annex D, 38.323 §5.8, §5.9): KEY =
//!   KRRCint / KRRCenc, COUNT, BEARER = RB identity − 1, DIRECTION 0 up,
//!   1 down. Integrity and ciphering are switched on per direction by RRC
//!   (38.331 §5.3.4: integrity both ways and downlink ciphering at the
//!   SecurityModeCommand; uplink ciphering after the
//!   SecurityModeComplete).
//! - The SecurityModeCommand arrives before its keys exist, so the entity
//!   keeps the last received PDU (deciphered) and its COUNT;
//!   `verify_last` checks its MAC-I once RRC has derived KRRCint
//!   (38.331 §5.3.4.3).
//!
//! [`Drb`], the entity of an AM DRB, same clauses:
//! - Data PDU for DRBs (§6.2.2.2, §6.2.2.3, Figure 6.2.2.3-1): D/C = 1,
//!   R bits, a 12- or 18-bit SN (pdcp-SN-SizeUL / -DL), the data, and a
//!   MAC-I only when integrity protection is configured for the DRB
//!   (38.331 PDCP-Config integrityProtection).
//! - Security inputs: KUPenc / KUPint, BEARER = DRB identity − 1.
//! - Receive with reordering (§5.2.2.1, §5.2.2.2): RX_NEXT, RX_DELIV,
//!   RX_REORD and t-Reordering; SDUs go up in COUNT order. A PDCP control
//!   PDU (D/C = 0, a status report) is counted and dropped. No header
//!   compression; discardTimer is not run (the RLC below keeps every SDU).

use crate::sec::nxa2::{nea2, nia2, DOWNLINK, UPLINK};

pub const SN_MOD: u32 = 4096;
pub const WINDOW: u32 = 2048;

#[derive(Clone, Copy, Default)]
pub struct Keys {
    pub int: Option<[u8; 16]>,
    pub enc: Option<[u8; 16]>,
}

pub struct Srb {
    bearer: u8,
    tx_next: u32,
    rx_deliv: u32,
    pub tx: Keys,
    pub rx: Keys,
    pub integrity_failures: u64,
    pub duplicates: u64,
    last_rx: Option<(u32, Vec<u8>)>,
}

impl Default for Srb {
    /// SRB1's entity.
    fn default() -> Self {
        Self::new(1)
    }
}

impl Srb {
    /// The PDCP entity of SRB `rb_id` (1 or 2).
    pub fn new(rb_id: u8) -> Self {
        Srb {
            bearer: rb_id - 1,
            tx_next: 0,
            rx_deliv: 0,
            tx: Keys::default(),
            rx: Keys::default(),
            integrity_failures: 0,
            duplicates: 0,
            last_rx: None,
        }
    }

    /// A PDCP PDU for `sdu`.
    pub fn tx(&mut self, sdu: &[u8]) -> Vec<u8> {
        let count = self.tx_next;
        self.tx_next += 1;
        let sn = count % SN_MOD;
        let mut p = vec![(sn >> 8) as u8 & 0x0f, sn as u8];
        p.extend_from_slice(sdu);
        let mac = self.tx.int.map_or([0; 4], |k| nia2(&k, count, self.bearer, UPLINK, &p));
        p.extend_from_slice(&mac);
        if let Some(k) = self.tx.enc {
            nea2(&k, count, self.bearer, UPLINK, &mut p[2..]);
        }
        p
    }

    /// The COUNT a received SN stands for (§5.2.2.1).
    fn rcvd_count(&self, sn: u32) -> u32 {
        let hfn = self.rx_deliv / SN_MOD;
        let dsn = self.rx_deliv % SN_MOD;
        let h = if (sn as i64) < dsn as i64 - WINDOW as i64 {
            hfn + 1
        } else if sn >= dsn + WINDOW {
            hfn.wrapping_sub(1)
        } else {
            hfn
        };
        h.wrapping_mul(SN_MOD) | sn
    }

    /// A received PDCP PDU: the SDU, or why it was dropped.
    pub fn rx(&mut self, pdu: &[u8]) -> Result<Vec<u8>, String> {
        if pdu.len() < 6 {
            return Err(format!("PDCP SRB PDU of {} octets", pdu.len()));
        }
        let sn = (((pdu[0] & 0x0f) as u32) << 8) | pdu[1] as u32;
        let count = self.rcvd_count(sn);
        let mut p = pdu.to_vec();
        if let Some(k) = self.rx.enc {
            nea2(&k, count, self.bearer, DOWNLINK, &mut p[2..]);
        }
        let n = p.len() - 4;
        if let Some(k) = self.rx.int {
            let mac = nia2(&k, count, self.bearer, DOWNLINK, &p[..n]);
            if mac != p[n..] {
                self.integrity_failures += 1;
                return Err(format!("PDCP MAC-I failure count={count}"));
            }
        }
        if count < self.rx_deliv {
            self.duplicates += 1;
            return Err(format!("PDCP duplicate count={count}"));
        }
        self.rx_deliv = count + 1;
        let sdu = p[2..n].to_vec();
        self.last_rx = Some((count, p));
        Ok(sdu)
    }

    /// Whether the last delivered PDU's MAC-I is right under `kint`.
    pub fn verify_last(&self, kint: &[u8; 16]) -> bool {
        self.last_rx.as_ref().is_some_and(|(count, p)| {
            let n = p.len() - 4;
            nia2(kint, *count, self.bearer, DOWNLINK, &p[..n]) == p[n..]
        })
    }

    /// The COUNT the next uplink PDU takes.
    pub fn tx_next(&self) -> u32 {
        self.tx_next
    }

    /// The COUNT the next downlink PDU is expected at.
    pub fn rx_deliv(&self) -> u32 {
        self.rx_deliv
    }
}

/// The entity of an AM DRB.
pub struct Drb {
    bearer: u8,
    ul_bits: u8,
    dl_bits: u8,
    integrity: bool,
    /// t-Reordering in slots of 1 ms; None = infinity
    t_reordering: Option<u64>,
    tx_next: u32,
    rx_next: u32,
    rx_deliv: u32,
    rx_reord: u32,
    timer: Option<u64>,
    buf: std::collections::BTreeMap<u32, Vec<u8>>,
    pub tx: Keys,
    pub rx: Keys,
    pub integrity_failures: u64,
    pub discarded: u64,
    pub control_pdus: u64,
    pub reorder_expiries: u64,
}

impl Drb {
    pub fn new(drb_id: u8, ul_bits: u8, dl_bits: u8, integrity: bool, t_reordering: Option<u64>) -> Self {
        Drb {
            bearer: drb_id - 1,
            ul_bits,
            dl_bits,
            integrity,
            t_reordering,
            tx_next: 0,
            rx_next: 0,
            rx_deliv: 0,
            rx_reord: 0,
            timer: None,
            buf: Default::default(),
            tx: Keys::default(),
            rx: Keys::default(),
            integrity_failures: 0,
            discarded: 0,
            control_pdus: 0,
            reorder_expiries: 0,
        }
    }

    fn hdr(bits: u8, sn: u32) -> Vec<u8> {
        if bits == 12 {
            vec![0x80 | (sn >> 8) as u8 & 0x0f, sn as u8]
        } else {
            vec![0x80 | (sn >> 16) as u8 & 0x03, (sn >> 8) as u8, sn as u8]
        }
    }

    /// A PDCP Data PDU for `sdu`.
    pub fn tx(&mut self, sdu: &[u8]) -> Vec<u8> {
        let count = self.tx_next;
        self.tx_next = self.tx_next.wrapping_add(1);
        let mut p = Self::hdr(self.ul_bits, count % (1 << self.ul_bits));
        let h = p.len();
        p.extend_from_slice(sdu);
        if self.integrity {
            let mac = self.tx.int.map_or([0; 4], |k| nia2(&k, count, self.bearer, UPLINK, &p));
            p.extend_from_slice(&mac);
        }
        if let Some(k) = self.tx.enc {
            nea2(&k, count, self.bearer, UPLINK, &mut p[h..]);
        }
        p
    }

    /// §5.2.2.1: the COUNT of a received SN.
    fn rcvd_count(&self, sn: u32) -> u32 {
        let m = 1u32 << self.dl_bits;
        let w = m / 2;
        let (hfn, dsn) = (self.rx_deliv >> self.dl_bits, self.rx_deliv % m);
        let h = if (sn as i64) < dsn as i64 - w as i64 {
            hfn + 1
        } else if sn >= dsn + w {
            hfn.wrapping_sub(1)
        } else {
            hfn
        };
        (h << self.dl_bits) | sn
    }

    /// Deliver from RX_DELIV while consecutive.
    fn deliver_run(&mut self, out: &mut Vec<Vec<u8>>) {
        while let Some(sdu) = self.buf.remove(&self.rx_deliv) {
            out.push(sdu);
            self.rx_deliv += 1;
        }
    }

    /// §5.2.2.1 end: stop t-Reordering once RX_DELIV passes RX_REORD;
    /// start it while a gap is open. Infinity = never expires.
    fn restart_timer(&mut self, now: u64) {
        if self.timer.is_some() && self.rx_deliv >= self.rx_reord {
            self.timer = None;
        }
        if self.timer.is_none() && self.rx_deliv < self.rx_next {
            self.rx_reord = self.rx_next;
            self.timer = Some(self.t_reordering.map_or(u64::MAX, |t| now + t));
        }
    }

    /// A PDCP PDU from RLC at slot `now`: the SDUs it lets go up, in order.
    pub fn rx(&mut self, pdu: &[u8], now: u64) -> Result<Vec<Vec<u8>>, String> {
        let h = if self.dl_bits == 12 { 2 } else { 3 };
        let tail = if self.integrity { 4 } else { 0 };
        if pdu.first().is_some_and(|b| b & 0x80 == 0) {
            self.control_pdus += 1;
            return Ok(vec![]);
        }
        if pdu.len() < h + tail {
            return Err(format!("PDCP DRB PDU of {} octets", pdu.len()));
        }
        let sn = if h == 2 {
            (((pdu[0] & 0x0f) as u32) << 8) | pdu[1] as u32
        } else {
            (((pdu[0] & 0x03) as u32) << 16) | ((pdu[1] as u32) << 8) | pdu[2] as u32
        };
        let count = self.rcvd_count(sn);
        let mut p = pdu.to_vec();
        if let Some(k) = self.rx.enc {
            nea2(&k, count, self.bearer, DOWNLINK, &mut p[h..]);
        }
        let n = p.len() - tail;
        if let (true, Some(k)) = (self.integrity, self.rx.int) {
            if nia2(&k, count, self.bearer, DOWNLINK, &p[..n]) != p[n..] {
                self.integrity_failures += 1;
                return Err(format!("PDCP DRB MAC-I failure count={count}"));
            }
        }
        if count < self.rx_deliv || self.buf.contains_key(&count) {
            self.discarded += 1;
            return Ok(vec![]);
        }
        self.buf.insert(count, p[h..n].to_vec());
        if count >= self.rx_next {
            self.rx_next = count + 1;
        }
        let mut out = vec![];
        if count == self.rx_deliv {
            self.deliver_run(&mut out);
        }
        self.restart_timer(now);
        Ok(out)
    }

    /// §5.1.3: the bearer is released; the SDUs still waiting for a gap go
    /// up, in order.
    pub fn release(self) -> Vec<Vec<u8>> {
        self.buf.into_values().collect()
    }

    /// §5.2.2.2: t-Reordering at slot `now`; the SDUs it lets go up.
    pub fn tick(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut out = vec![];
        if self.timer.is_some_and(|t| now >= t) {
            self.timer = None;
            self.reorder_expiries += 1;
            let below: Vec<u32> = self.buf.range(..self.rx_reord).map(|(c, _)| *c).collect();
            for c in below {
                out.extend(self.buf.remove(&c));
            }
            self.rx_deliv = self.rx_deliv.max(self.rx_reord);
            self.deliver_run(&mut out);
            self.restart_timer(now);
        }
        out
    }

    pub fn tx_next(&self) -> u32 {
        self.tx_next
    }

    pub fn rx_deliv(&self) -> u32 {
        self.rx_deliv
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gNB's half of the same entity, for the tests.
    fn down(k: &Keys, bearer: u8, count: u32, sdu: &[u8]) -> Vec<u8> {
        let sn = count % SN_MOD;
        let mut p = vec![(sn >> 8) as u8 & 0x0f, sn as u8];
        p.extend_from_slice(sdu);
        let mac = k.int.map_or([0; 4], |key| nia2(&key, count, bearer, DOWNLINK, &p));
        p.extend_from_slice(&mac);
        if let Some(key) = k.enc {
            nea2(&key, count, bearer, DOWNLINK, &mut p[2..]);
        }
        p
    }

    #[test]
    fn plain_layout() {
        let mut s = Srb::new(1);
        assert_eq!(s.tx(&[9]), vec![0, 0, 9, 0, 0, 0, 0]);
        assert_eq!(s.tx(&[]), vec![0, 1, 0, 0, 0, 0]);
        assert_eq!(s.rx(&[0, 0, 5, 0, 0, 0, 0]).unwrap(), vec![5]);
        assert!(s.rx(&[0, 0, 5, 0, 0, 0, 0]).unwrap_err().contains("duplicate"));
    }

    #[test]
    fn integrity_and_ciphering() {
        let keys = Keys { int: Some([3; 16]), enc: Some([4; 16]) };
        let mut s = Srb::new(1);
        s.rx = keys;
        let p = down(&keys, 0, 0, b"hello");
        assert_ne!(&p[2..7], b"hello");
        assert_eq!(s.rx(&p).unwrap(), b"hello");
        let mut bad = down(&keys, 0, 1, b"x");
        bad[2] ^= 1;
        assert!(s.rx(&bad).unwrap_err().contains("MAC-I"));
        assert_eq!(s.integrity_failures, 1);
        // integrity only: the plain data with a MAC-I the gNB can check
        let mut s = Srb::new(1);
        s.tx = Keys { int: Some([3; 16]), enc: None };
        let p = s.tx(b"abc");
        assert_eq!(&p[2..5], b"abc");
        assert_eq!(p[5..], nia2(&[3; 16], 0, 0, UPLINK, &p[..5]));
    }

    #[test]
    fn verify_after_the_fact() {
        let k = Keys { int: Some([7; 16]), enc: None };
        let mut s = Srb::new(1);
        assert!(!s.verify_last(&[7; 16]), "nothing received yet");
        s.rx(&down(&Keys::default(), 0, 0, b"a")).unwrap();
        s.rx(&down(&k, 0, 1, b"smc")).unwrap();
        assert!(s.verify_last(&[7; 16]));
        assert!(!s.verify_last(&[8; 16]));
    }

    #[test]
    fn hfn_estimate() {
        let mut s = Srb::new(1);
        s.rx_deliv = 4095;
        assert_eq!(s.rcvd_count(4095), 4095);
        assert_eq!(s.rcvd_count(0), 4096, "the SN wrapped: HFN + 1");
        s.rx_deliv = 4097;
        assert_eq!(s.rcvd_count(4095), 4095, "late from the HFN before");
    }

    fn dl18(count: u32, sdu: &[u8]) -> Vec<u8> {
        let mut p = vec![0x80 | (count >> 16) as u8 & 3, (count >> 8) as u8, count as u8];
        p.extend_from_slice(sdu);
        p
    }

    #[test]
    fn drb18_layout_and_reordering() {
        let mut d = Drb::new(1, 18, 18, false, Some(220));
        assert_eq!(d.tx(&[0x45]), vec![0x80, 0, 0, 0x45], "D/C 1, SN 0, no MAC-I");
        d.tx_next = 0x2_0304;
        assert_eq!(d.tx(&[]), vec![0x82, 0x03, 0x04]);
        // COUNT 1 before 0: held, then both in order
        assert!(d.rx(&dl18(1, b"b"), 0).unwrap().is_empty());
        assert_eq!(d.rx(&dl18(0, b"a"), 1).unwrap(), vec![b"a".to_vec(), b"b".to_vec()]);
        assert!(d.rx(&dl18(1, b"b"), 2).unwrap().is_empty(), "duplicate");
        assert_eq!(d.discarded, 1);
        // COUNT 2 lost: 3 waits for t-Reordering
        assert!(d.rx(&dl18(3, b"d"), 10).unwrap().is_empty());
        assert!(d.tick(229).is_empty());
        assert_eq!(d.tick(230), vec![b"d".to_vec()]);
        assert_eq!(d.rx_deliv(), 4);
        assert!(d.rx(&dl18(2, b"c"), 231).unwrap().is_empty(), "too late");
        // a control PDU is dropped
        assert!(d.rx(&[0x00, 0, 0, 0], 232).unwrap().is_empty());
        assert_eq!(d.control_pdus, 1);
        // the SN wraps into the next HFN
        d.rx_deliv = (1 << 18) - 1;
        d.rx_next = d.rx_deliv;
        assert_eq!(d.rx(&dl18((1 << 18) - 1, b"y"), 300).unwrap(), vec![b"y".to_vec()]);
        assert_eq!(d.rx(&dl18(0, b"z"), 301).unwrap(), vec![b"z".to_vec()]);
        assert_eq!(d.rx_deliv(), (1 << 18) + 1);
    }

    #[test]
    fn drb_security() {
        let k = Keys { int: Some([1; 16]), enc: Some([2; 16]) };
        let mut d = Drb::new(2, 12, 12, true, None);
        d.tx = k;
        let p = d.tx(b"ip");
        let mut q = p.clone();
        nea2(&[2; 16], 0, 1, UPLINK, &mut q[2..]);
        assert_eq!(&q[2..4], b"ip");
        assert_eq!(q[4..], nia2(&[1; 16], 0, 1, UPLINK, &q[..4]));
    }
}
