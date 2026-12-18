// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
// rue-sniff: passive sniffer, no TX. Acquire the cell and SIB1 (as
// rue-sib1), then blind-decode every candidate of CORESET#0 in every
// slot and read the RNTI out of the CRC. Follow another UE's random
// access: the RAR on its RA-RNTI, then DCI 1_0 / 0_0 on the TC-RNTI the
// RAR assigns (which becomes the C-RNTI): contention resolution, RRCSetup
// and what follows in the common search spaces, CORESET#0 and the
// CORESET the RRCSetup adds; its PDSCHs skip the CSI-RS the RRCSetup
// configures.
// With --prach N: also send N random access preambles (format 0, 38.211
// §6.3.3) at the cell's RACH occasions through the UL, and decode the
// RAR the gNB answers each with: its RA-RNTI, our RAPID, and the TA.
// With --attach: go on from our RAR to the RRCSetupComplete (rue::attach).
// Prints key=value lines; exit 0 when the gate holds.

use rue::attach::{self, Attach, Common, NoUl, Pdsch};
use rue::cli::Args;
use rue::front::{self, Recv};
use rue::iq::SAMPLES_PER_SLOT;
use rue::mac::harq::{DlProc, Path, Rx};
use rue::mac::{self, DlSub};
use rue::nas::{Identity, Mm, State};
use rue::phy::cplx::C32;
use rue::phy::csirs::{CsiAvg, CsiRs, ReSkip};
use rue::phy::dci::{self, Dci00, Dci10C, Dci10Ra};
use rue::phy::ofdm::{modulate_slot, Demod};
use rue::phy::pdcch::search::Search;
use rue::phy::pdcch::{self, CoresetGrid, Dci10Si, SI_RNTI, TYPE0_AL};
use rue::phy::pdsch::{self, CssArgs, CssRx, RxStats};
use rue::phy::prach;
use rue::phy::slots::Slot;
use rue::phy::ssb;
use rue::ra::{Pick, Ra};
use rue::rf::{serve_ul, Burst, StreamClock};
use rue::rlm::Rlm;
use rue::rrc::cell_group;
use rue::rrc::cell_group::RrcSearchSpace;
use rue::rrc::conn::Conn;
use rue::rrc::sib1::{cell_from_sib1, Cell};
use rue::session::Session;
use rue::{signal, zmq};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const USAGE: &str = "\
usage: rue-sniff (--in DIR | --dl ADDR [--ul-bind ADDR] [--ul-lead N] [--timeout-ms MS])
                 [--ms MS] [--give-up-ms MS] [--min-corr X] [--dump] [--events PATH] [--dl-arfcn N] [--ssb-arfcn N]
                 [--pdcch-list N] [--pdcch-gate X]
                 [--prach N [--prach-index P] [--prach-rms X] [--prach-gap-ms MS] [--prach-start-ms MS]
                  [--ta-offset-samples S] [--ta-max T]]
                 [--attach [--ul-amp X] [--ul-f0-hz F|sib1] [--random-id N] [--seed N] [--msin D]
                  [--follow-others]
                  [--k HEX (--opc HEX | --op HEX) [--dnn NAME [--sst N]
                  [--ping N [--ping-every-ms MS] [--ping-dst A.B.C.D]]
                  [--tun NAME [--tun-mtu M] [--tun-route CIDR]...]]]
                  [--recover [--rlm-qout-db Q] [--rlm-qin-db Q]]] [--prach-ramp-max-db DB]

  --in DIR        a rue-capture directory (manifest.txt + iq.cf32)
  --dl ADDR       live: the broker's DL bind for this UE slot
  --ul-bind ADDR  live: bind a REP and answer the UL with zeros
  --ms MS         stop after this much stream once the cell is acquired
                  (default: the whole capture; live 10000)
  --give-up-ms MS stop when no cell after this much stream (default 5000)
  --min-corr X    PDCCH DM-RS correlation a new RA-RNTI hit needs (default 0.5)
  --pdcch-list N  list decodes per slot of PDCCH candidates SC did not
                  decode (default 2)
  --pdcch-gate X  skip the polar decode of PDCCH candidates whose DM-RS
                  correlation is below X (default: off, decode them all)
  --k, --opc, --op  with --attach: the USIM's K, and OPc or OP (32 hex
                  digits each);
                  the UE then answers the AMF over SRB1 (authentication,
                  NAS security mode, registration)
  --dnn NAME      with --k: once registered, ask for an IPv4 PDU session
                  to this DNN, slice SST N (default 1)
  --ping N        once the PDU session and its DRB are up, send N ICMP
                  echo requests (56 octets of data) to --ping-dst (default
                  10.45.1.1) every MS of stream (default 100), in-process
                  (no TUN), and count the replies; the RTT is in slots (ms)
  --tun NAME      with --dnn: open TUN device NAME (needs CAP_NET_ADMIN and
                  /dev/net/tun); once the PDU session is up, give it the
                  session's address /32, MTU M (default 1400) and each
                  --tun-route, set it up, and carry its IPv4 packets over
                  the DRB both ways. With --ping too, the in-process echo
                  replies stay in-process and everything else goes to NAME.
                  After a --recover attach at the same address the address
                  is not set again (a host behind the UE may hold it)
  --recover       with --attach: when the connection is gone, go back to idle
                  and connect again (not RRC re-establishment). A UE that holds
                  a 5G-GUTI and a NAS security context comes back with its
                  5G-S-TMSI and a protected mobility registration update that
                  keeps its PDU session (no new authentication unless the
                  network asks); otherwise, or after a reject, a new random
                  identity, initial registration and new PDU session. On
                  RRCRelease, RLC max retransmissions, contention lost, T300
                  expiry (SIB1), or T310 expiry. T310 runs on radio link
                  monitoring of the CSI-RS SNR: out-of-sync below --rlm-qout-db (default
                  -8), in-sync above --rlm-qin-db (default -6), with
                  SIB1's T310, N310 and N311. The random access goes on
                  until a RAR comes (TS 38.321 §5.1.4): no limit of N
                  preambles, each one after the last one's RAR window and
                  its backoff; preambleTransMax failures are logged as
                  ra_problem. --ra-retry-ms is still taken and ignored
  --recover-fresh with --recover: always the initial registration
  --seed N        with --attach: the UE's random choices (the RRCSetupRequest
                  identity unless --random-id, the preambles, the backoff)
                  come from the MSIN and N (default 0), so a run with the
                  same seed repeats them
  --follow-others with --attach: also decode the UEs that other RARs name
                  (default: only this UE's own TC-RNTI and C-RNTI)
  --events PATH   write the run's events to PATH: `ev slot=S kind=K ...` (the
                  random access, attach, RRC and NAS steps, TUN up, in stream
                  slots) and every 1000 slots `clock slot=S samples=N
                  wall_ns=W`, the stream position against the wall clock
  --dump          print every field of the RRCSetup and its CellGroupConfig
  --prach N       live, with --ul-bind: send N preambles, one per occasion at
                  least --prach-gap-ms apart (default 600; with --attach 0:
                  one attempt at a time, the next after the last one failed
                  and its backoff, §5.1.4, §5.1.5), preamble index P:
                  a number, random (one of SIB1's contention-based preambles
                  each time, TS 38.321 §5.1.2) or P+random (P first, then
                  random); default random with --attach, else 41. A RAR's
                  Backoff Indicator holds the next preamble back after an
                  unanswered one (§5.1.4). RMS X of full scale (default 0.05), each
                  started S samples early (N_TA,offset; default sib1: from
                  SIB1's n-TimingAdvanceOffset),
                  the first one --prach-start-ms (default 0) after the cell is found
  --prach-ramp-max-db DB
                  with --attach: each failed attempt ramps the next preamble
                  by SIB1's powerRampingStep (TS 38.321 §5.1.3), up to DB over
                  --prach-rms (default 0: no ramping), our stand-in for P_CMAX
  --ta-max T      the largest RAR TA the gate takes (default 3)
  --attach        live, with --ul-bind: random access then RRC setup:
                  preambles as --prach (default 3, stopping at our RAR), Msg3
                  (RRCSetupRequest), HARQ-ACK on PUCCH format 1, SR, and the
                  RRCSetupComplete with a RegistrationRequest for MSIN D
                  (default 0000000042) in PLMN 001/01 on the PUSCH. UL REs at
                  amplitude X (default 0.3), the §5.4 phase of F (default the
                  UL carrier centre from SIB1, 0 = none), --ul-lead default
                  one slot

Lines: dci (every DCI found, by RNTI), rar, pdu (every DL-SCH transport
block, hex), mac (its subPDUs), rrc, timing.
The gate: a RAR decodes, a DL-SCH PDU on its TC-RNTI carries the
contention resolution identity, an RRCSetup decodes with its
CellGroupConfig, and no PDSCH on a known RNTI fails its CRC.
With --prach the gate is instead: all N preambles sent, none late, each
answered within ra-ResponseWindow by a RAR with our RAPID and TA <= T,
and no MAC parse errors.
With --attach: Msg3 sent, our contention resolution identity back, the
RRCSetup in, the RRCSetupComplete sent, nothing late, no attach errors
(the gNB log has to show the rest).";

const SRATE: u64 = rue::iq::BASE_SRATE;
/// CSI-RS occasions the CQI's channel measurement averages (TS 38.214
/// §5.2.2.1 allows it without timeRestrictionForChannelMeasurements): at
/// the test cell's 20-slot period, 80 ms. One 52-RE occasion spreads ~±1.7 dB.
const CSI_AVG_OCCASIONS: usize = 4;
/// List decodes per slot at most (each about 0.2 ms, see pdcch::LIST).
const LIST_PER_SLOT: usize = 2;
/// RA-RNTI = 1 + s_id + 14 t_id + 14·80 f_id + 14·80·8 ul_carrier_id
/// (TS 38.321 §5.1.3): the largest value.
const RA_RNTI_MAX: u16 = 1 + 13 + 14 * 79 + 14 * 80 * 7 + 14 * 80 * 8;

thread_local! {
    /// The slot's lines: written out in one go per slot (`out_flush`), not
    /// one write per line.
    static OUT: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// `println!` into the slot's buffer.
macro_rules! say {
    ($($t:tt)*) => {
        OUT.with_borrow_mut(|b| {
            let _ = std::fmt::Write::write_fmt(b, format_args!($($t)*));
            b.push('\n');
        })
    };
}

thread_local! {
    /// --events: the file and the slot's event lines, written with OUT.
    static EV: std::cell::RefCell<Option<(std::fs::File, String)>> = const { std::cell::RefCell::new(None) };
}

/// One event of the --events file: `ev slot=S kind=K[ detail]`, S the
/// stream slot (virtual time). The lines record what happened when in
/// stream time, so a run paced at k < 1 can be compared with one at k = 1.
macro_rules! ev {
    ($slot:expr, $kind:expr) => {
        EV.with_borrow_mut(|e| {
            if let Some((_, b)) = e {
                let _ = std::fmt::Write::write_fmt(b, format_args!("ev slot={} kind={}\n", $slot, $kind));
            }
        })
    };
    ($slot:expr, $kind:expr, $($t:tt)+) => {
        EV.with_borrow_mut(|e| {
            if let Some((_, b)) = e {
                let _ = std::fmt::Write::write_fmt(b, format_args!("ev slot={} kind={} ", $slot, $kind));
                let _ = std::fmt::Write::write_fmt(b, format_args!($($t)+));
                b.push('\n');
            }
        })
    };
}

fn ev_on() -> bool {
    EV.with_borrow(|e| e.is_some())
}

/// An event from a log line `w1 w2 [w3 ...]`: kind `w1_w2`, the slot from a
/// `slot=N` word when `slot` is None, the detail the first other `k=v` word.
fn ev_line(slot: Option<u32>, l: &str) {
    if !ev_on() {
        return;
    }
    let mut w = l.split(' ');
    let (Some(a), Some(b)) = (w.next(), w.next()) else { return };
    let mut at = slot;
    let mut detail = None;
    for t in w {
        match t.strip_prefix("slot=") {
            Some(v) if at.is_none() => at = v.parse().ok(),
            Some(_) => {}
            None if detail.is_none() && t.contains('=') => detail = Some(t),
            None => {}
        }
    }
    let Some(at) = at else { return };
    match detail {
        Some(d) => ev!(at, format_args!("{a}_{b}"), "{d}"),
        None => ev!(at, format_args!("{a}_{b}")),
    }
}

/// Write the buffered lines to stdout (and the events to their file).
fn out_flush() {
    OUT.with_borrow_mut(|b| {
        if !b.is_empty() {
            let mut o = io::stdout().lock();
            let _ = o.write_all(b.as_bytes());
            let _ = o.flush();
            b.clear();
        }
    });
    EV.with_borrow_mut(|e| {
        if let Some((f, b)) = e {
            if !b.is_empty() {
                let _ = f.write_all(b.as_bytes());
                b.clear();
            }
        }
    });
}

fn main() -> ExitCode {
    let r = run();
    out_flush();
    match r {
        Ok(code) => code,
        Err(e) => {
            eprintln!("rue-sniff: {e}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// The HARQ path of a PDSCH, for its log line.
fn path_name(p: Path) -> &'static str {
    match p {
        Path::Toggled => "new",
        Path::Combined => "combined",
        Path::Alias => "alias",
        Path::Duplicate => "dup",
    }
}

/// A PDSCH scheduled by DCI 1_0 in a CSS (`pdsch::css_receive`), decoded
/// alone or through its HARQ process. Returns the TB bytes, the receive
/// stats, the TBS and the HARQ path.
fn css_pdsch(
    demod: &mut Demod,
    x: &[C32],
    a: &CssArgs,
    harq: Option<(&mut DlProc, u8)>,
    prof: &mut Prof,
) -> Result<(Vec<u8>, RxStats, usize, Option<Path>), String> {
    let t = Instant::now();
    let rx = pdsch::css_receive(demod, x, a);
    prof.demod += t.elapsed();
    let CssRx { llr, st, dl: d, rb_start, n_rb } = rx?;
    let tbs = d.tbs;
    let t = Instant::now();
    // a duplicate (TS 38.321 §5.3.2.2) comes back as no bytes and Path::Duplicate
    let (bits, n, path) = match harq {
        Some((h, ndi)) => {
            let (rx, path) = h.receive(ndi, &d, &llr, rue::phy::pdsch::max_iter());
            let bits = match rx {
                Rx::New(b) => Some(b),
                Rx::Dup => Some(vec![]),
                Rx::Fail => None,
            };
            (bits, h.n(), Some(path))
        }
        None => (d.decode(&llr, rue::phy::pdsch::max_iter()), 1, None),
    };
    prof.ldpc += t.elapsed();
    let bits = bits.ok_or(format!(
        "crc corr={:.2} snr_db={:.1} tbs={tbs} rb={rb_start}+{n_rb} harq_tx={n} path={}",
        st.dmrs_corr,
        st.snr_db,
        path.map_or("none", path_name)
    ))?;

    Ok((pdsch::to_bytes(&bits), st, tbs, path))
}

/// Where the slot loop's wall time goes, per stage: a `prof` line once per
/// 1000 slots (one second of stream). `rx` is the wait for samples; the
/// rest is work. `pdcch` is the candidate loop less the PDSCH stages in it.
#[derive(Default)]
struct Prof {
    rx: Duration,
    search: Duration,
    l2: Duration,
    cands: Duration,
    demod: Duration,
    ldpc: Duration,
    mac: Duration,
    /// parts of l2: the UL (attach tick and flush, PRACH), SRB1, pinger and
    /// TUN, CSI-RS measurement
    ul: Duration,
    dcch: Duration,
    tun: Duration,
    csi: Duration,
    slots: u32,
}

impl Prof {
    fn take(&mut self) -> String {
        let us = |d: Duration| d.as_micros();
        let pdcch = self.cands.saturating_sub(self.demod + self.ldpc + self.mac);
        let l = format!(
            "prof slots={} rx_us={} search_us={} l2_us={} pdcch_us={} demod_us={} ldpc_us={} mac_us={} ul_us={} dcch_us={} tun_us={} csi_us={}",
            self.slots,
            us(self.rx),
            us(self.search),
            us(self.l2),
            us(pdcch),
            us(self.demod),
            us(self.ldpc),
            us(self.mac),
            us(self.ul),
            us(self.dcch),
            us(self.tun),
            us(self.csi)
        );
        *self = Prof::default();
        l
    }
}

/// Lower-case hex, two digits per octet. A `format!` per octet cost
/// ~70 us per slot on the `pdu` lines at full DL rate.
fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * b.len());
    for &x in b {
        s.push(D[usize::from(x >> 4)] as char);
        s.push(D[usize::from(x & 15)] as char);
    }
    s
}

/// This thread's CPU time and run-queue wait, ns, from the scheduler's
/// account (no wall clock): for the slow-slot line only.
fn sched_ns() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    let mut f = s.split_whitespace().map(|v| v.parse().unwrap_or(0));
    (f.next().unwrap_or(0), f.next().unwrap_or(0))
}

/// Whether the attach has a C-RNTI: the lag that matters for the UL.
fn x_attached(a: &Option<Attach>) -> bool {
    a.as_ref().is_some_and(|x| x.rnti.is_some())
}

/// Absolute slot count (μ = 0, 10 slots per frame) from SFN and slot, with
/// SFN wraps counted by the caller.
fn abs_slot(wraps: u32, sfn: u16, n: usize) -> u32 {
    (wraps * 1024 + sfn as u32) * 10 + n as u32
}

/// Slots from the deciding slot to the occasion: the UL lead is 4 slots,
/// the rest is margin for a slow slot loop.
const PRACH_AHEAD: u32 = 20;

/// One preamble sent: its occasion (absolute slot), RA-RNTI, index, the
/// RAR's TA, and whether its window ran out unanswered.
struct Sent {
    slot: u32,
    ra_rnti: u16,
    preamble: u8,
    ta: Option<u16>,
    failed: bool,
}

impl Sent {
    /// Still waiting for its RAR at slot `now`, on `ra_rnti` (TS 38.321
    /// §5.1.4: the PDCCH on the RA-RNTI is monitored while
    /// ra-ResponseWindow runs; 2 slots of slack, as for its expiry).
    fn awaits(&self, now: u32, ra_rnti: u16, ra_window: u32) -> bool {
        self.ra_rnti == ra_rnti
            && self.ta.is_none()
            && !self.failed
            && now > self.slot
            && now - self.slot <= ra_window + 2
    }
}

/// The format 0 waveform of preamble `index` for the cell, at 11.52 Msps.
fn prach_setup(c: &Cell, index: u8, rms: f32) -> Result<Vec<C32>, String> {
    let r = c.rach.as_ref().map_err(|e| e.clone())?;
    let (n_u, n_cp) = prach::format0(SRATE).ok_or("format 0 lengths at this rate")?;
    let (u, c_v) = r.sequence(index)?;
    r.occasion(0, 0)?; // the format check
    let y = prach::freq(u, c_v);
    let first = r.first_bin(0);
    let n_cs = r.n_cs()?;
    say!(
        "prach_cfg config={} root={} ncs={} msg1_fs={} preamble={index} u={u} c_v={c_v} k1={} first_bin={first} n_u={n_u} n_cp={n_cp} rms={rms} ra_window={} conres_timer={}",
        r.config_index,
        r.root,
        n_cs,
        r.msg1_frequency_start,
        r.k1(0),
        c.ra_window,
        c.ra_conres_timer
    );
    Ok(prach::waveform(&y, first, n_u, n_cp, rms))
}

/// Slots ahead the PUCCH of a slot (SR, CSI, HARQ-ACK) is decided and put
/// on the UL. 4 = the test cell's k1: the flush at the end of a PDSCH's own slot
/// already sends its HARQ-ACK. The loop runs about one slot behind the
/// received stream and the UL lead is one slot, so 4 leaves two slots for
/// a slow slot; 3 left one, which the RRCSetup's slot could overrun.
///
/// The flush at the start of a slot, before its PDSCH is decoded, takes
/// only up to `now + SR_AHEAD - 1`: slot `now + SR_AHEAD` may still get
/// that PDSCH's HARQ-ACK, and taking it early sent a CSI or SR alone, then
/// dropped the HARQ-ACK (the gNB, expecting HARQ-ACK + CSI, counts an
/// undecoded CSI). A slot that skips the end flush (no PDCCH candidates)
/// has its `now + SR_AHEAD` taken by the next slot's start flush, at the
/// same point in time.
const SR_AHEAD: u32 = 4;

/// The UL side of the attach: the server the gNB reads the UL from, where a
/// slot lands on the stream, and what was sent.
struct UlTx {
    serve: Option<rue::rf::UlZeros>,
    clock: Arc<StreamClock>,
    /// samples the UL runs ahead of the DL
    lead: u64,
    /// N_TA,offset in samples (TS 38.211 §4.3.1)
    ta_offset: u64,
    amp: f32,
    sent: usize,
    late: usize,
}

impl UlTx {
    /// Put the attach's new transmissions up to slot `upto` on the UL:
    /// slot `t` starts at `pos + (t - now)` slots, early by N_TA,offset and
    /// N_TA (TS 38.211 §4.3.1; one T_A step is 16 64 Tc = 6 samples at
    /// 11.52 Msps, 38.213 §4.2).
    fn flush(&mut self, x: &mut Attach, cm: &Common, pos: u64, now: u32, upto: u32, errs: &mut Vec<String>) {
        let Some(u) = &self.serve else { return };
        for l in x.log.drain(..) {
            say!("{l}");
            ev_line(None, &l);
        }
        for tx in x.take(upto) {
            if tx.slot <= now {
                self.late += 1;
                say!("attach tx slot={} what={} late=decided_after_the_slot", tx.slot, tx.what);
                continue;
            }
            let grid = match tx.grid(&cm.ul, self.amp) {
                Ok(g) => g,
                Err(e) => {
                    errs.push(e);
                    continue;
                }
            };
            let samples = modulate_slot(&grid, cm.ul.k_bwp);
            let early = self.ta_offset as i64 + 6 * x.ta as i64;
            let p = (pos + (tx.slot - now) as u64 * SAMPLES_PER_SLOT) as i64 - early;
            let p = p.max(0) as u64;
            let margin = p as i64 - (self.clock.rx() + self.lead) as i64;
            let ok = u.stats.schedule(Burst { pos: p, samples });
            self.sent += 1;
            if !ok {
                self.late += 1;
            }
            let detail = match &tx.ul {
                attach::Ul::Pusch(g, tb, u) => {
                    let bits = |v: &[u8]| v.iter().map(|b| char::from(b'0' + b)).collect::<String>();
                    let uci =
                        u.as_ref().map_or(String::new(), |u| format!(" ack={} csi={}", bits(&u.ack), bits(&u.csi1)));
                    format!(
                        "rnti=0x{:04x} rb={}+{} mcs={} rv={} tbs={}{uci}",
                        g.rnti,
                        g.rb_start,
                        g.n_rb,
                        g.mcs,
                        g.rv,
                        tb.len()
                    )
                }
                attach::Ul::Pucch(f, b) => {
                    format!(
                        "prb={}/{} cs={} sym={}+{} occ={} b={b}",
                        f.prb[0], f.prb[1], f.m0, f.first_sym, f.n_sym, f.occ
                    )
                }
                attach::Ul::Pucch2(f, a) => {
                    let bits: String = a.iter().map(|b| char::from(b'0' + b)).collect();
                    format!("fmt=2 prb={}+{} sym={}+{} bits={bits}", f.prb, f.n_prb, f.first_sym, f.n_sym)
                }
            };
            say!(
                "attach tx sfn={} slot={} what={} {detail} pos={p} early={early} margin={margin} ok={ok}",
                (tx.slot / 10) % 1024,
                tx.slot % 10,
                tx.what
            );
        }
    }
}

#[derive(Default)]
struct Ue {
    rapid: u8,
    ta: u16,
    rar_slot: u32,
    prach_slot: u32,
    msg3_slot: u32,
    conres: Option<u32>,
    setup: Option<u32>,
    /// slot of each DL DCI, its k1
    dl: Vec<(u32, u8)>,
    /// slot of each UL DCI, its k2
    ul: Vec<(u32, u32)>,
    /// the common search spaces its RRCSetup adds on CORESETs other than 0
    ded: Vec<(pdcch::Coreset, RrcSearchSpace)>,
    /// the CSI-RS its PDSCHs skip, with their REs
    csi: Vec<(CsiRs, ReSkip)>,
    /// the NZP CSI-RS its CSI report measures, for the CQI, and its
    /// average over the last occasions
    csi_meas: Option<(CsiRs, CsiAvg)>,
    /// per DL HARQ process: the NDI of its TB and the soft buffer
    /// (TS 38.321 §5.3.2.2: a toggled NDI is a new transmission)
    harq: BTreeMap<u8, DlProc>,
}

/// In-process pings over the DRB (no TUN): echo requests out, replies counted.
struct Pinger {
    n: u16,
    every: u32,
    dst: [u8; 4],
    src: Option<[u8; 4]>,
    next: u32,
    /// seq → slot sent
    sent: BTreeMap<u16, u32>,
    /// seq → RTT in slots
    got: BTreeMap<u16, u32>,
    dup: u32,
    other: u32,
}

const PING_ID: u16 = 0x7275;

impl Pinger {
    fn step(&mut self, x: &mut Attach, m: &Mm, now: u32) {
        if self.src.is_none() {
            if let (Some(ip), true) = (m.session.as_ref().and_then(|s| s.ipv4), !x.drbs.is_empty()) {
                self.src = Some(ip);
                self.next = now + 200;
                say!("ping start slot={now} src={} dst={}", dotted(ip), dotted(self.dst));
            }
        }
        let Some(me) = self.src else { return };
        let mut rest = Vec::new();
        for p in std::mem::take(&mut x.ip_in) {
            match rue::ip::echo_reply(&p, me) {
                Some(r) if r.ident == PING_ID && self.sent.contains_key(&r.seq) => {
                    if self.got.contains_key(&r.seq) {
                        self.dup += 1;
                    } else {
                        self.got.insert(r.seq, now - self.sent[&r.seq]);
                    }
                }
                _ => {
                    self.other += 1;
                    rest.push(p);
                }
            }
        }
        // what is not ours is left for the TUN, if there is one
        x.ip_in = rest;
        if (self.sent.len() as u16) < self.n && now >= self.next {
            let seq = self.sent.len() as u16;
            let icmp = rue::ip::echo_request(PING_ID, seq, &[0xa5; 56]);
            x.send_ip(&rue::ip::ipv4(me, self.dst, rue::ip::ICMP, seq, &icmp));
            self.sent.insert(seq, now);
            self.next = now + self.every;
        }
    }

    fn end(&self) -> String {
        let mut r: Vec<u32> = self.got.values().copied().collect();
        r.sort_unstable();
        let q = |f: f64| r.get(((r.len() as f64 - 1.0) * f).round() as usize).map_or("none".into(), |v| v.to_string());
        format!(
            "ping end sent={} recv={} lost={} dup={} other={} rtt_min={} rtt_med={} rtt_max={}",
            self.sent.len(),
            self.got.len(),
            self.sent.len() - self.got.len(),
            self.dup,
            self.other,
            q(0.0),
            q(0.5),
            q(1.0)
        )
    }
}

/// The TUN side of the PDU session: packets from the kernel go up the DRB of
/// their QoS flow, packets the DRBs deliver go to the kernel.
struct TunLink {
    tun: rue::tun::Tun,
    mtu: u16,
    routes: Vec<String>,
    src: Option<[u8; 4]>,
    /// the address of the attach before a recovery
    old_src: Option<[u8; 4]>,
    cfg: Option<std::thread::JoinHandle<bool>>,
    /// the `ip` setup's outcome, once it ended
    cfg_ok: Option<bool>,
    ul_pkts: u64,
    ul_bytes: u64,
    dl_pkts: u64,
    dl_bytes: u64,
    /// UL packets not sent: not IPv4 from our address, or longer than the MTU
    ul_skipped: u64,
    /// slots every DRB's RLC buffer was full, so the kernel's queue held the rest
    ul_held: u64,
    /// UL packets dropped: their DRB's buffer was full and another's was not
    ul_full: u64,
    /// UL packets dropped: no QoS rule matches them
    ul_no_rule: u64,
    /// UL packets dropped: no DRB for their QoS flow
    ul_no_drb: u64,
    /// DL packets the kernel did not take
    dl_err: u64,
    /// read errors other than "nothing now"
    rd_err: u64,
}

/// A DRB takes no more packets once its RLC holds this many bytes; reading
/// stops for the slot once all DRBs do.
const TUN_UL_BUFFER: usize = 256 * 1024;
/// At most this many packets are read from the TUN per slot.
const TUN_UL_PER_SLOT: usize = 64;

impl TunLink {
    fn step(&mut self, x: &mut Attach, m: &Mm, now: u32) {
        if self.src.is_none() {
            let (Some(ip), true) = (m.session.as_ref().and_then(|s| s.ipv4), !x.drbs.is_empty()) else {
                return;
            };
            self.src = Some(ip);
            ev!(now, "tun_up");
            say!(
                "tun up slot={now} dev={} addr={} mtu={} routes=[{}]",
                self.tun.name,
                dotted(ip),
                self.mtu,
                self.routes.join(",")
            );
            let cmds = rue::tun::ip_commands(&self.tun.name, ip, self.old_src.take(), self.mtu, &self.routes);
            self.cfg = Some(rue::tun::configure(cmds));
        }
        if self.cfg.as_ref().is_some_and(|h| h.is_finished()) {
            self.cfg_ok = self.cfg.take().map(|h| h.join().unwrap_or(false));
        }
        let Some(me) = self.src else { return };
        for p in std::mem::take(&mut x.ip_in) {
            match self.tun.send(&p) {
                Ok(()) => {
                    self.dl_pkts += 1;
                    self.dl_bytes += p.len() as u64;
                }
                Err(_) => self.dl_err += 1,
            }
        }
        let mut buf = [0u8; 65536];
        for _ in 0..TUN_UL_PER_SLOT {
            if x.drbs.iter().all(|b| b.rlc.buffered() >= TUN_UL_BUFFER) {
                self.ul_held += 1;
                break;
            }
            let n = match self.tun.recv(&mut buf) {
                Ok(Some(n)) => n,
                Ok(None) => break,
                Err(_) => {
                    self.rd_err += 1;
                    break;
                }
            };
            let p = &buf[..n];
            // IPv4 (RFC 791) from the session's address only; the kernel
            // also routes IPv6 neighbour discovery and the like here
            if n < 20 || p[0] >> 4 != 4 || p[12..16] != me || n > usize::from(self.mtu) {
                self.ul_skipped += 1;
                continue;
            }
            match x.ul_bearer(p) {
                Ok(i) if x.drbs[i].rlc.buffered() >= TUN_UL_BUFFER => {
                    self.ul_full += 1;
                    continue;
                }
                Ok(i) => x.send_on(i, p),
                Err(NoUl::Rule) => {
                    self.ul_no_rule += 1;
                    continue;
                }
                Err(NoUl::Bearer) => {
                    self.ul_no_drb += 1;
                    continue;
                }
            }
            self.ul_pkts += 1;
            self.ul_bytes += n as u64;
        }
    }

    /// A new attach is under way: the next PDU session configures the device
    /// again; the address changes only when the new one differs
    /// (`rue::tun::ip_commands`).
    fn reattach(&mut self) {
        self.old_src = self.src.take().or(self.old_src);
    }

    fn end(&self) -> String {
        format!(
            "tun end dev={} up={} ip_ok={} ul_pkts={} ul_bytes={} dl_pkts={} dl_bytes={} ul_skipped={} ul_held={} dl_err={} rd_err={} ul_full={} ul_no_rule={} ul_no_drb={}",
            self.tun.name,
            self.src.is_some(),
            self.cfg_ok.map_or("none".into(), |b| b.to_string()),
            self.ul_pkts,
            self.ul_bytes,
            self.dl_pkts,
            self.dl_bytes,
            self.ul_skipped,
            self.ul_held,
            self.dl_err,
            self.rd_err,
            self.ul_full,
            self.ul_no_rule,
            self.ul_no_drb
        )
    }
}

fn dotted(a: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
}

/// 16 octets from 32 hex digits.
fn hex16(name: &str, h: &str) -> Result<[u8; 16], String> {
    let b: Option<Vec<u8>> =
        (0..h.len()).step_by(2).map(|i| h.get(i..i + 2).and_then(|x| u8::from_str_radix(x, 16).ok())).collect();
    b.and_then(|v| v.try_into().ok()).ok_or(format!("--{name}: 32 hex digits"))
}

/// The DL-DCCH messages SRB1 and SRB2 delivered: decoded, the NAS ones
/// handed to 5GMM, the answers queued on the SRB `Conn` picks (SRB2 is set
/// up before its first PDU is queued).
fn dcch_step(x: &mut Attach, c: &mut Conn, m: &mut Mm, now: u32, err: &mut Vec<String>) {
    for sdu in std::mem::take(&mut x.dcch_in) {
        let (rb, mb) = (c.log.len(), m.log.len());
        let res = c.on_dcch(&sdu, &mut x.pdcp, x.srb2.as_mut().map(|b| &mut b.pdcp), m);
        if let Some((s, p)) = c.new_srb2.take() {
            x.add_srb2(s, p);
        }
        match res {
            Ok(pdus) => {
                for (srb, p) in pdus {
                    if !x.push_srb(srb, p) {
                        err.push(format!("dl_dcch slot={now} srb{srb} not set up"));
                    }
                }
            }
            Err(e) => err.push(format!("dl_dcch slot={now} {e} bytes={}", hex(&sdu))),
        }
        if let Some(want) = c.new_drbs.take() {
            if let Err(e) = x.set_drbs(want, |integrity| c.up_keys(m.kgnb(), integrity)) {
                err.push(format!("drb slot={now} {e}"));
            }
        }
        if let Some(s) = m.session.as_ref().filter(|s| s.rules != x.rules) {
            x.rules = s.rules.clone();
        }
        for l in c.log[rb..].iter().chain(&m.log[mb..]) {
            say!("{l} slot={now}");
            ev_line(Some(now), l);
        }
        say!("nas slot={now} state={:?} as_secure={}", m.state, c.as_secure);
        ev!(now, "nas", "state={:?} as_secure={}", m.state, c.as_secure);
        if c.released && x.ded.is_some() {
            x.release(now);
        }
    }
}

/// A failed random access attempt (TS 38.321 §5.1.4, §5.1.5): its backoff
/// wait, and the Random Access problem logged when the counter reaches
/// preambleTransMax + 1.
fn ra_failed(ra: &mut Ra, now: u32) -> u32 {
    let wait = ra.failed(now);
    if ra.problem() {
        say!("ra_problem slot={now} counter={}", ra.counter());
        ev!(now, "ra_problem", "counter={}", ra.counter());
    }
    wait
}

/// What the command line fixes for the whole run.
struct Opts {
    dump: bool,
    attach_on: bool,
    /// with --attach, also follow the UEs other RARs name
    follow_others: bool,
    recover: bool,
    recover_fresh: bool,
    min_corr: f32,
    prach_n: usize,
    ul_f0: Option<u64>,
    random_id: u64,
    msin: String,
    dnn: Option<String>,
    sst: u8,
    /// K and OPc
    usim: Option<([u8; 16], [u8; 16])>,
    prach_rms: f32,
    prach_gap_ms: u32,
    prach_start_ms: u64,
    ta_offset_arg: Option<u64>,
    ta_max: u16,
    q_out_db: f32,
    q_in_db: f32,
    /// the most power ramping a preamble gets, dB: our stand-in for P_CMAX
    /// (TS 38.213 §7.4), as the stream has no absolute power
    prach_ramp_max_db: f32,
    f0_hz: u64,
}

impl Opts {
    /// The RRCSetupRequest (random 39-bit identity, mo-Signalling) and
    /// the RegistrationRequest of the test PLMN 001/01 the RRCSetupComplete
    /// carries.
    fn new_attach(&self, random_id: u64) -> Result<(Attach, Option<Mm>), String> {
        let ccch = rue::rrc::ul::setup_request(random_id, rue::rrc::ul::CAUSE_MO_SIGNALLING);
        say!(
            "attach start random_id=0x{random_id:010x} ccch={} msin={} nas={}",
            hex(&ccch),
            self.msin,
            self.usim.is_some()
        );
        Ok(match &self.usim {
            Some((k, opc)) => {
                let id = Identity { mcc: "001".into(), mnc: "01".into(), msin: self.msin.clone(), k: *k, opc: *opc };
                let mut x = Mm::new(id)?;
                x.pdu_request = self.dnn.clone().map(|dnn| rue::sm::Request { psi: 1, pti: 1, dnn, sst: self.sst });
                (Attach::new(ccch, x.initial()), Some(x))
            }
            None => (Attach::new(ccch, rue::nas::registration_request("001", "01", &self.msin)?), None),
        })
    }
}

/// The cell as acquired from its SSB: CORESET#0, its Type0 CSS, the PCI,
/// the DM-RS type A position, and subcarrier 0 of the CRB that holds the
/// SSB's subcarrier 0, from DC.
struct Acq {
    c0: pdcch::Coreset,
    t0: pdcch::Type0Css,
    pci: u16,
    type_a_pos: u8,
    ssb_crb_k: i32,
    /// the Type0 CSS candidates (aggregation level, first CCE)
    t0_cands: Vec<(usize, usize)>,
}

/// The run's counters, for the `end` and `gate` lines.
#[derive(Default)]
struct Counts {
    slots_seen: usize,
    n_dci: usize,
    n_unknown: usize,
    pdsch_fail: usize,
    rars: usize,
    /// DCIs that only the list decode found
    n_list: usize,
    /// TBs decoded from more than one transmission (HARQ combining)
    pdsch_combined: usize,
    /// same-NDI transmissions that were a new TB (alias)
    pdsch_alias: usize,
    /// TBs decoded before (dup)
    pdsch_dup: usize,
    slow_slots: usize,
    max_lag: i64,
    csi_meas: usize,
    mac_errors: usize,
    cg_ok: bool,
}

/// A decoded PDCCH candidate whose CRC gave an RNTI.
struct Hit {
    /// the DCI payload bits
    p: Vec<u8>,
    rnti: u16,
    /// the CORESET that carried it: its lowest subcarrier and its CCEs
    k_rb0: i32,
    n_cce: usize,
    cce0: usize,
    corr: f32,
    /// where it was, for the log lines
    at: String,
}

/// Where a PDU was decoded, for its log lines and the UE's timing.
#[derive(Clone, Copy)]
struct Here {
    rnti: u16,
    sfn: u16,
    n: usize,
    now: u32,
}

/// The slot loop's state between slots.
struct Run {
    o: Opts,
    tx: UlTx,
    /// the own UE: attach, NAS, RRC, link monitor, DL HARQ, the cell from SIB1
    ses: Session,
    att_err: Vec<String>,
    pinger: Option<Pinger>,
    tunl: Option<TunLink>,
    demod: Demod,
    acquired_at: Option<u64>,
    /// RNTIs learnt from RARs: TC-RNTI -> what the sniffer saw of that UE
    ues: BTreeMap<u16, Ue>,
    n: Counts,
    last_sched: (u64, u64),
    wraps: u32,
    last_sfn: Option<u16>,
    /// N_TA,offset taken from SIB1; the next preamble and its waveform
    /// (one at a time: about 110 kB each); what was sent
    prach_ta_done: bool,
    prach_wave: Option<(u8, Vec<C32>)>,
    ra: Ra,
    sent: Vec<Sent>,
    prach_err: Option<String>,
    prof: Prof,
    search: Search,
    /// this slot's PDCCH candidates (CORESET, aggregation level, first CCE)
    /// and its CORESETs after CORESET#0, as (RNTI, index into its `ded`)
    cands: Vec<(usize, usize, usize)>,
    css_at: Vec<(u16, usize)>,
    /// the ra-SearchSpace candidates on CORESET#0, once SIB1 gave them
    ra_cands: Vec<(usize, usize)>,
}

impl Run {
    /// One slot, stage by stage.
    fn slot(&mut self, s: &Slot, a: &Acq) -> Result<(), String> {
        self.n.slots_seen += 1;
        self.prof.slots += 1;
        if self.prof.slots == 1000 {
            let c = self.search.take_counts();
            let [cb, cb_it, cb_t8, cb_f8, cb_w8, cb_fail] = rue::phy::pdsch::take_cb_stats();
            say!(
                "{} pdcch_cands={} pdcch_sc={} pdcch_list={} pdcch_list_ok={} pdcch_busy={} pdcch_over={} pdcch_gated={} cb={cb} cb_iters={cb_it} cb_tried8={cb_t8} cb_failed8={cb_f8} cb_wrong8={cb_w8} cb_failed={cb_fail}",
                self.prof.take(),
                c.cands,
                c.sc,
                c.list,
                c.list_ok,
                c.busy,
                c.over_budget,
                c.gated
            );
            // per aggregation level; level 2^i, only those searched
            let mut al = String::new();
            for (i, x) in c.by_al.iter().enumerate().filter(|x| x.1.cands > 0) {
                let n = 1 << i;
                al += &format!(
                    "al{n}_cands={} al{n}_pass={} al{n}_busy={} al{n}_list_ok={} ",
                    x.cands, x.pass, x.busy, x.list_ok
                );
            }
            if !al.is_empty() {
                say!("prof_al {}", al.trim_end());
            }
        }
        let t_l2 = Instant::now();
        let now = self.slot_start(s);
        if self.n.slots_seen % 1000 == 1 && ev_on() {
            // the stream clock against the wall, every 1000 slots: what a
            // paced run's k was (logged only; nothing here reads it)
            let wall_ns =
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
            EV.with_borrow_mut(|e| {
                if let Some((_, b)) = e {
                    let _ = std::fmt::Write::write_fmt(
                        b,
                        format_args!("clock slot={now} samples={} wall_ns={wall_ns}\n", s.pos),
                    );
                }
            });
        }
        self.dcch(now);
        self.recovery(now)?;
        let t_ul = Instant::now();
        self.ul_start(s, now);
        self.prof.ul += t_ul.elapsed();
        self.csi(s, now);
        self.candidates(s, a, now);
        self.prof.l2 += t_l2.elapsed();
        if self.cands.is_empty() {
            return Ok(());
        }
        let t_cands = Instant::now();
        let go_on = self.pdcch(s, a, now)?;
        if !go_on {
            return Ok(());
        }
        self.prof.cands += t_cands.elapsed();
        let t_l2 = Instant::now();
        if let (Some(x), Some(cm)) = (self.ses.att.as_mut(), &self.ses.common) {
            self.tx.flush(x, cm, s.pos, now, now + SR_AHEAD, &mut self.att_err);
        }
        let d = t_l2.elapsed();
        self.prof.l2 += d;
        self.prof.ul += d;
        Ok(())
    }

    /// The slot's absolute number; a `slow` line when the loop is more than
    /// two slots behind the received stream, with where the time since the
    /// last slot went.
    fn slot_start(&mut self, s: &Slot) -> u32 {
        if let Some(p) = self.last_sfn {
            if s.sfn < p {
                self.wraps += 1;
            }
        }
        self.last_sfn = Some(s.sfn);
        let now = abs_slot(self.wraps, s.sfn, s.n);
        let (cpu, wait) = sched_ns();
        let lag = self.tx.clock.rx() as i64 - s.pos as i64;
        if x_attached(&self.ses.att) {
            self.n.max_lag = self.n.max_lag.max(lag);
        }
        if lag > 2 * SAMPLES_PER_SLOT as i64 {
            self.n.slow_slots += 1;
            say!(
                "slow sfn={} slot={} lag_samples={lag} cpu_us={} wait_us={}",
                s.sfn,
                s.n,
                (cpu - self.last_sched.0) / 1000,
                (wait - self.last_sched.1) / 1000
            );
        }
        self.last_sched = (cpu, wait);
        now
    }

    /// What SRB1 delivered (DL-DCCH), then the pinger and the TUN.
    fn dcch(&mut self, now: u32) {
        let (Some(x), Some(m)) = (self.ses.att.as_mut(), self.ses.mm.as_mut()) else { return };
        let t = Instant::now();
        dcch_step(x, &mut self.ses.conn, m, now, &mut self.att_err);
        let t_tun = Instant::now();
        self.prof.dcch += t_tun - t;
        if let Some(pg) = self.pinger.as_mut() {
            pg.step(x, m, now);
        }
        match self.tunl.as_mut() {
            Some(t) => t.step(x, m, now),
            None => x.ip_in.clear(),
        }
        self.prof.tun += t_tun.elapsed();
    }

    /// --recover: the connection is gone (38.331 §5.3.10.3 RLF, §5.3.11
    /// going to RRC_IDLE, T300 expiry): back to idle, and a fresh attach.
    fn recovery(&mut self, now: u32) -> Result<(), String> {
        if !self.o.recover {
            return Ok(());
        }
        let Some(cause) = self.ses.failed(now) else { return Ok(()) };
        let cause = cause.name();
        let ses = &self.ses;
        let Some(x) = &ses.att else { return Ok(()) };
        let rlf = ses.rlm.iter().filter(|_| cause == "t310-Expiry").flat_map(|r| r.log.last());
        for l in x.log.iter().chain(rlf) {
            say!("{l}");
        }
        for e in self.att_err.drain(..) {
            say!("attach error={}", e.replace(' ', "_"));
        }
        let (drb_rx, drb_deliv) =
            x.drbs.iter().fold((0, 0), |(r, d), b| (r + b.rlc.counters.rx_pdus, d + b.pdcp.rx_deliv()));
        say!(
            "recover n={} slot={now} cause={cause} old_rnti={} complete={} snr_db={} t310_starts={} drb_rlc_rx={drb_rx} drb_pdcp_deliv={drb_deliv} nas={:?}",
            ses.recoveries + 1,
            x.rnti.map_or("none".into(), |r| format!("0x{r:04x}")),
            x.complete.map_or("none".into(), |v| v.to_string()),
            x.dl_snr_db.map_or("none".into(), |v| format!("{v:.1}")),
            ses.rlm.as_ref().map_or(0, |r| r.t310_starts),
            ses.mm.as_ref().map(|m| &m.state)
        );
        ev!(now, "recover", "cause={cause}");
        // TS 38.321 §5.1.5: a lost contention resolution waits a backoff
        // drawn from the last BI
        // and stays in the same procedure, PREAMBLE_BACKOFF kept; any other
        // cause starts a new one (§5.1.1)
        if cause == "contention-lost" {
            let wait = ra_failed(&mut self.ra, now);
            say!("ra_fail slot={now} cause=contention-lost backoff_wait={wait} hold_until={}", self.ra.hold_until());
            ev!(now, "ra_fail", "cause=contention-lost wait={wait}");
        } else {
            self.ra.new_procedure();
        }
        let random_id = (self.o.random_id + ses.recoveries + 1) & ((1 << 39) - 1);
        // TS 24.501 §5.5.1.3.2 f: with a 5G-GUTI and a NAS security context
        // kept, a mobility registration update; else an initial registration
        let kept = if self.o.recover_fresh { None } else { self.ses.mm.take() };
        let (a, m) = match kept {
            Some(mut m) => match (m.recover(), m.guti) {
                (Some(nas), Some(g)) => {
                    let t = g.s_tmsi();
                    let ccch = rue::rrc::ul::setup_request_s_tmsi(t, rue::rrc::ul::CAUSE_MO_SIGNALLING);
                    if let Some(l) = m.log.last() {
                        say!("{l} slot={now}");
                        ev_line(Some(now), l);
                    }
                    say!("attach start s_tmsi_part1 ccch={} nas={}", hex(&ccch), nas.len());
                    let mut a = Attach::new(ccch, nas);
                    a.s_tmsi_part2 = Some(rue::rrc::ul::s_tmsi_part2(t));
                    (a, Some(m))
                }
                _ => self.o.new_attach(random_id)?,
            },
            None => self.o.new_attach(random_id)?,
        };
        let old = self.ses.reset_for_recovery(a, m, self.sent.len());
        // the sniffer's view of the old RNTI goes too
        if let Some(r) = old.and_then(|x| x.rnti) {
            self.ues.remove(&r);
        }
        if let Some(pg) = self.pinger.as_mut() {
            pg.src = None;
        }
        if let Some(t) = self.tunl.as_mut() {
            t.reattach();
        }
        Ok(())
    }

    /// The UL before the slot's PDCCH: with --recover, another random access
    /// attempt when all preambles of the last one went unanswered; the
    /// attach's transmissions that are due; the next preamble.
    fn ul_start(&mut self, s: &Slot, now: u32) {
        // TS 38.321 §5.1.4: a preamble whose RAR window ran out without our
        // RAPID is a failed attempt, and a backoff is drawn
        if let Some(c) = &self.ses.cell {
            for m in self.sent.iter_mut().rev().take(4) {
                if m.ta.is_none() && !m.failed && now > m.slot + c.ra_window + 2 {
                    m.failed = true;
                    let wait = ra_failed(&mut self.ra, now);
                    ev!(now, "ra_fail", "preamble={} wait={wait}", m.preamble);
                    say!(
                        "ra_fail slot={now} preamble={} backoff_wait={wait} hold_until={}",
                        m.preamble,
                        self.ra.hold_until()
                    );
                }
            }
        }
        let o = &self.o;
        let started = self.acquired_at.is_some_and(|at| s.pos >= at + o.prach_start_ms * SRATE / 1000);
        // the attach stops sending preambles once its RAR is in; with
        // --recover there is no limit, as the MAC goes on after
        // preambleTransMax (§5.1.4), else --prach N bounds the test
        let want_prach = (o.recover || o.prach_n > self.sent.len() - self.ses.prach_base)
            && self.ses.att.as_ref().is_none_or(|x| x.rnti.is_none());
        if let (Some(x), Some(cm), true) = (self.ses.att.as_mut(), &self.ses.common, self.tx.serve.is_some()) {
            x.tick(now, SR_AHEAD);
            self.tx.flush(x, cm, s.pos, now, now + SR_AHEAD - 1, &mut self.att_err);
        }
        if want_prach && started && self.prach_err.is_none() {
            self.prach(s, now);
        }
    }

    /// The preamble: its waveform once SIB1 is in, then the first RACH
    /// occasion that is far enough ahead, committed in the latest slot that
    /// still reaches it.
    fn prach(&mut self, s: &Slot, now: u32) {
        let (Some(c), Some(u)) = (&self.ses.cell, &self.tx.serve) else { return };
        let o = &self.o;
        if !self.prach_ta_done {
            self.prach_ta_done = true;
            if let Some(n) = c.cb_preambles {
                self.ra.set_cb_preambles(n);
            }
            if let Some((n, d)) = c.ra_ramping {
                self.ra.set_ramping(n, d);
            }
            // TS 38.211 §4.3.1 N_TA,offset; TS 38.213 §4.2: n-TimingAdvanceOffset when SIB1 gives it
            if o.ta_offset_arg.is_none() {
                match c.n_ta_offset.map(|tc| (tc * SRATE).is_multiple_of(480_000 * 4096)) {
                    Some(true) => self.tx.ta_offset = c.n_ta_offset.unwrap() * SRATE / (480_000 * 4096),
                    Some(false) => self.prach_err = Some("n-TimingAdvanceOffset is not whole samples".into()),
                    None => self.prach_err = Some("SIB1 has no n-TimingAdvanceOffset: give --ta-offset-samples".into()),
                }
                say!(
                    "prach_ta_offset sib1_tc={} samples={}",
                    c.n_ta_offset.map_or("none".into(), |v| v.to_string()),
                    self.tx.ta_offset
                );
            }
        }
        if let Some(e) = &self.prach_err {
            say!("prach error={e}");
            return;
        }
        // with --attach, one attempt at a time (TS 38.321 §5.1.4, §5.1.5):
        // no preamble while the last one's RAR window is open; once it ran
        // out, or the attempt failed later, the backoff alone holds the next
        if o.attach_on && self.sent.last().is_some_and(|p| p.ta.is_none() && !p.failed) {
            return;
        }
        // the next preamble is drawn once, its waveform made well before its occasion
        // TS 38.321 §5.1.3, TS 38.213 §7.4: the ramping over the first
        // preamble, up to our P_CMAX stand-in
        let ramp_db = self.ra.ramp_db().min(o.prach_ramp_max_db.max(0.0));
        if self.prach_wave.is_none() {
            let p = self.ra.next_preamble();
            match prach_setup(c, p, o.prach_rms * 10f32.powf(ramp_db / 20.0)) {
                Ok(w) => self.prach_wave = Some((p, w)),
                Err(e) => {
                    say!("prach error={e}");
                    self.prach_err = Some(e);
                    return;
                }
            }
        }
        let gap = o.prach_gap_ms; // μ = 0: one slot per ms
        let earliest = self.sent.last().map_or(now + PRACH_AHEAD, |p| (p.slot + gap).max(now + PRACH_AHEAD));
        let earliest = earliest.max(self.ra.hold_until());
        let (Some((preamble, _)), Ok(r)) = (&self.prach_wave, &c.rach) else { return };
        let preamble = *preamble;
        // the first occasion at or after `earliest` (config x <= 16 frames)
        let next = (earliest..earliest + 170).find_map(|t| {
            let (sfn, n) = (((t / 10) % 1024) as u16, (t % 10) as u8);
            r.occasion(sfn, n).ok().flatten().map(|s_id| (t, sfn, n, s_id))
        });
        // only commit when the slot is the latest one that still reaches it
        if let Some((t, sfn, n, s_id)) = next.filter(|x| x.0 < now + PRACH_AHEAD + 1) {
            let ta_offset = self.tx.ta_offset;
            let pos = (s.pos + (t - now) as u64 * SAMPLES_PER_SLOT).saturating_sub(ta_offset);
            let ra_rnti = prach::ra_rnti(s_id, n, 0, 0);
            let w = self.prach_wave.take().map(|x| x.1).unwrap_or_default();
            let ok = u.stats.schedule(Burst { pos, samples: w });
            ev!(t, "prach", "preamble={preamble}");
            say!(
                "prach sched n={} sfn={sfn} slot={n} ra_rnti=0x{ra_rnti:04x} preamble={preamble} pos={pos} ta_offset={ta_offset} ok={ok} counter={} ramp_db={ramp_db}",
                self.sent.len(),
                self.ra.counter(),
            );
            self.sent.push(Sent { slot: t, ra_rnti, preamble, ta: None, failed: false });
        }
    }

    /// The CQI's channel measurement: our NZP CSI-RS in its slots (TS 38.214
    /// §5.2.2.1), whether or not a PDSCH comes; radio link monitoring on it.
    fn csi(&mut self, s: &Slot, now: u32) {
        let t = Instant::now();
        if let (Some(c), Some(x)) = (&self.ses.cell, self.ses.att.as_mut()) {
            if let Some((m, avg)) = x.rnti.and_then(|r| self.ues.get_mut(&r)).and_then(|u| u.csi_meas.as_mut()) {
                if m.in_slot(now) {
                    if let Some(snr) = m.sums(&mut self.demod, s.x, c.point_a, s.n).map(|(sg, nz)| avg.push(m, sg, nz))
                    {
                        x.dl_snr_db = Some(snr);
                        self.n.csi_meas += 1;
                        let n_meas = self.n.csi_meas;
                        // RLM in RRC_CONNECTED: a CSI-RS is measured only once RRCSetup configured it
                        if let (true, None, Some(t)) = (self.o.recover, &self.ses.rlm, c.rlf_timers) {
                            say!(
                                "rlm start slot={now} t310={} n310={} n311={} q_out_db={} q_in_db={}",
                                t.t310,
                                t.n310,
                                t.n311,
                                self.o.q_out_db,
                                self.o.q_in_db
                            );
                            self.ses.rlm = Some(Rlm::with(t, self.o.q_out_db, self.o.q_in_db));
                        }
                        if let Some(r) = self.ses.rlm.as_mut() {
                            let n = r.log.len();
                            r.measure(now as u64, snr);
                            for l in &r.log[n..] {
                                say!("{l} n={n_meas}");
                            }
                        }
                        if n_meas % 50 == 1 {
                            say!("csirs sfn={} slot={} snr_db={snr:.1} n={n_meas}", s.sfn, s.n);
                        }
                    }
                }
            }
        }
        self.prof.csi += t.elapsed();
    }

    /// This slot's PDCCH candidates into `cands`, as (CORESET index,
    /// aggregation level, first CCE); index 0 is CORESET#0, the others are
    /// `css_at`, in the order they first have a candidate. Type0 at the
    /// SIB1 occasions, the ra-SearchSpace (symbol 0, every slot) after
    /// SIB1, and the known UEs' common search spaces on their own CORESETs
    /// (CSS: Y = 0, 38.213 §10.1).
    fn candidates(&mut self, s: &Slot, a: &Acq, now: u32) {
        let Run { cands, css_at, ues, ses, ra_cands, .. } = self;
        let ues = &*ues;
        cands.clear();
        css_at.clear();
        if a.t0.monitors(s.sfn, s.n) {
            cands.extend(a.t0_cands.iter().map(|&(al, c)| (0, al, c)));
        }
        if let Some(c) = &ses.cell {
            if ra_cands.is_empty() {
                for &(al, m) in &c.ra_ss {
                    ra_cands.extend(pdcch::css_candidates(a.c0.n_cce(), al, m).into_iter().map(|c| (al, c)));
                }
            }
            for &(al, cce) in ra_cands.iter() {
                if !cands.contains(&(0, al, cce)) {
                    cands.push((0, al, cce));
                }
            }
        }
        for (&rnti, u) in ues {
            for (j, (cs1, ss)) in u.ded.iter().enumerate() {
                if !(now + ss.period - ss.offset % ss.period).is_multiple_of(ss.period) {
                    continue;
                }
                let k = 1 + css_at.iter().position(|&(r, i)| ues[&r].ded[i].0 == *cs1).unwrap_or_else(|| {
                    css_at.push((rnti, j));
                    css_at.len() - 1
                });
                for &(al, m) in &ss.cands {
                    for cce in pdcch::css_candidates(cs1.n_cce(), al, m) {
                        if !cands.contains(&(k, al, cce)) {
                            cands.push((k, al, cce));
                        }
                    }
                }
            }
        }
    }

    /// Search this slot's candidates (`rue::phy::pdcch::search`) and hand
    /// each new DCI to its handler. False when a CORESET's grid could not
    /// be loaded (the slot ends there).
    fn pdcch(&mut self, s: &Slot, a: &Acq, now: u32) -> Result<bool, String> {
        let c0 = &a.c0;
        let n_ul = self.ses.cell.as_ref().map_or(c0.n_rb, |c| c.n_ul);
        let Some(a_bits) = dci::css_size(c0.n_rb, n_ul) else { return Err("0_0 larger than 1_0".into()) };
        if a_bits > 64 {
            return Err(format!("a {a_bits}-bit DCI"));
        }
        let mut css: Vec<&pdcch::Coreset> = vec![c0];
        css.extend(self.css_at.iter().map(|&(r, i)| &self.ues[&r].ded[i].0));
        let Some(grids) = css.iter().map(|x| CoresetGrid::load(&mut self.demod, s.x, x)).collect::<Option<Vec<_>>>()
        else {
            return Ok(false);
        };
        // the RNTIs a list decode may accept: a candidate's CRC then
        // has its full 24 bits, where SC's result is also taken for
        // any RNTI on 8 of them
        let mut known: Vec<u16> = vec![SI_RNTI];
        known.extend(self.ues.keys());
        // RA-RNTIs only of preambles whose RAR window is still open
        known.extend(self.sent.iter().rev().take(4).filter(|x| x.ta.is_none() && !x.failed).map(|x| x.ra_rnti));
        known.extend(self.ses.att.as_ref().and_then(|x| x.rnti));
        let accept = |c: &[u8]| pdcch::crc_rnti(c).is_some_and(|r| known.contains(&r));
        let list_ok = self.search.counts.list_ok;
        let found = self.search.run(&grids, &css, s.n, &self.cands, a_bits, &accept);
        let hits: Vec<(usize, Hit)> = found
            .iter()
            .filter_map(|f| {
                let rnti = pdcch::crc_rnti(&f.bits)?;
                let at = format!(
                    "sfn={} slot={} cs={} al={} cce={} corr={:.2} snr_db={:.1}",
                    s.sfn, s.n, f.cs, f.al, f.cce0, f.corr, f.snr_db
                );
                let (k_rb0, n_cce) = (css[f.cs].k_rb0, css[f.cs].n_cce());
                let p = f.bits[..a_bits].to_vec();
                Some((f.cs, Hit { p, rnti, k_rb0, n_cce, cce0: f.cce0, corr: f.corr, at }))
            })
            .collect();
        self.n.n_list += (self.search.counts.list_ok - list_ok) as usize;
        let mut seen: Vec<u128> = Vec::new();
        for (k, h) in hits {
            if k > 0 && !self.ues.contains_key(&h.rnti) {
                continue;
            }
            let key = h.p.iter().fold(u128::from(h.rnti), |x, &b| (x << 1) | u128::from(b));
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            if h.rnti == SI_RNTI {
                self.on_si(s, a, &h)?;
            } else if self.ses.cell.is_none() {
            } else if self.ues.contains_key(&h.rnti) {
                self.on_ue(s, a, now, &h);
            } else {
                self.on_ra(s, a, now, &h);
            }
        }
        Ok(true)
    }

    /// DCI 1_0 on SI-RNTI until the cell is known: SIB1, the cell, and with
    /// --attach the UL common configuration.
    fn on_si(&mut self, s: &Slot, a: &Acq, h: &Hit) -> Result<(), String> {
        let (c0, at) = (&a.c0, &h.at);
        let Some(d) = Dci10Si::parse(&h.p, c0.n_rb) else { return Ok(()) };
        self.n.n_dci += 1;
        if self.ses.cell.is_some() || d.si_indicator != 0 {
            return Ok(());
        }
        let Some(t) = pdsch::default_a(d.tdra, a.type_a_pos) else { return Ok(()) };
        let tb = match css_pdsch(
            &mut self.demod,
            s.x,
            &CssArgs {
                k_ref: c0.k_rb0,
                n_riv: c0.n_rb,
                dmrs_rb0: 0,
                fdra: d.fdra,
                row: (t.s, t.l),
                mcs: d.mcs,
                rv: d.rv,
                scale: 1.0,
                rnti: SI_RNTI,
                type_a_pos: a.type_a_pos,
                slot: s.n,
                pci: a.pci,
                f0_hz: self.o.f0_hz,
                skip: &[],
            },
            None,
            &mut self.prof,
        ) {
            Ok((tb, _, _, _)) => tb,
            Err(e) => {
                say!("sib1 {at} crc=fail why={e}");
                return Ok(());
            }
        };
        let v = match rue::rrc::sib1::decode(&tb) {
            Ok((v, Some(_))) => v,
            Ok(_) => return Ok(()),
            Err(e) => {
                say!("sib1 {at} decode=fail why={e}");
                return Ok(());
            }
        };
        let mut c = cell_from_sib1(&v)?;
        let point_a = a.ssb_crb_k - 12 * c.offset_to_point_a;
        let d = c0.k_rb0 - point_a;
        if d < 0 || d % 12 != 0 {
            return Err(format!("CORESET#0 at {} is not on the CRB grid from point A {point_a}", c0.k_rb0));
        }
        c.c0_crb = (d / 12) as usize;
        c.point_a = point_a;
        say!(
            "sib1 {at} point_a={point_a} coreset0_crb={} n_ul={} pdsch_rows={:?} pusch_rows={:?} ra_ss={:?}",
            c.c0_crb,
            c.n_ul,
            c.pdsch.iter().map(|r| (r.k, r.s, r.l)).collect::<Vec<_>>(),
            c.pusch.iter().map(|r| (r.k, r.s, r.l)).collect::<Vec<_>>(),
            c.ra_ss
        );
        if self.o.attach_on {
            let cm = c.ul.clone().and_then(|mut ul| {
                let (row, hid) = c.pucch.clone()?;
                ul.type_a_pos = a.type_a_pos;
                ul.pci = a.pci;
                if let Some(f) = self.o.ul_f0 {
                    ul.f0_hz = f;
                }
                Ok(Common {
                    ul,
                    pusch_rows: c.pusch.iter().map(|r| (r.k, r.s, r.l)).collect(),
                    pucch_row: row,
                    pucch_n_id: hid.unwrap_or(a.pci),
                })
            });
            let cm = cm.map_err(|e| format!("attach: {e}"))?;
            say!(
                "attach cell k_bwp={} bwp_crb={} n_bwp={} ul_f0_hz={} pucch_common={} pucch_n_id={} amp={} lead={}",
                cm.ul.k_bwp,
                cm.ul.bwp_crb,
                cm.ul.n_bwp,
                cm.ul.f0_hz,
                cm.pucch_row,
                cm.pucch_n_id,
                self.tx.amp,
                self.tx.lead
            );
            self.ses.common = Some(cm);
        }
        self.ses.cell = Some(c);
        Ok(())
    }

    /// A DCI on a known UE's TC-RNTI / C-RNTI: the identifier bit says DL or UL.
    fn on_ue(&mut self, s: &Slot, a: &Acq, now: u32, h: &Hit) {
        let (c0, rnti, at) = (&a.c0, h.rnti, &h.at);
        let Some(c) = &self.ses.cell else { return };
        let Some(ue) = self.ues.get_mut(&rnti) else { return };
        if let Some(d) = Dci10C::parse(&h.p, c0.n_rb) {
            self.n.n_dci += 1;
            ue.dl.push((now, d.k1()));
            say!(
                "dci rnti=0x{rnti:04x} fmt=1_0 {at} tdra={} mcs={} ndi={} rv={} harq={} k1={} pucch_res={} tpc={}",
                d.tdra,
                d.mcs,
                d.ndi,
                d.rv,
                d.harq,
                d.k1(),
                d.pucch_res,
                d.tpc
            );
            let Some(row) = c.pdsch.get(d.tdra as usize) else {
                say!("pdsch rnti=0x{rnti:04x} sfn={} slot={} skip=tdra_row", s.sfn, s.n);
                return;
            };
            if row.k != 0 {
                say!("pdsch rnti=0x{rnti:04x} sfn={} slot={} skip=k0_{}", s.sfn, s.n, row.k);
                return;
            }
            // the CSI-RS of this slot, once the UE has its RRC configuration (not for TC-RNTI)
            let skip: Vec<ReSkip> = ue.csi.iter().filter(|(r, _)| r.in_slot(now)).map(|(_, x)| x.clone()).collect();
            // the HARQ process: its soft buffer, and whether this is a new TB
            // (rue::mac::harq); the own UE's are the session's, reset on recovery
            let own = self.ses.att.as_ref().is_some_and(|x| x.rnti == Some(rnti));
            let hp = if own { self.ses.dl.entry(d.harq) } else { ue.harq.entry(d.harq) }.or_default();
            let res = css_pdsch(
                &mut self.demod,
                s.x,
                &CssArgs {
                    k_ref: h.k_rb0,
                    n_riv: c0.n_rb,
                    dmrs_rb0: ((h.k_rb0 - c.point_a) / 12) as usize,
                    fdra: d.fdra,
                    row: (row.s, row.l),
                    mcs: d.mcs,
                    rv: d.rv,
                    scale: 1.0,
                    rnti,
                    type_a_pos: a.type_a_pos,
                    slot: s.n,
                    pci: a.pci,
                    f0_hz: self.o.f0_hz,
                    skip: &skip,
                },
                Some((&mut *hp, d.ndi)),
                &mut self.prof,
            );
            let harq_tx = hp.n();
            // what the HARQ-ACK of this PDSCH needs, whatever its outcome
            let pd = Pdsch { now, rnti, k1: d.k1(), pri: d.pucch_res, n_cce0: h.cce0, n_cce: h.n_cce };
            match res {
                Ok((_, st, _, Some(Path::Duplicate))) => {
                    // ACKed again, not delivered again
                    self.n.pdsch_dup += 1;
                    say!(
                        "pdsch rnti=0x{rnti:04x} sfn={} slot={} rv={} dup corr={:.2} snr_db={:.1}",
                        s.sfn,
                        s.n,
                        d.rv,
                        st.dmrs_corr,
                        st.snr_db
                    );
                    if let (Some(x), Some(cm)) = (self.ses.att.as_mut(), &self.ses.common) {
                        if let Err(e) = x.on_pdsch(&pd, Some(&[]), None, cm) {
                            self.att_err.push(e);
                        }
                    }
                }
                Ok((tb, st, tbs, path)) => {
                    if harq_tx > 1 {
                        self.n.pdsch_combined += 1;
                    }
                    if path == Some(Path::Alias) {
                        self.n.pdsch_alias += 1;
                    }
                    let t_mac = Instant::now();
                    say!(
                        "pdu rnti=0x{rnti:04x} sfn={} slot={} tbs={tbs} corr={:.2} snr_db={:.1} hex={}",
                        s.sfn,
                        s.n,
                        st.dmrs_corr,
                        st.snr_db,
                        hex(&tb)
                    );
                    let here = Here { rnti, sfn: s.sfn, n: s.n, now };
                    let parsed = mac::parse_dlsch(&tb);
                    let setup_info = match &parsed {
                        Ok(subs) => mac_subs(subs, ue, here, a.pci, c, self.o.dump, &mut self.n.cg_ok),
                        Err(e) => {
                            self.n.mac_errors += 1;
                            say!("mac rnti=0x{rnti:04x} sfn={} slot={} parse=fail why={e}", s.sfn, s.n);
                            None
                        }
                    };
                    // HARQ-ACK follows the CRC, not the MAC parse
                    let subs: &[DlSub] = parsed.as_deref().unwrap_or(&[]);
                    if let (Some(x), Some(cm)) = (self.ses.att.as_mut(), &self.ses.common) {
                        if x.rnti == Some(rnti) && ue.csi_meas.is_none() {
                            // no CSI-RS to measure: the PDSCH DM-RS stands in
                            x.dl_snr_db = Some(st.snr_db);
                        }
                        if let Err(e) = x.on_pdsch(&pd, Some(subs), setup_info, cm) {
                            self.att_err.push(e);
                        }
                    }
                    self.prof.mac += t_mac.elapsed();
                }
                Err(e) => {
                    self.n.pdsch_fail += 1;
                    say!("pdsch rnti=0x{rnti:04x} sfn={} slot={} rv={} {e}", s.sfn, s.n, d.rv);
                    if let (Some(x), Some(cm)) = (self.ses.att.as_mut(), &self.ses.common) {
                        if let Err(e) = x.on_pdsch(&pd, None, None, cm) {
                            self.att_err.push(e);
                        }
                    }
                }
            }
        } else if let Some(d) = Dci00::parse(&h.p, c0.n_rb, c.n_ul) {
            self.n.n_dci += 1;
            let k2 = c.pusch.get(d.tdra as usize).map_or(0, |r| r.k);
            ue.ul.push((now, k2));
            say!(
                "dci rnti=0x{rnti:04x} fmt=0_0 {at} fdra={} tdra={} k2={k2} hop={} mcs={} ndi={} rv={} harq={} tpc={}",
                d.fdra,
                d.tdra,
                d.hopping,
                d.mcs,
                d.ndi,
                d.rv,
                d.harq,
                d.tpc
            );
            if let (Some(x), Some(cm)) = (self.ses.att.as_mut(), &self.ses.common) {
                if x.rnti == Some(rnti) {
                    if let Err(e) = x.on_ul_dci(now, &d, cm) {
                        self.att_err.push(e);
                    }
                }
            }
        }
    }

    /// A DCI on an RNTI not known yet: a RAR, when the reserved bits, the
    /// RA-RNTI range and the DM-RS agree and the PDSCH decodes. On the
    /// RA-RNTI of a preamble of ours still in its window the DM-RS is not
    /// asked: the CRC then matched all its 24 bits against an RNTI we
    /// expect, and `min_corr` is the correlation of a 0 dB signal, where
    /// a DCI at this level still decodes some dB below.
    fn on_ra(&mut self, s: &Slot, a: &Acq, now: u32, h: &Hit) {
        let (c0, rnti, at, corr) = (&a.c0, h.rnti, &h.at, h.corr);
        let Some(c) = &self.ses.cell else { return };
        let Some(d) = Dci10Ra::parse(&h.p, c0.n_rb) else { return };
        let expected = self.sent.iter().any(|m| m.awaits(now, rnti, c.ra_window));
        if rnti == 0 || rnti > RA_RNTI_MAX || (corr < self.o.min_corr && !expected) {
            self.n.n_unknown += 1;
            return;
        }
        // attaching: only the RARs of our own preambles are worth a PDSCH decode
        if self.o.prach_n > 0 && !self.sent.iter().any(|m| m.ra_rnti == rnti) {
            self.n.n_unknown += 1;
            return;
        }
        let (Some(row), Some(scale)) = (c.pdsch.get(d.tdra as usize), d.scale()) else { return };
        let (tb, st, tbs) = match css_pdsch(
            &mut self.demod,
            s.x,
            &CssArgs {
                k_ref: c0.k_rb0,
                n_riv: c0.n_rb,
                dmrs_rb0: c.c0_crb,
                fdra: d.fdra,
                row: (row.s, row.l),
                mcs: d.mcs,
                rv: 0,
                scale,
                rnti,
                type_a_pos: a.type_a_pos,
                slot: s.n,
                pci: a.pci,
                f0_hz: self.o.f0_hz,
                skip: &[],
            },
            None,
            &mut self.prof,
        ) {
            Ok((tb, st, tbs, _)) => (tb, st, tbs),
            // a false CRC match lands here as often as a real RAR that failed: count, do not gate
            Err(e) => {
                self.n.n_unknown += 1;
                say!(
                    "ra_candidate rnti=0x{rnti:04x} sfn={} slot={} corr={corr:.2} fdra={} tdra={} vrb_to_prb={} mcs={} tb_scaling={} {e}",
                    s.sfn,
                    s.n,
                    d.fdra,
                    d.tdra,
                    d.vrb_to_prb,
                    d.mcs,
                    d.tb_scaling
                );
                return;
            }
        };
        self.n.n_dci += 1;
        say!("dci rnti=0x{rnti:04x} fmt=1_0_ra {at} tdra={} mcs={} tb_scaling={}", d.tdra, d.mcs, d.tb_scaling);
        say!(
            "pdu rnti=0x{rnti:04x} sfn={} slot={} tbs={tbs} corr={:.2} snr_db={:.1} hex={}",
            s.sfn,
            s.n,
            st.dmrs_corr,
            st.snr_db,
            hex(&tb)
        );
        // RA-RNTI = 1 + s_id + 14 t_id + ...: t_id is the PRACH slot in the frame
        let t_id = ((rnti as u32 - 1) / 14) % 80;
        let prach_slot = now - ((now % 10 + 10 - t_id % 10) % 10);
        let r = match mac::parse_rar(&tb, &[]) {
            Ok(r) => r,
            Err(e) => {
                self.n.mac_errors += 1;
                say!("rar ra_rnti=0x{rnti:04x} parse=fail why={e}");
                return;
            }
        };
        let mut unusable = false;
        for x in &r.rars {
            self.n.rars += 1;
            let g = x.grant;
            let k2 = c.pusch.get(g.tdra as usize).map(|r| r.k);
            let delay = k2.map(|k| k + attach::MSG3_DELTA);
            say!(
                "rar ra_rnti=0x{rnti:04x} sfn={} slot={} rapid={} ta={} grant=0x{:07x} hop={} fdra={} tdra={} mcs={} tpc_db={} csi={} tc_rnti=0x{:04x} k2={} msg3_delay={} rar_after_prach={}",
                s.sfn,
                s.n,
                x.rapid,
                x.ta,
                x.grant_bits,
                g.hopping,
                g.fdra_for(c.n_ul),
                g.tdra,
                g.mcs,
                g.tpc_db(),
                g.csi,
                x.tc_rnti,
                k2.map_or("none".into(), |k| k.to_string()),
                delay.map_or("none".into(), |k| k.to_string()),
                now - prach_slot
            );
            let mut ours = false;
            if let Some(m) = self.sent.iter_mut().find(|m| {
                m.ta.is_none()
                    && m.ra_rnti == rnti
                    && x.rapid == m.preamble
                    && now > m.slot
                    && now - m.slot <= c.ra_window + 2
            }) {
                m.ta = Some(x.ta);
                ours = true;
                if let (Some(a), Some(cm)) = (self.ses.att.as_mut(), &self.ses.common) {
                    if let Err(e) = a.on_rar(now, x, cm) {
                        // §5.1.4: a RAR whose Msg3 cannot be sent ends the
                        // attempt; the backoff is drawn below, after its BI
                        self.att_err.push(e);
                        m.failed = true;
                        unusable = true;
                    }
                }
                ev!(now, "rar", "rapid={} ta={} tc_rnti=0x{:04x}", x.rapid, x.ta, x.tc_rnti);
                say!(
                    "prach_rar ra_rnti=0x{rnti:04x} rapid={} ta={} tc_rnti=0x{:04x} rar_after_prach={}",
                    x.rapid,
                    x.ta,
                    x.tc_rnti,
                    now - m.slot
                );
            }
            // attaching: follow only our own TC-RNTI. Another UE's RAR in
            // the same occasion (same RA-RNTI, another RAPID) is not ours to
            // decode: after its RRC reconfiguration, ciphered on SRB1, its
            // PDSCH settings are unknown here and its CRCs would fail.
            // --follow-others keeps the sniffer's view of every UE.
            if self.o.attach_on && !ours && !self.o.follow_others {
                say!("rar_other ra_rnti=0x{rnti:04x} rapid={} tc_rnti=0x{:04x}", x.rapid, x.tc_rnti);
                continue;
            }
            self.ues.entry(x.tc_rnti).or_insert(Ue {
                rapid: x.rapid,
                ta: x.ta,
                rar_slot: now,
                prach_slot,
                msg3_slot: now + delay.unwrap_or(0),
                ..Default::default()
            });
        }
        if let Some(b) = r.backoff {
            say!("rar ra_rnti=0x{rnti:04x} backoff={b}");
        }
        // TS 38.321 §5.1.4: a RAR for a preamble of ours still in its
        // window sets PREAMBLE_BACKOFF from its BI, or to 0 ms without one
        let ra_window = c.ra_window;
        if self.sent.iter().any(|m| m.ra_rnti == rnti && !m.failed && now > m.slot && now - m.slot <= ra_window + 2) {
            self.ra.on_rar(r.backoff);
        }
        if unusable {
            let wait = ra_failed(&mut self.ra, now);
            say!("ra_fail slot={now} cause=msg3-unbuildable backoff_wait={wait} hold_until={}", self.ra.hold_until());
            ev!(now, "ra_fail", "cause=msg3-unbuildable wait={wait}");
        }
    }

    /// The closing lines and the gate: true when it holds.
    fn end(&self, why: &str, stream: u64, timeouts: u64, ul: Option<&rue::rf::UlStats>) -> bool {
        let n = &self.n;
        for (rnti, u) in &self.ues {
            let rel = |x: Option<u32>| x.map_or("none".into(), |v| (v as i64 - u.rar_slot as i64).to_string());
            let k1s: BTreeSet<u8> = u.dl.iter().map(|d| d.1).collect();
            let k2s: BTreeSet<u32> = u.ul.iter().map(|d| d.1).collect();
            say!(
                "timing tc_rnti=0x{rnti:04x} rapid={} ta={} prach_to_rar={} rar_to_msg3={} rar_to_conres={} rar_to_setup={} dl_dci={} k1={:?} ul_dci={} k2={:?}",
                u.rapid,
                u.ta,
                u.rar_slot - u.prach_slot,
                u.msg3_slot - u.rar_slot,
                rel(u.conres),
                rel(u.setup),
                u.dl.len(),
                k1s,
                u.ul.len(),
                k2s
            );
        }
        say!(
            "end reason={why} stream={stream} slots={} dci={} rars={} ues={} unknown={} pdsch_fail={} pdsch_combined={} pdsch_alias={} pdsch_dup={} mac_errors={} rx_timeouts={timeouts} slow_slots={} max_lag_samples={} csi_meas={} dci_list={}",
            n.slots_seen,
            n.n_dci,
            n.rars,
            self.ues.len(),
            n.n_unknown,
            n.pdsch_fail,
            n.pdsch_combined,
            n.pdsch_alias,
            n.pdsch_dup,
            n.mac_errors,
            n.slow_slots,
            n.max_lag,
            n.csi_meas,
            n.n_list
        );
        let rar_ok = n.rars > 0;
        let conres_ok = self.ues.values().any(|u| u.conres.is_some());
        let mut pass = rar_ok && conres_ok && n.cg_ok && n.pdsch_fail == 0 && n.mac_errors == 0;
        if self.o.prach_n > 0 {
            let late = ul.map_or(0, |u| u.bursts_late.load(Ordering::Relaxed));
            let tx = ul.map_or(0, |u| u.bursts_sent.load(Ordering::Relaxed));
            let sent = &self.sent;
            let answered = sent.iter().filter(|m| m.ta.is_some()).count();
            let tas: Vec<String> = sent.iter().map(|m| m.ta.map_or("none".into(), |t| t.to_string())).collect();
            let ta_ok = sent.iter().all(|m| m.ta.is_some_and(|t| t <= self.o.ta_max));
            say!(
                "prach sent={} transmitted={tx} late={late} rars={answered} ta=[{}] ta_max={} error={}",
                sent.len(),
                tas.join(","),
                self.o.ta_max,
                self.prach_err.as_deref().unwrap_or("none")
            );
            pass = sent.len() == self.o.prach_n && late == 0 && ta_ok && n.mac_errors == 0 && self.prach_err.is_none();
        }
        if let Some(x) = &self.ses.att {
            for l in &x.log {
                say!("{l}");
            }
            for e in &self.att_err {
                say!("attach error={}", e.replace(' ', "_"));
            }
            let rel = |v: Option<u32>| v.map_or("none".into(), |v| v.to_string());
            say!(
                "attach end msg3={} msg3_retx={} conres={} lost={} setup={} complete={} acks={} nacks={} srs={} csis={} dropped={} ul_sent={} ul_late={} errors={} n_ta={} ul_alias={}",
                rel(x.msg3_slot),
                x.msg3_retx,
                rel(x.conres),
                x.lost,
                rel(x.setup.map(|s| s.0)),
                rel(x.complete),
                x.acks,
                x.nacks,
                x.srs,
                x.csis,
                x.dropped,
                self.tx.sent,
                self.tx.late,
                self.att_err.len(),
                x.ta,
                x.ul_alias
            );
            // the UE's own half of the connection-setup check; the gNB log holds the other half
            pass = x.connected() && self.tx.late == 0 && self.att_err.is_empty();
            let r = &x.rlc.counters;
            say!(
                "srb1 rlc_tx={} rlc_retx={} rlc_rx={} rlc_dropped={} status_tx={} status_rx={} poll_retx={} failed={} pdcp_integrity_fail={} dcch=[{}]",
                r.tx_pdus,
                r.retx_pdus,
                r.rx_pdus,
                r.rx_dropped,
                r.status_tx,
                r.status_rx,
                r.poll_retx,
                x.rlc.failed,
                x.pdcp.integrity_failures,
                self.ses.conn.seen.join(",")
            );
            for b in &x.drbs {
                let r = &b.rlc.counters;
                say!(
                    "drb lcid={} rlc_tx={} rlc_retx={} rlc_rx={} rlc_dropped={} status_tx={} status_rx={} failed={} pdcp_tx={} pdcp_rx_deliv={} pdcp_discarded={} reorder_expiries={} pdcp_control={}",
                    b.setup.lcid,
                    r.tx_pdus,
                    r.retx_pdus,
                    r.rx_pdus,
                    r.rx_dropped,
                    r.status_tx,
                    r.status_rx,
                    b.rlc.failed,
                    b.pdcp.tx_next(),
                    b.pdcp.rx_deliv(),
                    b.pdcp.discarded,
                    b.pdcp.reorder_expiries,
                    b.pdcp.control_pdus
                );
            }
        }
        if let Some(m) = &self.ses.mm {
            // The UE's half: NAS security up, and the AMF's InitialContextSetup
            // seen as the gNB's AS SecurityModeCommand
            let conn = &self.ses.conn;
            let as_smc = conn.seen.iter().any(|k| k == "securityModeCommand");
            let secured = matches!(m.state, State::Secured | State::Registered);
            say!("nas end state={:?} smc_ul_count={:?} as_smc={as_smc}", m.state, m.smc_ul_count);
            if let Some(r) = &m.pdu_request {
                let ip = m.session.as_ref().and_then(|s| s.ipv4).map_or("none".into(), dotted);
                say!("pdu end psi={} dnn={} session={} ipv4={ip}", r.psi, r.dnn, m.session.is_some());
            }
            if let Some(pg) = &self.pinger {
                say!("{}", pg.end());
            }
            if let Some(t) = &self.tunl {
                say!("{}", t.end());
            }
            say!(
                "rrc end as_secure={} reconfigurations={} master_cell_group={} released={} unhandled=[{}]",
                conn.as_secure,
                conn.reconfigurations,
                conn.master_cell_group.as_ref().map_or(0, Vec::len),
                conn.released,
                conn.unhandled.join(",")
            );
            pass = pass && secured && as_smc;
        }
        say!(
            "gate={} sib1={} rar_ok={rar_ok} conres_ok={conres_ok} setup_ok={} pdsch_fail={} mac_errors={}",
            if pass { "PASS" } else { "FAIL" },
            self.ses.cell.is_some(),
            n.cg_ok,
            n.pdsch_fail,
            n.mac_errors
        );
        pass
    }
}

/// A DL-SCH PDU's subPDUs: the `mac` line, contention resolution, and the
/// RRCSetup on CCCH. Returns the RRCSetup's transaction and dedicated
/// configuration for the attach.
fn mac_subs(
    subs: &[DlSub],
    ue: &mut Ue,
    here: Here,
    pci: u16,
    c: &Cell,
    dump: bool,
    cg_ok: &mut bool,
) -> Option<(u8, Result<attach::Dedicated, String>)> {
    let mut setup_info = None;
    let mut names = Vec::new();
    for sub in subs {
        match sub {
            DlSub::ConRes(id) => {
                names.push(format!("conres={}", hex(id)));
                ue.conres.get_or_insert(here.now);
            }
            DlSub::Ta { tag, ta } => names.push(format!("ta_cmd=tag{tag}:{ta}")),
            DlSub::Sdu { lcid, data } => {
                names.push(format!("sdu=lcid{lcid}:{}", data.len()));
                if *lcid == mac::LCID_CCCH {
                    if let Some(si) = rrc_ccch(data, ue, here, pci, c, dump, cg_ok) {
                        setup_info = Some(si);
                    }
                }
            }
            DlSub::Drx => names.push("drx".into()),
            DlSub::LongDrx => names.push("long_drx".into()),
            DlSub::Ce { lcid, data } => names.push(format!("ce=lcid{lcid}:{}", data.len())),
            DlSub::Padding(n) => names.push(format!("padding={n}")),
        }
    }
    say!("mac rnti=0x{:04x} sfn={} slot={} {}", here.rnti, here.sfn, here.n, names.join(" "));
    setup_info
}

/// A DL-CCCH message and its `rrc` line. An RRCSetup sets up what the
/// sniffer follows of the UE (its CSI-RS, its search spaces) and returns
/// the transaction and dedicated configuration for the attach.
fn rrc_ccch(
    data: &[u8],
    ue: &mut Ue,
    here: Here,
    pci: u16,
    c: &Cell,
    dump: bool,
    cg_ok: &mut bool,
) -> Option<(u8, Result<attach::Dedicated, String>)> {
    let Here { rnti, sfn, n, now } = here;
    let m = match rue::rrc::ccch::decode(data) {
        Ok(m) => m,
        Err(e) => {
            say!("rrc rnti=0x{rnti:04x} sfn={sfn} slot={n} decode=fail why={e}");
            return None;
        }
    };
    ev!(now, "rrc_ccch", "msg={}", m.kind);
    let mut line = format!("rrc rnti=0x{rnti:04x} sfn={sfn} slot={n} msg={}", m.kind);
    let mut setup_info = None;
    if let Some((tid, cg)) = &m.setup {
        *cg_ok = true;
        let st = cell_group::from_setup(cg, pci, c.dl_bwp_start, c.point_a);
        let ded = st.ded;
        let nzp_meas = ded.as_ref().ok().and_then(|d| d.csi_nzp).map(|id| format!("nzp{id}"));
        // occasions the CQI averages (one when the report restricts it)
        let csi_k = if ded.as_ref().is_ok_and(|d| d.csi_one_shot) { 1 } else { CSI_AVG_OCCASIONS };
        line += &match &ded {
            Ok(d) => format!(
                " pucch_set0={} sr={} set1={} csi={} ack_csi={} pusch_dmrs_pos={}",
                d.set0
                    .iter()
                    .map(|f| format!("prb{}:cs{}:sym{}+{}", f.prb[0], f.m0, f.first_sym, f.n_sym))
                    .collect::<Vec<_>>()
                    .join(","),
                d.sr.as_ref().map_or("none".into(), |(f, p, o)| format!(
                    "prb{}:cs{}:sym{}+{}:sl{p}+{o}",
                    f.prb[0], f.m0, f.first_sym, f.n_sym
                )),
                d.set1.len(),
                d.csi.as_ref().map_or("none".into(), |(f, p, o)| format!(
                    "prb{}+{}:sym{}+{}:sl{p}+{o}",
                    f.prb, f.n_prb, f.first_sym, f.n_sym
                )),
                d.ack_csi,
                d.add_pos
            ),
            Err(e) => format!(" ul_config=fail_{}", e.replace(' ', "_")),
        };
        setup_info = Some((*tid as u8, ded));
        ue.setup.get_or_insert(now);
        let ss: Vec<String> = st.search_spaces.iter().map(|(i, c, t)| format!("{i}:cs{c}:{t}")).collect();
        line += &format!(
            " transaction={tid} cellgroup=ok search_spaces={}",
            if ss.is_empty() { "none".into() } else { ss.join(",") }
        );
        if ue.csi.is_empty() {
            for (name, r) in st.csi_rs {
                match r {
                    Ok((r, x)) => {
                        line += &format!(
                            " {name}=sym{}:mask{:03x}:crb{}+{}:sl{}+{}",
                            x.l,
                            x.mask,
                            x.crbs.start,
                            x.crbs.len(),
                            r.period,
                            r.offset
                        );
                        if nzp_meas.as_deref() == Some(name.as_str()) {
                            line += &format!(" (cqi avg{csi_k})");
                            ue.csi_meas = Some((r.clone(), CsiAvg::new(csi_k)));
                        }
                        ue.csi.push((r, x));
                    }
                    Err(e) => line += &format!(" {name}=skip_{}", e.replace(' ', "_")),
                }
            }
        }
        match st.pdcch {
            Ok(sss) if ue.ded.is_empty() => {
                for (id, r) in sss {
                    match r {
                        Ok((x, sp)) => {
                            line += &format!(
                                " ss{}=cs{}:crb{}+{}:sym{}:cce{}:sl{}+{}:{:?}",
                                sp.id,
                                sp.coreset,
                                x.dmrs_rb0,
                                x.n_rb,
                                x.first_sym,
                                x.n_cce(),
                                sp.period,
                                sp.offset,
                                sp.cands
                            );
                            ue.ded.push((x, sp));
                        }
                        Err(e) => line += &format!(" ss{id}=skip_{}", e.replace(' ', "_")),
                    }
                }
            }
            Ok(_) => {}
            Err(e) => line += &format!(" pdcch_config=fail_{}", e.replace(' ', "_")),
        }
        if dump {
            for (p, x) in m.msg.leaves() {
                say!("field {p}={x}");
            }
            for (p, x) in cg.leaves() {
                say!("field cellGroupConfig.{p}={x}");
            }
        }
    }
    say!("{line}");
    setup_info
}

fn run() -> Result<ExitCode, String> {
    let mut a = Args::parse(std::env::args().skip(1), &["help", "dump", "attach", "recover", "follow-others"])?;
    if a.flag("help") {
        say!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let dump = a.flag("dump");
    let attach_on = a.flag("attach");
    let follow_others = a.flag("follow-others");
    let dir = a.opt("in")?.map(PathBuf::from);
    let dl = a.opt("dl")?;
    let ul_bind = a.opt("ul-bind")?;
    let lead: u64 = a.num("ul-lead", if attach_on { SAMPLES_PER_SLOT } else { 4 * SAMPLES_PER_SLOT })?;
    let timeout_ms: i32 = a.num("timeout-ms", 2000)?;
    let ms: Option<u64> = a.opt("ms")?.map(|v| rue::cli::parse_num(&v).ok_or("--ms: not a number")).transpose()?;
    let give_up_ms: u64 = a.num("give-up-ms", 5000)?;
    let min_corr: f32 = a.num("min-corr", 0.5)?;
    let dl_arfcn: u32 = a.num("dl-arfcn", 368500)?;
    let ssb_arfcn: u32 = a.num("ssb-arfcn", 368410)?;
    let prach_n: usize = a.num("prach", if attach_on { 3 } else { 0 })?;
    let ul_amp: f32 = a.num("ul-amp", 0.3)?;
    let ul_f0: Option<u64> = match a.opt("ul-f0-hz")?.as_deref() {
        None | Some("sib1") => None,
        Some(v) => Some(rue::cli::parse_num(v).ok_or("--ul-f0-hz: a number or sib1")?),
    };
    let msin = a.opt("msin")?.unwrap_or_else(|| "0000000042".into());
    // the UE's random choices come from its MSIN and --seed, not the wall
    // clock: the same run gives the same choices, another USIM other ones
    let seed: u64 = a.num("seed", 0)?;
    let mut rng = rue::rand::Rng::for_ue(&msin, seed);
    let random_id: u64 = match a.opt("random-id")? {
        Some(v) => rue::cli::parse_num(&v).ok_or("--random-id: not a number")?,
        None => rng.next_u64(),
    } & ((1 << 39) - 1);
    let dnn = a.opt("dnn")?;
    let sst: u8 = a.num("sst", 1)?;
    let ping_n: u16 = a.num("ping", 0)?;
    let ping_every: u32 = a.num("ping-every-ms", 100)?;
    let ping_dst = a.opt("ping-dst")?.unwrap_or("10.45.1.1".into());
    let ping_dst: [u8; 4] = ping_dst
        .split('.')
        .map(|o| o.parse::<u8>().ok())
        .collect::<Option<Vec<u8>>>()
        .and_then(|v| v.try_into().ok())
        .ok_or("--ping-dst: A.B.C.D")?;
    let tun_name = a.opt("tun")?;
    if let Some(p) = a.opt("events")? {
        let f = std::fs::File::create(&p).map_err(|e| format!("--events {p}: {e}"))?;
        EV.set(Some((f, String::new())));
    }
    let tun_mtu: u16 = a.num("tun-mtu", 1400)?;
    let tun_routes = a.all("tun-route");
    if tun_name.is_none() && (!tun_routes.is_empty()) {
        return Err("--tun-route goes with --tun".into());
    }
    if tun_name.is_some() && dnn.is_none() {
        return Err("--tun goes with --dnn".into());
    }
    if !(68..=9000).contains(&tun_mtu) {
        return Err("--tun-mtu: 68 to 9000".into());
    }
    let tunl = match tun_name {
        Some(n) => {
            let t = rue::tun::Tun::open(&n).map_err(|e| format!("--tun {n}: {e}"))?;
            say!("tun open dev={}", t.name);
            Some(TunLink {
                tun: t,
                mtu: tun_mtu,
                routes: tun_routes,
                src: None,
                old_src: None,
                cfg: None,
                cfg_ok: None,
                ul_pkts: 0,
                ul_bytes: 0,
                dl_pkts: 0,
                dl_bytes: 0,
                ul_skipped: 0,
                ul_held: 0,
                ul_full: 0,
                ul_no_rule: 0,
                ul_no_drb: 0,
                dl_err: 0,
                rd_err: 0,
            })
        }
        None => None,
    };
    let pinger = (ping_n > 0).then(|| Pinger {
        n: ping_n,
        every: ping_every,
        dst: ping_dst,
        src: None,
        next: 0,
        sent: BTreeMap::new(),
        got: BTreeMap::new(),
        dup: 0,
        other: 0,
    });
    let usim = match (a.opt("k")?, a.opt("opc")?, a.opt("op")?) {
        (Some(k), Some(o), None) => Some((hex16("k", &k)?, hex16("opc", &o)?)),
        (Some(k), None, Some(o)) => {
            let k = hex16("k", &k)?;
            Some((k, rue::sec::milenage::opc(&k, &hex16("op", &o)?)))
        }
        (None, None, None) => None,
        _ => return Err("--k goes with one of --opc, --op".into()),
    };
    let prach_pick = match a.opt("prach-index")? {
        Some(v) => Pick::parse(&v).map_err(|e| format!("--prach-index: {e}"))?,
        None if attach_on => Pick::Random,
        None => Pick::Fixed(41),
    };
    let prach_rms: f32 = a.num("prach-rms", 0.05)?;
    let prach_gap_ms: u32 = a.num("prach-gap-ms", if attach_on { 0 } else { 600 })?;
    let prach_start_ms: u64 = a.num("prach-start-ms", 0)?;
    let ta_offset_arg: Option<u64> = match a.opt("ta-offset-samples")?.as_deref() {
        None | Some("sib1") => None,
        Some(v) => Some(rue::cli::parse_num(v).ok_or("--ta-offset-samples: a number or sib1")?),
    };
    let ta_max: u16 = a.num("ta-max", 3)?;
    let recover = a.flag("recover");
    let recover_fresh = a.flag("recover-fresh");
    let q_out_db: f32 = a.num("rlm-qout-db", rue::rlm::Q_OUT_DB)?;
    let q_in_db: f32 = a.num("rlm-qin-db", rue::rlm::Q_IN_DB)?;
    // the old batch pause, still given by the lab's scripts: taken, ignored
    let _ = a.opt("ra-retry-ms")?;
    let prach_ramp_max_db: f32 = a.num("prach-ramp-max-db", 0.0)?;
    let pdcch_list: usize = a.num("pdcch-list", LIST_PER_SLOT)?;
    let pdcch_gate: Option<f32> =
        a.opt("pdcch-gate")?.map(|v| v.parse().map_err(|_| "--pdcch-gate: a number")).transpose()?;
    a.finish()?;
    if recover && !attach_on {
        return Err("--recover goes with --attach".into());
    }
    if recover_fresh && !recover {
        return Err("--recover-fresh goes with --recover".into());
    }
    if q_out_db >= q_in_db {
        return Err("--rlm-qout-db must be below --rlm-qin-db".into());
    }
    if prach_n > 0 && (ul_bind.is_none() || dl.is_none()) {
        return Err("--prach and --attach need --dl and --ul-bind".into());
    }
    let o = Opts {
        dump,
        attach_on,
        follow_others,
        recover,
        recover_fresh,
        min_corr,
        prach_n,
        ul_f0,
        random_id,
        msin,
        dnn,
        sst,
        usim,
        prach_rms,
        prach_gap_ms,
        prach_start_ms,
        ta_offset_arg,
        ta_max,
        q_out_db,
        q_in_db,
        prach_ramp_max_db,
        f0_hz: dl_arfcn as u64 * 5_000,
    };
    let (att, mm) = match attach_on {
        true => o.new_attach(random_id).map(|(a, m)| (Some(a), m))?,
        false => (None, None),
    };

    signal::install();
    let ctx = zmq::Context::new();
    let clock = Arc::new(StreamClock::default());
    let ul_stop = Arc::new(AtomicBool::new(false));
    let mut ul = None;
    if dir.is_some() && ul_bind.is_some() {
        return Err("--ul-bind is for --dl".into());
    }
    if let (Some(b), Some(_)) = (&ul_bind, &dl) {
        let u = serve_ul(&ctx, b, lead, lead.max(SAMPLES_PER_SLOT), clock.clone(), ul_stop.clone())
            .map_err(|e| format!("UL bind {b}: {e}"))?;
        say!("ul={} ul_lead={lead}", u.endpoint);
        ul = Some(u);
    }
    let k0 = ssb::k0_from_arfcn(dl_arfcn, ssb_arfcn)?;
    let mut rx = front::Rx::open(&ctx, dir.as_deref(), dl.as_deref(), timeout_ms, k0, clock.clone())?;
    say!("{}", rx.describe);
    let ms = ms.or(rx.live.then_some(10_000));
    let mut r = Run {
        tx: UlTx {
            serve: ul,
            clock: clock.clone(),
            lead,
            ta_offset: ta_offset_arg.unwrap_or(0),
            amp: ul_amp,
            sent: 0,
            late: 0,
        },
        o,
        ses: Session::new(att, mm),
        att_err: Vec::new(),
        pinger,
        tunl,
        demod: Demod::new(),
        acquired_at: None,
        ues: BTreeMap::new(),
        n: Counts::default(),
        last_sched: sched_ns(),
        wraps: 0,
        last_sfn: None,
        prach_ta_done: false,
        prach_wave: None,
        ra: Ra::new(rng, prach_pick),
        sent: Vec::new(),
        prach_err: None,
        prof: Prof::default(),
        search: Search::new(pdcch_list),
        cands: Vec::new(),
        css_at: Vec::new(),
        ra_cands: Vec::new(),
    };
    r.search.min_corr = pdcch_gate;
    let mut acq: Option<Acq> = None;
    let mut why = "end_of_stream";
    while !signal::STOP.load(Ordering::Relaxed) {
        let t_rx = Instant::now();
        let got = rx.recv()?;
        r.prof.rx += t_rx.elapsed();
        match got {
            Recv::Block => {}
            Recv::End => break,
            Recv::Timeout => {
                // The request stays out (rf::ZmqRx), so no samples are
                // lost; say so when it happens, not only in the end line.
                say!("rx_timeout n={} pos={}", rx.timeouts, rx.cs.pos());
                continue;
            }
        }
        let t_search = Instant::now();
        rx.push();
        r.prof.search += t_search.elapsed();
        for l in rx.cs.log.drain(..) {
            if !l.starts_with("ssb ") {
                say!("{l}");
            }
        }
        out_flush();
        if acq.is_none() && r.acquired_at.is_none() && rx.cs.pos() >= give_up_ms * SRATE / 1000 {
            why = "no_cell";
            break;
        }
        if let Some(c) = if acq.is_none() { rx.acquire()? } else { None } {
            let c0 = c.c0;
            say!("coreset0 k_rb0={} n_rb={} n_sym={} n_cce={} pci={}", c0.k_rb0, c0.n_rb, c0.n_sym, c0.n_cce(), c.pci);
            r.acquired_at = Some(rx.cs.pos());
            acq = Some(Acq {
                t0: c.t0,
                pci: c.pci,
                type_a_pos: c.type_a_pos,
                ssb_crb_k: c.k0 - c.k_ssb as i32,
                t0_cands: TYPE0_AL
                    .iter()
                    .flat_map(|&(al, m)| pdcch::css_candidates(c0.n_cce(), al, m).into_iter().map(move |c| (al, c)))
                    .collect(),
                c0,
            });
        }
        let Some(a) = &acq else { continue };
        while let Some(s) = rx.slots.next_slot() {
            r.slot(&s, a)?;
            out_flush();
        }
        if let (Some(at), Some(ms)) = (r.acquired_at, ms) {
            if rx.cs.pos() - at >= ms * SRATE / 1000 {
                why = "duration";
                break;
            }
        }
    }
    if signal::STOP.load(Ordering::Relaxed) {
        why = "signal";
    }
    ul_stop.store(true, Ordering::Relaxed);
    let ul = r.tx.serve.take().map(|u| {
        let _ = u.thread.join();
        u.stats
    });
    let pass = r.end(why, rx.cs.pos(), rx.timeouts, ul.as_deref());
    Ok(if pass { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

#[cfg(test)]
mod tests {
    /// Only an unanswered preamble, on its RA-RNTI, inside its window.
    #[test]
    fn awaits_rar() {
        let m = super::Sent { slot: 100, ra_rnti: 0x39, preamble: 5, ta: None, failed: false };
        assert!(m.awaits(101, 0x39, 10) && m.awaits(112, 0x39, 10));
        assert!(!m.awaits(100, 0x39, 10) && !m.awaits(99, 0x39, 10) && !m.awaits(113, 0x39, 10));
        assert!(!m.awaits(103, 0x3a, 10));
        assert!(!super::Sent { ta: Some(1), ..m }.awaits(103, 0x39, 10));
        let m = super::Sent { slot: 100, ra_rnti: 0x39, preamble: 5, ta: None, failed: true };
        assert!(!m.awaits(103, 0x39, 10));
    }

    #[test]
    #[ignore]
    fn bench_hex() {
        let b: Vec<u8> = (0..1750u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let old = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
        use super::hex;
        assert_eq!(hex(&b), old(&b));
        assert_eq!(hex(&[0, 15, 16, 255]), "000f10ff");
        let n = 2000;
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(old(std::hint::black_box(&b)));
        }
        let a = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(hex(std::hint::black_box(&b)));
        }
        let c = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        println!("bench hex bytes=1750 old_us={a:.1} new_us={c:.1}");
    }
}
