// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
// rue-sib1: SIB1 decode. Acquire the cell (as rue-cellsearch), then cut the
// stream into slots and blind-decode DCI 1_0 with CRC scrambled by SI-RNTI
// in the Type0-PDCCH CSS of CORESET#0, decode the SIB1 PDSCH and the
// SIB1 message. Reads a capture (--in) or the live DL of a broker UE slot
// (--dl, answering the UL with zeros like rue-capture). Prints key=value
// lines; exit 0 when the gate holds.

use rue::cli::Args;
use rue::front::{self, Recv};
use rue::iq::SAMPLES_PER_SLOT;
use rue::phy::ofdm::Demod;
use rue::phy::pdcch::{self, CoresetGrid, Dci10Si, SI_RNTI, TYPE0_AL};
use rue::phy::pdsch::{self, CssArgs, CssRx};
use rue::phy::ssb;
use rue::rf::{serve_ul_zeros, StreamClock};
use rue::{signal, zmq};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const USAGE: &str = "\
usage: rue-sib1 (--in DIR | --dl ADDR [--ul-bind ADDR] [--ul-lead N] [--timeout-ms MS])
                [--ms MS] [--give-up-ms MS] [--need N] [--all-slots] [--expect HEX]
                [--dump] [--dl-arfcn N] [--ssb-arfcn N]
       rue-sib1 --decode HEX

  --in DIR        a rue-capture directory (manifest.txt + iq.cf32)
  --dl ADDR       live: the broker's DL bind for this UE slot
  --ul-bind ADDR  live: bind a REP and answer the UL with zeros up to
                  RX position + lead (default lead 46080 = 4 ms)
  --ms MS         stop after this much stream once the cell is acquired
                  (default: the whole capture; live 10000)
  --give-up-ms MS stop when no cell after this much stream (default 5000)
  --need N        SIB1s with CRC ok the gate needs (default 50)
  --all-slots     search every slot, not only the Type0 occasions
  --expect HEX    the SIB1 bytes expected (from the gNB MAC pcap), for diagnosis
  --dump          print every decoded SIB1 field (field path=value) the first time
  --decode HEX    decode one BCCH-DL-SCH transport block and print its fields

The gate: at least --need SIB1s with CRC ok, no CRC failure, the SIB1s
evenly spaced (no occasion lost between them), all with the same bytes,
and the message decodes as SIB1.";

const SRATE: u64 = rue::iq::BASE_SRATE;

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("rue-sib1: {e}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let mut a = Args::parse(std::env::args().skip(1), &["help", "all-slots", "dump"])?;
    if a.flag("help") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(h) = a.opt("decode")? {
        a.finish()?;
        let sum = report(&parse_hex(&h)?, true)?;
        return Ok(if sum.is_some() { ExitCode::SUCCESS } else { ExitCode::from(1) });
    }
    let dump = a.flag("dump");
    let dir = a.opt("in")?.map(PathBuf::from);
    let dl = a.opt("dl")?;
    let ul_bind = a.opt("ul-bind")?;
    let lead: u64 = a.num("ul-lead", 4 * SAMPLES_PER_SLOT)?;
    let timeout_ms: i32 = a.num("timeout-ms", 2000)?;
    let ms: Option<u64> = a.opt("ms")?.map(|v| rue::cli::parse_num(&v).ok_or("--ms: not a number")).transpose()?;
    let give_up_ms: u64 = a.num("give-up-ms", 5000)?;
    let need: usize = a.num("need", 50)?;
    let all_slots = a.flag("all-slots");
    let expect: Option<Vec<u8>> = a.opt("expect")?.map(|h| parse_hex(&h)).transpose()?;
    let dl_arfcn: u32 = a.num("dl-arfcn", 368500)?;
    let ssb_arfcn: u32 = a.num("ssb-arfcn", 368410)?;
    a.finish()?;
    // 5 kHz raster below 3 GHz (TS 38.104 5.4.2.1); the gNB centres the carrier on dl_arfcn
    let f0_hz = dl_arfcn as u64 * 5_000;

    signal::install();
    let ctx = zmq::Context::new();
    let clock = Arc::new(StreamClock::default());
    let ul_stop = Arc::new(AtomicBool::new(false));
    let mut ul = None;
    if let Some(b) = &ul_bind {
        if dir.is_some() {
            return Err("--ul-bind is for --dl".into());
        }
        if dl.is_some() {
            let u = serve_ul_zeros(&ctx, b, lead, lead.max(SAMPLES_PER_SLOT), clock.clone(), ul_stop.clone())
                .map_err(|e| format!("UL bind {b}: {e}"))?;
            println!("ul_zeros={} ul_lead={lead}", u.endpoint);
            ul = Some(u);
        }
    }
    let k0 = ssb::k0_from_arfcn(dl_arfcn, ssb_arfcn)?;
    let mut rx = front::Rx::open(&ctx, dir.as_deref(), dl.as_deref(), timeout_ms, k0, clock)?;
    println!("{}", rx.describe);
    let ms = ms.or(rx.live.then_some(10_000));
    let mut demod = Demod::new();
    let mut setup: Option<front::Cell0> = None;
    let (mut occasions, mut found, mut slots_seen, mut sib1_ok) = (0usize, 0usize, 0usize, 0usize);
    let (mut decoded_ok, mut crc_fail, mut variants) = (0usize, 0usize, 0usize);
    let mut sib1_summary: Option<String> = None;
    // frame distance between consecutive SIB1s (sfn mod 1024), count of each
    let mut spacing: std::collections::BTreeMap<u32, usize> = Default::default();
    let mut last_frame: Option<u32> = None;
    let mut last_sib1: Option<Vec<u8>> = None;
    let mut acquired_at: Option<u64> = None;
    let mut why = "end_of_stream";
    let out = io::stdout();
    while !signal::STOP.load(Ordering::Relaxed) {
        match rx.recv()? {
            Recv::Block => {}
            Recv::End => break,
            Recv::Timeout => continue,
        }
        rx.push();
        {
            let mut o = out.lock();
            for l in rx.cs.log.drain(..) {
                if !l.starts_with("ssb ") {
                    let _ = writeln!(o, "{l}");
                }
            }
            let _ = o.flush();
        }
        if setup.is_none() && acquired_at.is_none() && rx.cs.pos() >= give_up_ms * SRATE / 1000 {
            why = "no_cell";
            break;
        }
        if setup.is_none() {
            if let Some(c) = rx.acquire()? {
                println!(
                    "coreset0 k_rb0={} n_rb={} n_sym={} first_sym={} n_cce={} type0_n0={} sfn_parity={} k_ssb={}",
                    c.c0.k_rb0,
                    c.c0.n_rb,
                    c.c0.n_sym,
                    c.c0.first_sym,
                    c.c0.n_cce(),
                    c.t0.n0,
                    c.t0.sfn_parity,
                    c.k_ssb
                );
                acquired_at = Some(rx.cs.pos());
                setup = Some(c);
            }
        }
        let Some(front::Cell0 { c0, t0, pci, type_a_pos, .. }) = &setup else { continue };
        let a_bits = pdcch::dci10_css_bits(c0.n_rb);
        while let Some(s) = rx.slots.next_slot() {
            slots_seen += 1;
            if !all_slots && !t0.monitors(s.sfn, s.n) {
                continue;
            }
            occasions += 1;
            let Some(g) = CoresetGrid::load(&mut demod, s.x, c0) else { continue };
            let mut best_corr = 0f32;
            let mut hit = None;
            'al: for &(al, m_l) in &TYPE0_AL {
                let code = pdcch::dci_code(a_bits, al);
                for cce0 in pdcch::css_candidates(c0.n_cce(), al, m_l) {
                    let (f, corr) = g.try_candidate(c0, &code, s.n, al, cce0, SI_RNTI, 0, *pci);
                    best_corr = best_corr.max(corr);
                    if f.is_some() {
                        hit = f;
                        break 'al;
                    }
                }
            }
            match hit {
                Some(f) => {
                    found += 1;
                    let d = Dci10Si::parse(&f.bits, c0.n_rb).expect("size");
                    let (rb, len) = pdcch::riv_decode(d.fdra, c0.n_rb).unwrap_or((usize::MAX, 0));
                    println!(
                        "dci sfn={} slot={} pos={} al={} cce={} rb_start={rb} n_rb={len} tdra={} vrb_prb={} mcs={} rv={} si={} corr={:.2} snr_db={:.1}",
                        s.sfn, s.n, s.pos, f.al, f.cce0, d.tdra, d.vrb_to_prb, d.mcs, d.rv, d.si_indicator, f.dmrs_corr, f.snr_db
                    );
                    match sib1_pdsch(&mut demod, s.x, c0, &d, rb, len, *type_a_pos, s.n, *pci, f0_hz, expect.as_deref())
                    {
                        Ok((tb, st, tbs)) => {
                            sib1_ok += 1;
                            let hex: String = tb.iter().map(|b| format!("{b:02x}")).collect();
                            println!(
                                "sib1 sfn={} slot={} tbs={tbs} crc=ok corr={:.2} snr_db={:.1} same={} hex={hex}",
                                s.sfn,
                                s.n,
                                st.dmrs_corr,
                                st.snr_db,
                                last_sib1.as_ref().map_or("first", |p| if *p == tb { "yes" } else { "no" })
                            );
                            if let Some(p) = last_frame {
                                *spacing.entry((s.sfn as u32 + 1024 - p) % 1024).or_default() += 1;
                            }
                            last_frame = Some(s.sfn as u32);
                            if last_sib1.as_ref() != Some(&tb) {
                                variants += 1;
                                match report(&tb, dump) {
                                    Ok(Some(sum)) => {
                                        decoded_ok += 1;
                                        sib1_summary = Some(sum);
                                    }
                                    Ok(None) => {}
                                    Err(e) => println!("sib1_decode fail why={e}"),
                                }
                            }
                            last_sib1 = Some(tb);
                        }
                        Err(e) => {
                            crc_fail += 1;
                            println!("sib1 sfn={} slot={} crc=fail why={e}", s.sfn, s.n)
                        }
                    }
                }
                None if !all_slots || best_corr > 0.3 => {
                    println!("miss sfn={} slot={} best_corr={best_corr:.2}", s.sfn, s.n)
                }
                None => {}
            }
        }
        if let (Some(at), Some(ms)) = (acquired_at, ms) {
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
    if let Some(u) = ul {
        let _ = u.thread.join();
    }
    println!(
        "end reason={why} stream={} slots={slots_seen} occasions={occasions} dci={found} sib1_ok={sib1_ok} crc_fail={crc_fail} variants={variants} decoded={decoded_ok} rx_timeouts={}",
        rx.cs.pos(),
        rx.timeouts
    );
    let sp: Vec<String> = spacing.iter().map(|(d, n)| format!("{d}x{n}")).collect();
    println!("sib1_spacing_frames={}", if sp.is_empty() { "none".into() } else { sp.join(",") });
    if let Some(s) = &sib1_summary {
        println!("summary {s}");
    }
    let count_ok = sib1_ok >= need;
    let crc_ok = crc_fail == 0;
    let even = spacing.len() <= 1;
    let same = variants == 1;
    let decode_ok = decoded_ok == 1 && sib1_summary.is_some();
    let pass = count_ok && crc_ok && even && same && decode_ok;
    println!(
        "gate={} sib1_ok={sib1_ok} need={need} count_ok={count_ok} crc_ok={crc_ok} even={even} same={same} decode_ok={decode_ok}",
        if pass { "PASS" } else { "FAIL" }
    );
    Ok(if pass { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// Decode the SIB1 PDSCH a DCI 1_0 (SI-RNTI) points at, in the same slot
/// (K0 = 0 in every default TDRA type A row). Returns the TB bytes.
#[allow(clippy::too_many_arguments)]
fn sib1_pdsch(
    demod: &mut Demod,
    x: &[rue::phy::cplx::C32],
    c0: &pdcch::Coreset,
    d: &Dci10Si,
    rb_start: usize,
    n_rb: usize,
    type_a_pos: u8,
    slot: usize,
    pci: u16,
    f0_hz: u64,
    expect: Option<&[u8]>,
) -> Result<(Vec<u8>, pdsch::RxStats, usize), String> {
    if n_rb == 0 || rb_start + n_rb > c0.n_rb {
        return Err("fdra".into());
    }
    let t = pdsch::default_a(d.tdra, type_a_pos).ok_or("tdra row is not type A")?;
    if t.k0 != 0 {
        return Err("k0".into());
    }
    let r = pdsch::css_receive(
        demod,
        x,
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
            type_a_pos,
            slot,
            pci,
            f0_hz,
            skip: &[],
        },
    )?;
    let CssRx { llr, st, dl, .. } = r;
    let (tbs, qm) = (dl.tbs, dl.qm);
    let Some(bits) = dl.decode(&llr, rue::phy::pdsch::max_iter()) else {
        let mut why = format!("crc corr={:.2} snr_db={:.1} tbs={tbs} g={}", st.dmrs_corr, st.snr_db, llr.len());
        if let Some(e) = expect.filter(|e| e.len() * 8 == tbs) {
            // how many coded bits the expected TB would agree with
            let tb: Vec<u8> = e.iter().flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1)).collect();
            let coded = dl.encode(&tb, llr.len());
            let agree = coded.iter().zip(&llr).filter(|(&c, &l)| (l < 0.0) == (c == 1)).count();
            why += &format!(" expect_agree={agree}/{}", llr.len());
            let per_sym = 12 * n_rb * qm;
            let by: Vec<String> = coded
                .chunks(per_sym)
                .zip(llr.chunks(per_sym))
                .map(|(c, l)| c.iter().zip(l).filter(|(&c, &l)| (l < 0.0) == (c == 1)).count().to_string())
                .collect();
            why += &format!(" per_symbol={}", by.join(","));
        }
        return Err(why);
    };
    Ok((pdsch::to_bytes(&bits), st, tbs))
}

/// Decode a BCCH-DL-SCH TB and print `sib1_fields ...` (and every leaf
/// as `field path=value` when `all`). Ok(Some(summary)) if it was a SIB1.
fn report(tb: &[u8], all: bool) -> Result<Option<String>, String> {
    let (v, sum) = rue::rrc::sib1::decode(tb)?;
    if all {
        for (p, x) in v.leaves() {
            println!("field {p}={x}");
        }
    }
    let Some(s) = sum else {
        println!("sib1_fields none");
        return Ok(None);
    };
    let sum = format!(
        "plmn={} tac={} prach_config_index={} msg1_frequency_start={} zero_correlation_zone={} root_sequence={}:{}",
        s.plmn,
        s.tac,
        s.prach_config_index,
        s.msg1_frequency_start,
        s.zero_correlation_zone,
        s.root_sequence.0,
        s.root_sequence.1
    );
    println!("sib1_fields {sum}");
    Ok(Some(sum))
}

fn parse_hex(h: &str) -> Result<Vec<u8>, String> {
    let h: String = h.chars().filter(|c| !c.is_whitespace()).collect();
    if !h.len().is_multiple_of(2) {
        return Err("--expect: odd length".into());
    }
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|_| "--expect: not hex".into()))
        .collect()
}
