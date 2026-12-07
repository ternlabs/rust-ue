// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
// rue-cellsearch: cell search. Find the cell (PSS, SSS), decode the PBCH and
// MIB, derive frame timing, then track every SSB and check CRC, SFN step,
// MIB and timing. Reads a capture (--in) or the live DL of a broker UE slot
// (--dl, answering the UL with zeros like rue-capture). Prints key=value
// lines; exit 0 when the gate holds.

use rue::capture::{Manifest, DATA_FILE};
use rue::cli::Args;
use rue::iq::SAMPLES_PER_SLOT;
use rue::phy::cellsearch::{CellSearch, Config};
use rue::phy::cplx::from_cf32;
use rue::phy::ssb;
use rue::rf::{serve_ul_zeros, FileRx, RxSource, StreamClock, ZmqRx};
use rue::{signal, zmq};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const USAGE: &str = "\
usage: rue-cellsearch (--in DIR | --dl ADDR [--ul-bind ADDR] [--ul-lead N]
                      [--timeout-ms MS]) [--ms MS] [--give-up-ms MS]
                      [--dl-arfcn N] [--ssb-arfcn N] [--k0-span N]
                      [--search-ms MS] [--pci N] [--need N] [--max-slot-us US]

  --in DIR        a rue-capture directory (manifest.txt + iq.cf32)
  --dl ADDR       live: the broker's DL bind for this UE slot
  --ul-bind ADDR  live: bind a REP and answer the UL with zeros up to
                  RX position + lead (default lead 46080 = 4 ms)
  --ms MS         stop after this much stream once the cell is acquired
                  (default: the whole capture; live 10000)
  --give-up-ms MS stop when no cell after this much stream (default 5000)
  --dl-arfcn N    carrier centre ARFCN, DC of the stream (default 368500)
  --ssb-arfcn N   SSB ARFCN (default 368410)
  --k0-span N     also search k0 +-N subcarriers (default 0)
  --search-ms MS  search window (default 20)
  --pci N         expected PCI; the gate fails on another
  --need N        consecutive good SSBs the gate needs (default 100)
  --max-slot-us U mean CPU per slot the gate allows (default 1000)";

const SRATE: u64 = rue::iq::BASE_SRATE;

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("rue-cellsearch: {e}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// CPU time of this thread, ns, from the scheduler's account (no wall clock).
fn cpu_ns() -> u64 {
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok()))
        .unwrap_or(0)
}

fn opt_num<T: std::str::FromStr>(a: &mut Args, k: &str) -> Result<Option<T>, String> {
    a.opt(k)?.map(|v| rue::cli::parse_num(&v).ok_or(format!("--{k}: not a number"))).transpose()
}

fn run() -> Result<ExitCode, String> {
    let mut a = Args::parse(std::env::args().skip(1), &["help"])?;
    if a.flag("help") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let dir = a.opt("in")?.map(PathBuf::from);
    let dl = a.opt("dl")?;
    let ul_bind = a.opt("ul-bind")?;
    let lead: u64 = a.num("ul-lead", 4 * SAMPLES_PER_SLOT)?;
    let timeout_ms: i32 = a.num("timeout-ms", 2000)?;
    let ms: Option<u64> = opt_num(&mut a, "ms")?;
    let give_up_ms: u64 = a.num("give-up-ms", 5000)?;
    let dl_arfcn: u32 = a.num("dl-arfcn", 368500)?;
    let ssb_arfcn: u32 = a.num("ssb-arfcn", 368410)?;
    let span: i32 = a.num("k0-span", 0)?;
    let search_ms: u64 = a.num("search-ms", 20)?;
    let want_pci: Option<u16> = opt_num(&mut a, "pci")?;
    let need: usize = a.num("need", 100)?;
    let max_slot_us: f64 = a.num("max-slot-us", 1000.0)?;
    a.finish()?;

    signal::install();
    let ctx = zmq::Context::new();
    let clock = Arc::new(StreamClock::default());
    let ul_stop = Arc::new(AtomicBool::new(false));
    let mut ul = None;
    let (mut src, live): (Box<dyn RxSource>, bool) = match (&dir, &dl) {
        (Some(d), None) => {
            if ul_bind.is_some() {
                return Err("--ul-bind is for --dl".into());
            }
            let m = Manifest::read(d).map_err(|e| format!("{}: {e}", d.display()))?;
            if m.get("format") != Some("cf32") || m.get_u64("srate").ok() != Some(SRATE) {
                return Err("rue-cellsearch reads cf32 captures at 11.52 Msps only".into());
            }
            println!("source=file start_pos={}", m.get_u64("start_pos").unwrap_or(0));
            let f = FileRx::open(&d.join(DATA_FILE), SAMPLES_PER_SLOT as usize).map_err(|e| e.to_string())?;
            (Box::new(f), false)
        }
        (None, Some(addr)) => {
            if let Some(b) = &ul_bind {
                let u = serve_ul_zeros(&ctx, b, lead, lead.max(SAMPLES_PER_SLOT), clock.clone(), ul_stop.clone())
                    .map_err(|e| format!("UL bind {b}: {e}"))?;
                println!("ul_zeros={} ul_lead={lead}", u.endpoint);
                ul = Some(u);
            }
            println!("source=live dl={addr}");
            (Box::new(ZmqRx::connect(&ctx, addr, timeout_ms).map_err(|e| format!("DL {addr}: {e}"))?), true)
        }
        _ => return Err("give one of --in or --dl".into()),
    };
    let ms = ms.or(live.then_some(10_000));

    let k0 = ssb::k0_from_arfcn(dl_arfcn, ssb_arfcn)?;
    let cfg = Config {
        k0s: (k0 - span..=k0 + span).collect(),
        search_samples: (search_ms * SRATE / 1000) as usize,
        threshold: 0.25,
    };
    println!("k0={k0} k0_span={span} search_ms={search_ms}");
    let mut cs = CellSearch::new(cfg);
    let (mut push_ns, mut slot_max_ns, mut timeouts, mut held_max) = (0u64, 0u64, 0u64, 0usize);
    let mut acquired_at: Option<u64> = None;
    let mut why = "end_of_stream";
    let out = io::stdout();
    while !signal::STOP.load(Ordering::Relaxed) {
        let block = match src.next_block() {
            Ok(Some(b)) => from_cf32(b),
            Ok(None) => break,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                timeouts += 1;
                continue;
            }
            Err(e) => return Err(format!("rx: {e}")),
        };
        clock.advance(block.len() as u64);
        let t = cpu_ns();
        cs.push(&block);
        let dt = cpu_ns() - t;
        push_ns += dt;
        slot_max_ns = slot_max_ns.max(dt);
        held_max = held_max.max(cs.held());
        {
            let mut o = out.lock();
            for l in cs.log.drain(..) {
                let _ = writeln!(o, "{l}");
            }
            let _ = o.flush();
        }
        let pos = cs.pos();
        if acquired_at.is_none() && cs.tracking() {
            acquired_at = Some(pos);
        }
        match (acquired_at, ms) {
            (Some(at), Some(ms)) if pos - at >= ms * SRATE / 1000 => {
                why = "duration";
                break;
            }
            (None, _) if pos >= give_up_ms * SRATE / 1000 => {
                why = "no_cell";
                break;
            }
            _ => {}
        }
    }
    if signal::STOP.load(Ordering::Relaxed) {
        why = "signal";
    }
    ul_stop.store(true, Ordering::Relaxed);
    let (ul_req, ul_tx) = match ul {
        Some(u) => {
            let st = u.stats.clone();
            let _ = u.thread.join();
            (st.requests.load(Ordering::Relaxed), st.tx_total.load(Ordering::Relaxed))
        }
        None => (0, 0),
    };
    let s = &cs.stats;
    let slots = cs.pos() as f64 / SAMPLES_PER_SLOT as f64;
    let per_slot_us = push_ns as f64 / 1000.0 / slots.max(1.0);
    println!(
        "end reason={why} stream={} slots={slots:.0} acquired_at={} rx_timeouts={timeouts} ul_requests={ul_req} ul_tx={ul_tx} held_max={held_max}",
        cs.pos(),
        acquired_at.map_or("none".into(), |v| v.to_string())
    );
    println!("ssb_indices={:?} ssb_period_ms={}", cs.ssb_indices, cs.ssb_period_ms);
    println!(
        "track searches={} silent_windows={} acquisitions={} losses={} ssbs={} good={} crc_fail={} sfn_err={} mib_err={} timing_err={} longest_run={}",
        s.searches, s.silent_windows, s.acquisitions, s.losses, s.total, s.good, s.crc_fail, s.sfn_err, s.mib_err, s.timing_err, s.longest_run
    );
    println!(
        "track snr_db_min={:.1} snr_db_mean={:.1} timing_max_abs={} timing_mean_abs={:.2}",
        if s.good > 0 { s.snr_min } else { f32::NAN },
        s.snr_sum / s.good.max(1) as f32,
        s.timing_max_abs,
        s.timing_sum_abs as f64 / s.total.max(1) as f64
    );
    println!("cpu per_slot_us={per_slot_us:.1} block_max_us={} total_ms={}", slot_max_ns / 1000, push_ns / 1_000_000);
    let pci = cs.acquired.as_ref().map(|a| a.pci);
    let pci_ok = pci.is_some() && want_pci.is_none_or(|p| Some(p) == pci);
    let run_ok = s.longest_run >= need;
    let cpu_ok = per_slot_us <= max_slot_us;
    let pass = pci_ok && run_ok && cpu_ok;
    println!(
        "gate={} pci={} pci_ok={pci_ok} run_ok={run_ok} need={need} cpu_ok={cpu_ok} max_slot_us={max_slot_us}",
        if pass { "PASS" } else { "FAIL" },
        pci.map_or("none".into(), |p| p.to_string())
    );
    Ok(if pass { ExitCode::SUCCESS } else { ExitCode::from(1) })
}
