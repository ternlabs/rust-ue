// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
// rue-capture: take a UE slot on the broker, receive its DL, answer its UL
// with zeros, and save part of the DL stream with a manifest.

use rue::capture::{capture, CaptureConfig, Counters, Manifest};
use rue::cli::Args;
use rue::iq::{BASE_SRATE, SAMPLES_PER_SLOT};
use rue::rf::{serve_ul_zeros, StreamClock, ZmqRx};
use rue::{signal, zmq};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const USAGE: &str = "\
usage: rue-capture --dl ADDR [--ul-bind ADDR] [--ul-lead SAMPLES]
                   [--skip SAMPLES] (--ms MS | --samples N) [--srate SPS]
                   [--out DIR] [--idle] [--timeout-ms MS] [--meta KEY=VALUE]...

  --dl ADDR        the broker's DL bind for this UE slot (REQ connects to it)
  --ul-bind ADDR   bind a REP here and answer the broker's UL requests with
                   zeros up to RX position + lead (omit: no UL socket)
  --ul-lead N      UL lead in samples (default 46080 = 4 ms)
  --skip N         samples received before the first one saved (default 0)
  --ms / --samples how much to save (0 = save nothing)
  --out DIR        capture directory: iq.cf32 + manifest.txt (+ end.txt)
  --idle           after saving, keep the slot (receive and discard) until
                   SIGTERM/SIGINT
  --meta K=V       extra manifest entries (gnb commit, config hash, ...)

Prints `rue-capture: end ...` with the process totals on exit.";

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("rue-capture: {e}");
            if e.starts_with("usage") || e.contains("--") {
                eprintln!("{USAGE}");
            }
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let mut a = Args::parse(std::env::args().skip(1), &["idle", "help"])?;
    if a.flag("help") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let dl = a.req("dl")?;
    let ul_bind = a.opt("ul-bind")?;
    let lead: u64 = a.num("ul-lead", 4 * SAMPLES_PER_SLOT)?;
    let skip: u64 = a.num("skip", 0)?;
    let srate: u64 = a.num("srate", BASE_SRATE)?;
    let save = match (a.opt("ms")?, a.opt("samples")?) {
        (Some(ms), None) => rue::cli::parse_num::<u64>(&ms).ok_or("--ms is not a number")? * srate / 1000,
        (None, Some(n)) => rue::cli::parse_num::<u64>(&n).ok_or("--samples is not a number")?,
        (None, None) => return Err("one of --ms or --samples is required".into()),
        (Some(_), Some(_)) => return Err("give --ms or --samples, not both".into()),
    };
    let out = a.opt("out")?.map(PathBuf::from);
    let idle = a.flag("idle");
    let timeout_ms: i32 = a.num("timeout-ms", 2000)?;
    let metas = a.all("meta");
    a.finish()?;
    if save > 0 && out.is_none() {
        return Err("saving needs --out".into());
    }

    let mut m = Manifest::default();
    let e = |r: std::io::Result<()>| r.map_err(|e| e.to_string());
    e(m.set("format", "cf32"))?;
    e(m.set("byte_order", if cfg!(target_endian = "little") { "le" } else { "be" }))?;
    e(m.set("srate", srate))?;
    e(m.set("start_pos", skip))?;
    e(m.set("samples", save))?;
    e(m.set("source", &dl))?;
    e(m.set("ul_bind", ul_bind.as_deref().unwrap_or("none")))?;
    e(m.set("ul_lead", lead))?;
    e(m.set("tool", concat!("rust-ue ", env!("CARGO_PKG_VERSION"))))?;
    e(m.set("tool_rev", option_env!("RUE_REV").unwrap_or("unknown")))?;
    e(m.set("created_unix", now_unix()))?;
    for kv in &metas {
        let (k, v) = kv.split_once('=').ok_or_else(|| format!("--meta {kv:?} is not KEY=VALUE"))?;
        if m.get(k).is_some() {
            return Err(format!("--meta {k} clashes with a manifest key"));
        }
        e(m.set(k, v))?;
    }

    signal::install();
    let ctx = zmq::Context::new();
    let clock = Arc::new(StreamClock::default());
    let ul_stop = Arc::new(AtomicBool::new(false));
    let ul = match &ul_bind {
        Some(b) => {
            let max_block = lead.max(SAMPLES_PER_SLOT);
            let u = serve_ul_zeros(&ctx, b, lead, max_block, clock.clone(), ul_stop.clone())
                .map_err(|e| format!("UL bind {b}: {e}"))?;
            eprintln!("rue-capture: UL zeros on {} (lead {lead})", u.endpoint);
            Some(u)
        }
        None => None,
    };
    let mut rx = ZmqRx::connect(&ctx, &dl, timeout_ms).map_err(|e| format!("DL {dl}: {e}"))?;
    eprintln!("rue-capture: DL from {dl}; skip {skip}, save {save} samples{}", if idle { ", then idle" } else { "" });

    let cfg = CaptureConfig { skip, save, idle_after: idle, report_every: Some(Duration::from_secs(1)) };
    let ul_stats = ul.as_ref().map(|u| u.stats.clone());
    let mut last = (0u64, std::time::Instant::now());
    let mut on_report = |c: &Counters| {
        let dt = last.1.elapsed().as_secs_f64();
        let rate = (c.rx_total - last.0) as f64 / dt / 1e6;
        last = (c.rx_total, std::time::Instant::now());
        let ul = ul_stats.as_ref().map_or(0, |s| s.tx_total.load(Ordering::Relaxed));
        eprintln!(
            "rue-capture: rx {} ({rate:.3} MS/s, block max {}), saved {}, ul tx {ul}, timeouts {}",
            c.rx_total, c.block_max, c.saved, c.timeouts
        );
    };
    let out_dir = out.clone();
    let mut on_saved = |c: &Counters| -> std::io::Result<()> {
        let Some(dir) = &out_dir else { return Ok(()) };
        let mut mm = m.clone();
        c.to_manifest(&mut mm)?;
        mm.set("timeouts_before_save", c.timeouts)?;
        mm.write(dir)?;
        println!("rue-capture: saved {} samples to {}", c.saved, dir.display());
        Ok(())
    };
    let res = capture(&mut rx, out.as_deref(), &cfg, Some(&clock), &signal::STOP, &mut on_saved, &mut on_report);
    ul_stop.store(true, Ordering::Relaxed);
    let (ul_req, ul_tx, ul_err) = match ul {
        Some(u) => {
            let st = u.stats.clone();
            let err = match u.thread.join() {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e.to_string()),
                Err(_) => Some("UL thread panicked".into()),
            };
            (st.requests.load(Ordering::Relaxed), st.tx_total.load(Ordering::Relaxed), err)
        }
        None => (0, 0, None),
    };
    let c = res.map_err(|e| format!("capture: {e}"))?;
    let end = format!(
        "rx_total={}\nrx_blocks={}\nrx_block_max={}\nrx_timeouts={}\nsaved={}\nul_requests={ul_req}\nul_tx_total={ul_tx}\nended_unix={}\n",
        c.rx_total,
        c.blocks,
        c.block_max,
        c.timeouts,
        c.saved,
        now_unix()
    );
    if let Some(dir) = &out {
        std::fs::write(dir.join("end.txt"), &end).map_err(|e| format!("end.txt: {e}"))?;
    }
    println!("rue-capture: end {}", end.trim_end().replace('\n', " "));
    if let Some(e) = ul_err {
        eprintln!("rue-capture: UL: {e}");
        return Ok(ExitCode::from(4));
    }
    if c.saved < save {
        eprintln!("rue-capture: stopped after {} of {save} samples", c.saved);
        return Ok(ExitCode::from(3));
    }
    Ok(ExitCode::SUCCESS)
}
