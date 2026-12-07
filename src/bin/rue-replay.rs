// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
// rue-replay: serve a capture as a DL source, or read it back and check it.

use rue::capture::{Manifest, DATA_FILE};
use rue::cli::Args;
use rue::iq::SAMPLES_PER_SLOT;
use rue::rf::{FileRx, RxSource};
use rue::{replay, signal, zmq};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
usage: rue-replay --in DIR --serve ADDR [--block SAMPLES]
       rue-replay --in DIR --check [--block SAMPLES]

  --serve ADDR  bind a ROUTER and answer each REQ with the next block of the
                capture (as the broker's DL leg); ends at the end of the file
  --check       read the capture back through the file source and compare
                its sample count with the manifest
  --block N     samples per block (default 11520 = one slot)";

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("rue-replay: {e}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let mut a = Args::parse(std::env::args().skip(1), &["check", "help"])?;
    if a.flag("help") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let dir = PathBuf::from(a.req("in")?);
    let block: usize = a.num("block", SAMPLES_PER_SLOT as usize)?;
    let check = a.flag("check");
    let serve = a.opt("serve")?;
    a.finish()?;
    if block == 0 {
        return Err("--block must be > 0".into());
    }
    let m = Manifest::read(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let want = m.get_u64("samples").map_err(|e| e.to_string())?;
    match (check, serve) {
        (true, None) => {
            let mut src = FileRx::open(&dir.join(DATA_FILE), block).map_err(|e| e.to_string())?;
            let (mut n, mut blocks) = (0u64, 0u64);
            while let Some(b) = src.next_block().map_err(|e| e.to_string())? {
                n += (b.len() / rue::iq::BYTES_PER_SAMPLE) as u64;
                blocks += 1;
            }
            println!("rue-replay: {n} samples in {blocks} blocks, manifest says {want}");
            Ok(if n == want { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        (false, Some(addr)) => {
            signal::install();
            let ctx = zmq::Context::new();
            let served = replay::serve(&ctx, &dir, &addr, block, &signal::STOP, |ep| {
                eprintln!("rue-replay: serving {} ({want} samples) on {ep}", dir.display());
            })
            .map_err(|e| e.to_string())?;
            println!("rue-replay: served {served} samples");
            Ok(if served == want { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        _ => Err("give exactly one of --serve or --check".into()),
    }
}
