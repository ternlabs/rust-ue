// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
// Capture -> replay -> capture over real ZMQ sockets on loopback: the bytes
// that come back must be the bytes that went in (the offline half of the transport check).

use rue::capture::{capture, CaptureConfig, Counters, Manifest, DATA_FILE};
use rue::rf::{FileRx, RxSource, StreamClock, ZmqRx};
use rue::{replay, zmq};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("rue-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A capture of `n` invented samples: I = k, Q = -k / 2.
fn synthetic(dir: &TempDir, n: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(n * 8);
    for k in 0..n {
        b.extend_from_slice(&(k as f32).to_ne_bytes());
        b.extend_from_slice(&(-(k as f32) / 2.0).to_ne_bytes());
    }
    std::fs::write(dir.0.join(DATA_FILE), &b).unwrap();
    let mut m = Manifest::default();
    m.set("format", "cf32").unwrap();
    m.set("samples", n).unwrap();
    m.write(&dir.0).unwrap();
    b
}

/// Serve `src` in blocks of `block`, capture [skip, skip + save) from it.
fn round_trip(src: &TempDir, out: &TempDir, block: usize, skip: u64, save: u64) -> (Counters, u64) {
    let ctx = zmq::Context::new();
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let (c2, dir, st) = (ctx.clone(), src.0.clone(), stop.clone());
    let server = std::thread::spawn(move || {
        replay::serve(&c2, &dir, "tcp://127.0.0.1:*", block, &st, |ep| tx.send(ep.to_string()).unwrap()).unwrap()
    });
    let ep = rx.recv().unwrap();
    let mut dl = ZmqRx::connect(&ctx, &ep, 2000).unwrap();
    let clock = StreamClock::default();
    let cfg = CaptureConfig { skip, save, idle_after: false, report_every: None };
    let mut saved_calls = 0;
    let no_stop = AtomicBool::new(false);
    let c = capture(
        &mut dl,
        Some(&out.0),
        &cfg,
        Some(&clock),
        &no_stop,
        &mut |_| {
            saved_calls += 1;
            Ok(())
        },
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(saved_calls, 1);
    assert_eq!(clock.rx(), c.rx_total);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let served = server.join().unwrap();
    (c, served)
}

#[test]
fn replay_returns_identical_bytes_mid_stream() {
    let (src, out) = (TempDir::new("mid-src"), TempDir::new("mid-out"));
    let orig = synthetic(&src, 50_000);
    let (c, served) = round_trip(&src, &out, 3000, 1234, 40_000);
    let got = std::fs::read(out.0.join(DATA_FILE)).unwrap();
    assert_eq!(got.len(), 40_000 * 8);
    assert!(got == orig[1234 * 8..(1234 + 40_000) * 8], "bytes differ");
    // 41234 samples needed -> 14 blocks of 3000
    assert_eq!((c.rx_total, c.blocks, c.block_min, c.block_max, c.saved), (42_000, 14, 3000, 3000, 40_000));
    // the sender's count equals the receiver's: the live transport check's rule
    assert_eq!(served, c.rx_total);
}

#[test]
fn replay_whole_file_with_odd_blocks() {
    let (src, out) = (TempDir::new("odd-src"), TempDir::new("odd-out"));
    let orig = synthetic(&src, 10_007);
    let (c, served) = round_trip(&src, &out, 7, 0, 10_007);
    assert!(std::fs::read(out.0.join(DATA_FILE)).unwrap() == orig);
    assert_eq!((c.rx_total, served, c.block_max), (10_007, 10_007, 7));
    // 10007 = 1429 * 7 + 4: the last block is short
    assert_eq!((c.blocks, c.block_min), (1430, 4));
}

#[test]
fn file_source_blocks_concatenate_to_the_file() {
    let src = TempDir::new("file");
    let orig = synthetic(&src, 23_041);
    for block in [1, 11_520, 23_041, 100_000] {
        let mut f = FileRx::open(&src.0.join(DATA_FILE), block).unwrap();
        let mut got = Vec::new();
        while let Some(b) = f.next_block().unwrap() {
            assert!(b.len() <= block * 8);
            got.extend_from_slice(b);
        }
        assert!(got == orig, "block {block}");
    }
}

#[test]
fn stop_keeps_what_was_saved() {
    let src = TempDir::new("stop-src");
    synthetic(&src, 1000);
    let mut f = FileRx::open(&src.0.join(DATA_FILE), 100).unwrap();
    let out = TempDir::new("stop-out");
    // the file ends before the save is complete: capture returns, short
    let cfg = CaptureConfig { skip: 0, save: 5000, idle_after: false, report_every: None };
    let c = capture(&mut f, Some(&out.0), &cfg, None, &AtomicBool::new(false), &mut |_| Ok(()), &mut |_| {}).unwrap();
    assert_eq!(c.saved, 1000);
    assert_eq!(std::fs::metadata(out.0.join(DATA_FILE)).unwrap().len(), 8000);
}
