// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Replay a capture as a DL source: a ROUTER that answers each REQ with
//! the next block of the file, as the broker's UE-facing DL leg does.

use crate::capture::DATA_FILE;
use crate::rf::{FileRx, RxSource};
use crate::zmq::{self, Context, Message};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// Bind `bind`, call `ready` with the bound endpoint, then serve the
/// capture in blocks of `block` samples, one per request, until all of it
/// is served or `stop` is set. Returns the samples served.
pub fn serve(
    ctx: &Context,
    dir: &Path,
    bind: &str,
    block: usize,
    stop: &AtomicBool,
    ready: impl FnOnce(&str),
) -> io::Result<u64> {
    let path = dir.join(DATA_FILE);
    let total = std::fs::metadata(&path)?.len() / crate::iq::BYTES_PER_SAMPLE as u64;
    let mut src = FileRx::open(&path, block)?;
    let s = ctx.socket(zmq::ROUTER)?;
    s.set_int(zmq::LINGER, 2000)?; // let the last reply go out
    s.set_int(zmq::RCVTIMEO, 100)?; // to notice `stop`
    s.bind(bind)?;
    ready(&s.last_endpoint()?);
    let (mut served, mut msg) = (0u64, Message::new());
    'serve: while served < total && !stop.load(Ordering::Relaxed) {
        // envelope: [peer id, empty delimiter, request]
        let mut frames: Vec<Vec<u8>> = Vec::with_capacity(3);
        loop {
            match s.recv(&mut msg, 0) {
                Ok(_) => frames.push(msg.data().to_vec()),
                Err(e) if (e.is_again() || e.is_intr()) && frames.is_empty() => continue 'serve,
                Err(e) if e.is_intr() => continue,
                Err(e) => return Err(e.into()),
            }
            if !s.more() {
                break;
            }
        }
        // reply with the same envelope: every frame up to the empty one
        let delim = frames
            .iter()
            .position(|f| f.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "request without an envelope delimiter"))?;
        let Some(b) = src.next_block()? else { break };
        let n = b.len() / crate::iq::BYTES_PER_SAMPLE;
        for f in &frames[..=delim] {
            s.send(f, zmq::SNDMORE)?;
        }
        s.send(b, 0)?;
        served += n as u64;
    }
    Ok(served)
}
