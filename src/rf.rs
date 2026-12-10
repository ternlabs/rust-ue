// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! The radio side: where received samples come from, and the uplink.
//!
//! ZMQ RF wire protocol (an interface fact):
//! - DL: the UE connects a REQ to the broker's ROUTER, sends a one-byte
//!   request (0xFF), and gets one single-part reply of raw cf32. The sender
//!   picks the length. A strict REQ with one request in flight, never
//!   resent: a timeout keeps waiting for the same reply, because a reply
//!   dropped with its socket takes samples out of the stream (time).
//!   A sender that restarts leaves the REQ wedged; the session ends then.
//! - UL: the UE binds a REP; the broker's REQ asks, the UE replies with its
//!   next cf32 samples.
//! - Stream position is time. The broker anchors a new UE process's local
//!   time 0 at the first DL sample it serves, and puts UE TX sample j at RX
//!   sample j. So the UL position must keep up with the RX position.

use crate::iq::{n_samples, BYTES_PER_SAMPLE};
use crate::phy::cplx::C32;
use crate::zmq::{self, Context, Message, Socket};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// A source of received samples, one block at a time.
pub trait RxSource {
    /// The next block as raw cf32 bytes (may be empty), or None at the end
    /// of the stream. A live source returns `ErrorKind::TimedOut` when no
    /// block came in time; the caller decides whether to go on.
    fn next_block(&mut self) -> io::Result<Option<&[u8]>>;
}

fn bad_len(n: usize) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("reply of {n} bytes is not whole cf32 samples"))
}

/// DL from the broker (or from `replay::serve`) over ZMQ REQ.
pub struct ZmqRx {
    addr: String,
    timeout_ms: i32,
    sock: Socket,
    msg: Message,
    /// a request is out and its reply not yet read
    waiting: bool,
    /// receive calls that timed out (the request stays out)
    pub timeouts: u64,
}

impl ZmqRx {
    pub fn connect(ctx: &Context, addr: &str, timeout_ms: i32) -> io::Result<Self> {
        let sock = Self::arm(ctx, addr, timeout_ms)?;
        Ok(ZmqRx { addr: addr.into(), timeout_ms, sock, msg: Message::new(), waiting: false, timeouts: 0 })
    }

    fn arm(ctx: &Context, addr: &str, timeout_ms: i32) -> zmq::Result<Socket> {
        let s = ctx.socket(zmq::REQ)?;
        s.set_int(zmq::LINGER, 0)?;
        s.set_int(zmq::RCVTIMEO, timeout_ms)?;
        s.set_int(zmq::SNDTIMEO, timeout_ms)?;
        s.connect(addr)?;
        Ok(s)
    }

    fn timed_out(&mut self) -> io::Result<Option<&[u8]>> {
        self.timeouts += 1;
        Err(io::Error::new(io::ErrorKind::TimedOut, format!("no DL from {} in {} ms", self.addr, self.timeout_ms)))
    }
}

impl RxSource for ZmqRx {
    fn next_block(&mut self) -> io::Result<Option<&[u8]>> {
        if !self.waiting {
            loop {
                match self.sock.send(&[0xFF], 0) {
                    Ok(()) => break,
                    Err(e) if e.is_intr() => continue,
                    Err(e) if e.is_again() => return self.timed_out(),
                    Err(e) => return Err(e.into()),
                }
            }
            self.waiting = true;
        }
        // The request is out: wait for its reply even when a stop signal
        // interrupts, so every sample the sender counted as served is read.
        // A timeout leaves it out; the next call waits for the same reply.
        loop {
            match self.sock.recv(&mut self.msg, 0) {
                Ok(_) => {
                    self.waiting = false;
                    break;
                }
                Err(e) if e.is_intr() => continue,
                Err(e) if e.is_again() => return self.timed_out(),
                Err(e) => return Err(e.into()),
            }
        }
        // a multi-part reply is not the protocol
        if self.sock.more() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "multi-part DL reply"));
        }
        let b = self.msg.data();
        n_samples(b.len()).ok_or_else(|| bad_len(b.len()))?;
        Ok(Some(b))
    }
}

/// A capture file read back in fixed-size blocks.
pub struct FileRx {
    file: BufReader<File>,
    buf: Vec<u8>,
}

impl FileRx {
    pub fn open(path: &Path, block_samples: usize) -> io::Result<Self> {
        assert!(block_samples > 0, "block size must be > 0");
        let file = BufReader::with_capacity(1 << 20, File::open(path)?);
        Ok(FileRx { file, buf: vec![0; block_samples * BYTES_PER_SAMPLE] })
    }
}

impl RxSource for FileRx {
    fn next_block(&mut self) -> io::Result<Option<&[u8]>> {
        let mut got = 0;
        while got < self.buf.len() {
            match self.file.read(&mut self.buf[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if got == 0 {
            return Ok(None);
        }
        n_samples(got).ok_or_else(|| bad_len(got))?;
        Ok(Some(&self.buf[..got]))
    }
}

/// The UE's receive position (samples), shared with the uplink thread.
#[derive(Default)]
pub struct StreamClock {
    rx: Mutex<u64>,
    cv: Condvar,
}

impl StreamClock {
    pub fn rx(&self) -> u64 {
        *self.rx.lock().unwrap()
    }

    pub fn advance(&self, n: u64) {
        if n == 0 {
            return;
        }
        *self.rx.lock().unwrap() += n;
        self.cv.notify_all();
    }

    /// Wait until the position passes `seen`, or `timeout`; returns it.
    pub fn wait_past(&self, seen: u64, timeout: Duration) -> u64 {
        let g = self.rx.lock().unwrap();
        let (g, _) = self.cv.wait_timeout_while(g, timeout, |rx| *rx <= seen).unwrap();
        *g
    }
}

/// A burst for the uplink: `samples` from UL stream position `pos` on.
pub struct Burst {
    pub pos: u64,
    pub samples: Vec<C32>,
}

struct UlInner {
    /// samples sent (the UE's TX position)
    tx: u64,
    queue: Vec<Burst>,
}

/// Counters and the burst queue of the uplink server.
pub struct UlStats {
    pub requests: AtomicU64,
    /// samples sent (the UE's TX position)
    pub tx_total: AtomicU64,
    /// bursts sent whole
    pub bursts_sent: AtomicU64,
    /// bursts refused because the TX position had passed their start
    pub bursts_late: AtomicU64,
    inner: Mutex<UlInner>,
}

impl Default for UlStats {
    fn default() -> Self {
        UlStats {
            requests: AtomicU64::new(0),
            tx_total: AtomicU64::new(0),
            bursts_sent: AtomicU64::new(0),
            bursts_late: AtomicU64::new(0),
            inner: Mutex::new(UlInner { tx: 0, queue: Vec::new() }),
        }
    }
}

impl UlStats {
    /// Queue a burst; false (and counted late) when the TX position is
    /// already past its start: a burst is sent whole or not at all.
    pub fn schedule(&self, b: Burst) -> bool {
        let mut g = self.inner.lock().unwrap();
        if b.pos < g.tx {
            self.bursts_late.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        g.queue.push(b);
        true
    }

    /// The next `n` TX samples as cf32 bytes: zeros with the queued bursts
    /// laid over them; advances the TX position.
    fn take(&self, n: u64, out: &mut Vec<u8>) {
        let mut g = self.inner.lock().unwrap();
        let (a, e) = (g.tx, g.tx + n);
        let mut buf = vec![C32::ZERO; n as usize];
        for b in &g.queue {
            let (s, t) = (b.pos.max(a), (b.pos + b.samples.len() as u64).min(e));
            for p in s..t {
                buf[(p - a) as usize] += b.samples[(p - b.pos) as usize];
            }
        }
        let before = g.queue.len();
        g.queue.retain(|b| b.pos + b.samples.len() as u64 > e);
        self.bursts_sent.fetch_add((before - g.queue.len()) as u64, Ordering::Relaxed);
        g.tx = e;
        self.tx_total.store(e, Ordering::Relaxed);
        out.clear();
        for v in buf {
            out.extend_from_slice(&v.re.to_le_bytes());
            out.extend_from_slice(&v.im.to_le_bytes());
        }
    }
}

/// The uplink server: answer the broker's requests with samples up to RX
/// position + `lead`, zeros where no burst is queued.
///
/// Before any DL arrives the first reply is `lead` samples. After that a
/// reply waits for the RX position to move: the server blocks rather than
/// invent samples ahead of the lead (a slow UE stalls the lockstep,
/// it never runs the uplink ahead of what it has decided). A
/// burst has to be queued before the TX position reaches it, so the lead
/// is also the latest a decision can come.
pub struct UlZeros {
    pub endpoint: String,
    pub stats: Arc<UlStats>,
    pub thread: JoinHandle<io::Result<()>>,
}

/// `serve_ul` with nothing queued yet (the name the receive-only tools use).
pub fn serve_ul_zeros(
    ctx: &Context,
    bind: &str,
    lead: u64,
    max_block: u64,
    clock: Arc<StreamClock>,
    stop: Arc<AtomicBool>,
) -> io::Result<UlZeros> {
    serve_ul(ctx, bind, lead, max_block, clock, stop)
}

pub fn serve_ul(
    ctx: &Context,
    bind: &str,
    lead: u64,
    max_block: u64,
    clock: Arc<StreamClock>,
    stop: Arc<AtomicBool>,
) -> io::Result<UlZeros> {
    assert!(max_block > 0, "max_block must be > 0");
    let s = ctx.socket(zmq::REP)?;
    s.set_int(zmq::LINGER, 0)?;
    s.set_int(zmq::RCVTIMEO, 100)?; // to notice `stop`
    s.bind(bind)?;
    let endpoint = s.last_endpoint()?;
    let stats = Arc::new(UlStats::default());
    let st = stats.clone();
    let thread = std::thread::Builder::new().name("ul".into()).spawn(move || {
        let mut out = Vec::with_capacity(max_block as usize * BYTES_PER_SAMPLE);
        let mut msg = Message::new();
        while !stop.load(Ordering::Relaxed) {
            match s.recv(&mut msg, 0) {
                Ok(_) => {}
                Err(e) if e.is_again() || e.is_intr() => continue,
                Err(e) => return Err(e.into()),
            }
            while s.more() {
                s.recv(&mut msg, 0)?;
            }
            st.requests.fetch_add(1, Ordering::Relaxed);
            let n = loop {
                let rx = clock.rx();
                let tx = st.tx_total.load(Ordering::Relaxed);
                if rx + lead > tx {
                    break (rx + lead - tx).min(max_block);
                }
                if stop.load(Ordering::Relaxed) {
                    return Ok(());
                }
                clock.wait_past(rx, Duration::from_millis(100));
            };
            st.take(n, &mut out);
            loop {
                match s.send(&out[..], 0) {
                    Ok(()) => break,
                    Err(e) if e.is_intr() => continue,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(())
    })?;
    Ok(UlZeros { endpoint, stats, thread })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dl_reply_after_a_timeout_is_not_lost() {
        let ctx = Context::new();
        let rep = ctx.socket(zmq::REP).unwrap();
        rep.bind("tcp://127.0.0.1:*").unwrap();
        let ep = rep.last_endpoint().unwrap();
        let mut dl = ZmqRx::connect(&ctx, &ep, 50).unwrap();
        // the first request goes out and times out before the sender answers
        let e = dl.next_block().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        let mut m = Message::new();
        assert_eq!(rep.recv(&mut m, 0).unwrap(), 1);
        rep.send(&[1u8; 16], 0).unwrap();
        // the late reply is the next block: no second request, no lost samples
        assert_eq!(dl.next_block().unwrap().unwrap(), &[1u8; 16]);
        assert_eq!(dl.timeouts, 1);
        assert!(!rep.poll_in(50).unwrap(), "a request was resent");
        // and the stream goes on with a fresh request
        let h = std::thread::spawn(move || {
            let mut m = Message::new();
            rep.recv(&mut m, 0).unwrap();
            rep.send(&[2u8; 8], 0).unwrap();
        });
        assert_eq!(dl.next_block().unwrap().unwrap(), &[2u8; 8]);
        h.join().unwrap();
    }

    #[test]
    fn ul_zeros_leads_then_follows_rx() {
        let ctx = Context::new();
        let clock = Arc::new(StreamClock::default());
        let stop = Arc::new(AtomicBool::new(false));
        let ul = serve_ul_zeros(&ctx, "tcp://127.0.0.1:*", 1000, 600, clock.clone(), stop.clone()).unwrap();
        let req = ctx.socket(zmq::REQ).unwrap();
        req.set_int(zmq::LINGER, 0).unwrap();
        req.connect(&ul.endpoint).unwrap();
        let mut m = Message::new();
        let mut ask = |want_ms: i32| -> Option<Vec<u8>> {
            req.set_int(zmq::RCVTIMEO, want_ms).unwrap();
            req.send(&[0xFF], 0).unwrap();
            match req.recv(&mut m, 0) {
                Ok(_) => Some(m.data().to_vec()),
                Err(e) if e.is_again() => None,
                Err(e) => panic!("{e}"),
            }
        };
        // lead 1000 in blocks of at most 600
        let a = ask(1000).unwrap();
        assert_eq!(a.len(), 600 * 8);
        assert!(a.iter().all(|&b| b == 0));
        assert_eq!(ask(1000).unwrap().len(), 400 * 8);
        // caught up with rx + lead: the next reply waits for rx to move
        assert!(ask(150).is_none());
        clock.advance(250);
        let mut m2 = Message::new();
        req.set_int(zmq::RCVTIMEO, 1000).unwrap();
        req.recv(&mut m2, 0).unwrap();
        assert_eq!(m2.data().len(), 250 * 8);
        assert_eq!(ul.stats.tx_total.load(Ordering::Relaxed), 1250);
        assert_eq!(ul.stats.requests.load(Ordering::Relaxed), 3);
        stop.store(true, Ordering::Relaxed);
        ul.thread.join().unwrap().unwrap();
    }

    #[test]
    fn bursts_land_at_their_position() {
        let st = UlStats::default();
        let mut out = Vec::new();
        st.take(10, &mut out);
        let b = |pos, n| Burst { pos, samples: (0..n).map(|i| C32::new(1.0 + i as f32, -1.0)).collect() };
        assert!(!st.schedule(b(5, 3)), "starts before the TX position");
        assert!(st.schedule(b(12, 6)));
        st.take(10, &mut out); // 10..20: burst samples 0..6 at 12..18
        let v: Vec<f32> = out.chunks(4).map(|c| f32::from_le_bytes(c.try_into().unwrap())).collect();
        assert_eq!(&v[..4], &[0.0, 0.0, 0.0, 0.0]);
        assert_eq!(&v[4..6], &[1.0, -1.0]);
        assert_eq!(&v[14..16], &[6.0, -1.0]);
        assert_eq!(&v[16..], &[0.0, 0.0, 0.0, 0.0]);
        assert!(st.schedule(b(25, 10)));
        st.take(10, &mut out); // 20..30: half of it
        assert_eq!(st.bursts_sent.load(Ordering::Relaxed), 1);
        st.take(10, &mut out);
        let v: Vec<f32> = out.chunks(4).map(|c| f32::from_le_bytes(c.try_into().unwrap())).collect();
        assert_eq!(&v[..2], &[6.0, -1.0]);
        assert_eq!(&v[10..], &[0.0; 10]);
        assert_eq!((st.bursts_sent.load(Ordering::Relaxed), st.bursts_late.load(Ordering::Relaxed)), (2, 1));
    }
}
