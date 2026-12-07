//! The receive front end the bins share: a DL sample source (a capture
//! directory or a live ZMQ DL), cell search on it, slot timing once the
//! cell is found, and CORESET#0 with its Type0-PDCCH CSS from the MIB
//! (TS 38.213 §13).

use crate::capture::{Manifest, DATA_FILE};
use crate::iq::{BASE_SRATE, SAMPLES_PER_SLOT};
use crate::phy::cellsearch::{CellSearch, Config};
use crate::phy::cplx::C32;
use crate::phy::pdcch::{self, Coreset, Type0Css};
use crate::phy::slots::Slots;
use crate::phy::ssb;
use crate::rf::{FileRx, RxSource, StreamClock, ZmqRx};
use std::io;
use std::path::Path;
use std::sync::Arc;

/// What `Rx::recv` got.
pub enum Recv {
    /// a block of samples, in `Rx::block` until the next `recv`
    Block,
    /// the end of the stream
    End,
    /// a live source had nothing in time
    Timeout,
}

/// The cell found, and its CORESET#0.
pub struct Cell0 {
    pub c0: Coreset,
    pub t0: Type0Css,
    pub pci: u16,
    /// dmrs-TypeA-Position from the MIB (2 or 3)
    pub type_a_pos: u8,
    /// the SSB's lowest subcarrier, and k_SSB in subcarriers
    pub k0: i32,
    pub k_ssb: u8,
}

pub struct Rx {
    src: Box<dyn RxSource>,
    pub live: bool,
    /// `source=...` for the bins' first line
    pub describe: String,
    pub cs: CellSearch,
    pub slots: Slots,
    /// samples received so far, for the UL sender
    pub clock: Arc<StreamClock>,
    pub timeouts: u64,
    /// the last block, converted; the buffer is kept across blocks
    pub block: Vec<C32>,
}

impl Rx {
    /// Read the capture in `dir` (cf32 at 11.52 Msps), or connect to the
    /// live DL at `dl`, exactly one of them. Cell search looks for the SSB
    /// at subcarrier `k0`.
    pub fn open(
        ctx: &crate::zmq::Context,
        dir: Option<&Path>,
        dl: Option<&str>,
        timeout_ms: i32,
        k0: i32,
        clock: Arc<StreamClock>,
    ) -> Result<Rx, String> {
        let (src, live, describe): (Box<dyn RxSource>, bool, String) = match (dir, dl) {
            (Some(d), None) => {
                let m = Manifest::read(d).map_err(|e| format!("{}: {e}", d.display()))?;
                if m.get("format") != Some("cf32") || m.get_u64("srate").ok() != Some(BASE_SRATE) {
                    return Err("reads cf32 captures at 11.52 Msps only".into());
                }
                let f = FileRx::open(&d.join(DATA_FILE), SAMPLES_PER_SLOT as usize).map_err(|e| e.to_string())?;
                (Box::new(f), false, format!("source=file start_pos={}", m.get_u64("start_pos").unwrap_or(0)))
            }
            (None, Some(addr)) => {
                let z = ZmqRx::connect(ctx, addr, timeout_ms).map_err(|e| format!("DL {addr}: {e}"))?;
                (Box::new(z), true, format!("source=live dl={addr}"))
            }
            _ => return Err("give one of --in or --dl".into()),
        };
        Ok(Rx {
            src,
            live,
            describe,
            cs: CellSearch::new(Config {
                k0s: vec![k0],
                search_samples: (20 * BASE_SRATE / 1000) as usize,
                threshold: 0.25,
            }),
            slots: Slots::new(4 * ssb::FRAME),
            clock,
            timeouts: 0,
            block: Vec::new(),
        })
    }

    /// Wait for the next block and convert it into `block`.
    pub fn recv(&mut self) -> Result<Recv, String> {
        match self.src.next_block() {
            Ok(Some(b)) => {
                self.block.clear();
                self.block.extend(crate::iq::samples(b).map(|(re, im)| C32 { re, im }));
                Ok(Recv::Block)
            }
            Ok(None) => Ok(Recv::End),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                self.timeouts += 1;
                Ok(Recv::Timeout)
            }
            Err(e) => Err(format!("rx: {e}")),
        }
    }

    /// Hand `block` to the clock, the cell search and the slot splitter.
    pub fn push(&mut self) {
        self.clock.advance(self.block.len() as u64);
        self.cs.push(&self.block);
        self.slots.push(&self.block);
    }

    /// Once the cell search tracks a cell: its CORESET#0 and Type0 CSS,
    /// with the slot timing set from it. None while it does not.
    pub fn acquire(&mut self) -> Result<Option<Cell0>, String> {
        if !self.cs.tracking() {
            return Ok(None);
        }
        let a = self.cs.acquired.clone().expect("tracking");
        let k_ssb = a.k_ssb_msb * 16 + a.mib.ssb_subcarrier_offset;
        let mut c0 = pdcch::coreset0(&a.mib, a.k0, k_ssb, a.pci)?;
        let t0 = pdcch::type0_css(&a.mib, a.i_ssb, &mut c0)?;
        self.slots.set_timing(a.frame_start, a.sfn);
        Ok(Some(Cell0 { c0, t0, pci: a.pci, type_a_pos: a.mib.dmrs_type_a_position, k0: a.k0, k_ssb }))
    }
}
