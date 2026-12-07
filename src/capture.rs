// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Captures: a directory with the raw samples (`iq.cf32`) and a manifest
//! (`manifest.txt`, one `key=value` per line). Captures stay outside git.

use crate::iq::{energy, n_samples, BYTES_PER_SAMPLE};
use crate::rf::{RxSource, StreamClock};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const DATA_FILE: &str = "iq.cf32";
pub const MANIFEST_FILE: &str = "manifest.txt";

/// Ordered `key=value` pairs. Keys: lowercase ASCII, digits, `_` and `.`.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Manifest {
    entries: Vec<(String, String)>,
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl Manifest {
    pub fn valid_key(k: &str) -> bool {
        !k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
    }

    /// Add or replace a key.
    pub fn set(&mut self, k: &str, v: impl ToString) -> io::Result<()> {
        let v = v.to_string();
        if !Self::valid_key(k) || v.contains('\n') || v.contains('\r') {
            return Err(invalid(format!("bad manifest entry {k:?}={v:?}")));
        }
        match self.entries.iter_mut().find(|(key, _)| key == k) {
            Some(e) => e.1 = v,
            None => self.entries.push((k.to_string(), v)),
        }
        Ok(())
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.entries.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str())
    }

    pub fn get_u64(&self, k: &str) -> io::Result<u64> {
        let v = self.get(k).ok_or_else(|| invalid(format!("manifest has no {k}")))?;
        v.parse().map_err(|_| invalid(format!("manifest {k}={v:?} is not a count")))
    }

    pub fn entries(&self) -> &[(String, String)] {
        &self.entries
    }

    pub fn to_text(&self) -> String {
        let mut s = String::from("# rust-ue capture manifest\n");
        for (k, v) in &self.entries {
            s += &format!("{k}={v}\n");
        }
        s
    }

    pub fn parse(text: &str) -> io::Result<Self> {
        let mut m = Manifest::default();
        for (no, line) in text.lines().enumerate() {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or_else(|| invalid(format!("manifest line {}: no '='", no + 1)))?;
            if m.get(k).is_some() {
                return Err(invalid(format!("manifest line {}: {k} twice", no + 1)));
            }
            m.set(k, v)?;
        }
        Ok(m)
    }

    pub fn write(&self, dir: &Path) -> io::Result<()> {
        // write then rename, so a reader never sees half a manifest
        let tmp = dir.join(format!("{MANIFEST_FILE}.tmp"));
        fs::write(&tmp, self.to_text())?;
        fs::rename(tmp, dir.join(MANIFEST_FILE))
    }

    pub fn read(dir: &Path) -> io::Result<Self> {
        Self::parse(&fs::read_to_string(dir.join(MANIFEST_FILE))?)
    }
}

/// What to keep from the stream.
#[derive(Debug, Clone)]
pub struct CaptureConfig {
    /// samples received before the first one saved
    pub skip: u64,
    /// samples to save
    pub save: u64,
    /// after saving, keep receiving (and discarding) until stopped
    pub idle_after: bool,
    /// call the reporter this often (None: never)
    pub report_every: Option<Duration>,
}

/// Running totals of one capture process.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Counters {
    /// every sample received by this process, saved or not
    pub rx_total: u64,
    pub blocks: u64,
    /// blocks that carried no samples
    pub empty_blocks: u64,
    pub block_min: u64,
    pub block_max: u64,
    pub saved: u64,
    /// receive timeouts the source reported
    pub timeouts: u64,
    /// sum of |x|^2 over the saved samples
    pub saved_energy: f64,
}

impl Counters {
    fn block(&mut self, n: u64) {
        self.blocks += 1;
        if n == 0 {
            self.empty_blocks += 1;
            return;
        }
        let first = self.blocks == self.empty_blocks + 1;
        self.block_min = if first { n } else { self.block_min.min(n) };
        self.block_max = self.block_max.max(n);
        self.rx_total += n;
    }

    pub fn to_manifest(&self, m: &mut Manifest) -> io::Result<()> {
        m.set("rx_total", self.rx_total)?;
        m.set("rx_blocks", self.blocks)?;
        m.set("rx_empty_blocks", self.empty_blocks)?;
        m.set("rx_block_min", self.block_min)?;
        m.set("rx_block_max", self.block_max)?;
        m.set("rx_timeouts", self.timeouts)?;
        let p = if self.saved > 0 { self.saved_energy / self.saved as f64 } else { 0.0 };
        m.set("saved_mean_power", format!("{p:.6e}"))
    }
}

/// Receive from `src`, save samples [skip, skip + save) of the stream to
/// `out/iq.cf32`, and advance `clock` by every sample received. Stops when
/// the save is done (unless `idle_after`), at the end of the source, or
/// when `stop` is set. Timeouts are counted, not fatal.
///
/// `on_saved` runs once, when the saved range is complete and flushed.
pub fn capture(
    src: &mut dyn RxSource,
    out: Option<&Path>,
    cfg: &CaptureConfig,
    clock: Option<&StreamClock>,
    stop: &AtomicBool,
    on_saved: &mut dyn FnMut(&Counters) -> io::Result<()>,
    on_report: &mut dyn FnMut(&Counters),
) -> io::Result<Counters> {
    let mut file = match (out, cfg.save) {
        (_, 0) => None,
        (Some(dir), _) => {
            fs::create_dir_all(dir)?;
            Some(BufWriter::with_capacity(4 << 20, File::create(dir.join(DATA_FILE))?))
        }
        (None, _) => return Err(io::Error::new(io::ErrorKind::InvalidInput, "saving needs an output directory")),
    };
    let (start, end) = (cfg.skip, cfg.skip + cfg.save);
    let mut c = Counters::default();
    let mut saved_done = cfg.save == 0;
    if saved_done {
        on_saved(&c)?;
    }
    let mut last_report = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if saved_done && !cfg.idle_after {
            break;
        }
        let block = match src.next_block() {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                c.timeouts += 1;
                continue;
            }
            Err(e) => return Err(e),
        };
        let n = n_samples(block.len()).expect("sources return whole samples") as u64;
        let pos = c.rx_total;
        c.block(n);
        if let Some(cl) = clock {
            cl.advance(n);
        }
        if !saved_done {
            let (a, b) = (pos.max(start), (pos + n).min(end));
            if a < b {
                let bytes = &block[((a - pos) as usize * BYTES_PER_SAMPLE)..((b - pos) as usize * BYTES_PER_SAMPLE)];
                file.as_mut().expect("save > 0 has a file").write_all(bytes)?;
                c.saved += b - a;
                c.saved_energy += energy(bytes);
            }
            if c.saved == cfg.save {
                if let Some(mut f) = file.take() {
                    f.flush()?;
                    f.get_ref().sync_all()?;
                }
                saved_done = true;
                on_saved(&c)?;
            }
        }
        if let Some(every) = cfg.report_every {
            if last_report.elapsed() >= every {
                last_report = Instant::now();
                on_report(&c);
            }
        }
    }
    if let Some(mut f) = file.take() {
        f.flush()?; // stopped early: keep what was saved
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_round_trip_and_rules() {
        let mut m = Manifest::default();
        m.set("format", "cf32").unwrap();
        m.set("srate", 11_520_000u64).unwrap();
        m.set("gnb.commit", "3e52188e").unwrap();
        m.set("format", "cf32le").unwrap(); // replace keeps the order
        assert!(m.set("Bad", 1).is_err());
        assert!(m.set("ok", "a\nb").is_err());
        let back = Manifest::parse(&m.to_text()).unwrap();
        assert_eq!(back, m);
        assert_eq!(back.entries()[0], ("format".to_string(), "cf32le".to_string()));
        assert_eq!(back.get_u64("srate").unwrap(), 11_520_000);
        assert!(back.get_u64("format").is_err());
        assert!(Manifest::parse("a=1\na=2\n").is_err());
        assert!(Manifest::parse("noequals\n").is_err());
        assert_eq!(Manifest::parse("# c\n\nk=v=w\n").unwrap().get("k"), Some("v=w"));
    }

    #[test]
    fn counters_ignore_empty_blocks_for_min() {
        let mut c = Counters::default();
        c.block(0);
        c.block(10);
        c.block(4);
        c.block(0);
        assert_eq!((c.blocks, c.empty_blocks, c.block_min, c.block_max, c.rx_total), (4, 2, 4, 10, 14));
    }
}
