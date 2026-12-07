// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Cut the stream into slots once the frame timing is known. Stream
//! position is time: slot n of the timeline starts at frame_start + n *
//! SLOT_SAMPLES, its SFN and slot number follow from the acquired frame.

use super::cplx::C32;
use super::ofdm::SLOT_SAMPLES;

/// One slot handed out by `Slots::next`.
pub struct Slot<'a> {
    /// stream position of the slot's first sample
    pub pos: u64,
    pub sfn: u16,
    /// slot number in the frame (mu = 0: 0..10)
    pub n: usize,
    pub x: &'a [C32],
}

pub struct Slots {
    buf: Vec<C32>,
    /// stream position of buf[0]
    base: u64,
    /// timing: stream position of the start of frame `sfn0` (may be < 0)
    timing: Option<(i64, u16)>,
    /// index of the next slot to hand out, counted from the timing's frame
    next: i64,
    /// samples kept before timing is known
    keep: usize,
}

impl Slots {
    pub fn new(keep: usize) -> Self {
        Slots { buf: Vec::new(), base: 0, timing: None, next: 0, keep }
    }

    pub fn push(&mut self, block: &[C32]) {
        self.buf.extend_from_slice(block);
        if self.timing.is_none() && self.buf.len() > self.keep {
            let drop = self.buf.len() - self.keep;
            self.buf.drain(..drop);
            self.base += drop as u64;
        }
    }

    /// Set the frame timing; the first slot handed out is the first one
    /// that starts at or after the oldest sample held.
    pub fn set_timing(&mut self, frame_start: i64, sfn: u16) {
        if self.timing.is_some() {
            return;
        }
        self.timing = Some((frame_start, sfn));
        let d = self.base as i64 - frame_start;
        self.next = d.div_euclid(SLOT_SAMPLES as i64) + (d.rem_euclid(SLOT_SAMPLES as i64) != 0) as i64;
    }

    /// Drop the slot handed out last and return the next complete one.
    pub fn next_slot(&mut self) -> Option<Slot<'_>> {
        let (fs, sfn0) = self.timing?;
        let start = fs + self.next * SLOT_SAMPLES as i64;
        // release everything before this slot
        let rel = (start - self.base as i64).max(0) as usize;
        if rel > 0 {
            self.buf.drain(..rel.min(self.buf.len()));
            self.base += rel as u64;
        }
        let off = (start - self.base as i64) as usize;
        if off + SLOT_SAMPLES > self.buf.len() {
            return None;
        }
        let n = self.next;
        self.next += 1;
        let frame = n.div_euclid(10);
        Some(Slot {
            pos: start as u64,
            sfn: (sfn0 as i64 + frame).rem_euclid(1024) as u16,
            n: n.rem_euclid(10) as usize,
            x: &self.buf[off..off + SLOT_SAMPLES],
        })
    }

    pub fn held(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_follow_the_frame() {
        let mut s = Slots::new(3 * SLOT_SAMPLES);
        let block: Vec<C32> = (0..SLOT_SAMPLES).map(|i| C32::new(i as f32, 0.0)).collect();
        for _ in 0..5 {
            s.push(&block);
        }
        // only 3 slots kept: base = 2 slots; frame 1023 started 1.5 slots before 0
        let fs = -(SLOT_SAMPLES as i64 * 3 / 2);
        s.set_timing(fs, 1023);
        let a = s.next_slot().unwrap();
        // first slot start >= base (2 slots): slot index 4 from fs = 2.5 slots
        assert_eq!((a.pos, a.sfn, a.n), (5 * SLOT_SAMPLES as u64 / 2, 1023, 4));
        assert_eq!(a.x[0].re, (SLOT_SAMPLES / 2) as f32);
        let b = s.next_slot().unwrap();
        assert_eq!((b.sfn, b.n), (1023, 5));
        assert!(s.next_slot().is_none());
        for _ in 0..5 {
            s.push(&block);
        }
        let mut last = (0, 0);
        while let Some(x) = s.next_slot() {
            last = (x.sfn, x.n);
        }
        assert_eq!(last, (0, 0));
        assert!(s.held() < 2 * SLOT_SAMPLES);
    }
}
