// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! A complex float32, the sample type of the PHY. Own code.

use std::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct C32 {
    pub re: f32,
    pub im: f32,
}

impl C32 {
    pub const ZERO: C32 = C32 { re: 0.0, im: 0.0 };

    pub const fn new(re: f32, im: f32) -> Self {
        C32 { re, im }
    }

    /// e^(j*phase)
    pub fn cis(phase: f64) -> Self {
        C32 { re: phase.cos() as f32, im: phase.sin() as f32 }
    }

    pub fn conj(self) -> Self {
        C32 { re: self.re, im: -self.im }
    }

    pub fn norm_sqr(self) -> f32 {
        self.re * self.re + self.im * self.im
    }

    pub fn abs(self) -> f32 {
        self.norm_sqr().sqrt()
    }

    pub fn scale(self, k: f32) -> Self {
        C32 { re: self.re * k, im: self.im * k }
    }

    /// `self * conj(o)`
    pub fn mul_conj(self, o: C32) -> Self {
        C32 { re: self.re * o.re + self.im * o.im, im: self.im * o.re - self.re * o.im }
    }

    pub fn arg(self) -> f32 {
        self.im.atan2(self.re)
    }
}

impl Add for C32 {
    type Output = C32;
    fn add(self, o: C32) -> C32 {
        C32 { re: self.re + o.re, im: self.im + o.im }
    }
}

impl AddAssign for C32 {
    fn add_assign(&mut self, o: C32) {
        self.re += o.re;
        self.im += o.im;
    }
}

impl Sub for C32 {
    type Output = C32;
    fn sub(self, o: C32) -> C32 {
        C32 { re: self.re - o.re, im: self.im - o.im }
    }
}

impl Mul for C32 {
    type Output = C32;
    fn mul(self, o: C32) -> C32 {
        C32 { re: self.re * o.re - self.im * o.im, im: self.re * o.im + self.im * o.re }
    }
}

impl MulAssign for C32 {
    fn mul_assign(&mut self, o: C32) {
        *self = *self * o;
    }
}

impl Neg for C32 {
    type Output = C32;
    fn neg(self) -> C32 {
        C32 { re: -self.re, im: -self.im }
    }
}

/// Samples of a raw cf32 byte buffer (see `crate::iq`).
pub fn from_cf32(b: &[u8]) -> Vec<C32> {
    crate::iq::samples(b).map(|(re, im)| C32 { re, im }).collect()
}
