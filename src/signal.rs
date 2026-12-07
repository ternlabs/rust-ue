// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! SIGINT/SIGTERM set a stop flag (`docker stop` sends SIGTERM to PID 1).

#![allow(unsafe_code)]

use std::ffi::c_int;
use std::sync::atomic::{AtomicBool, Ordering};

/// Set by SIGINT or SIGTERM once `install` ran.
pub static STOP: AtomicBool = AtomicBool::new(false);

const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;

extern "C" fn on_signal(_: c_int) {
    // an atomic store is async-signal-safe
    STOP.store(true, Ordering::SeqCst);
}

extern "C" {
    // libc signal(2); glibc gives it BSD semantics (handler stays installed)
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
}

pub fn install() {
    unsafe {
        signal(SIGINT, on_signal);
        signal(SIGTERM, on_signal);
    }
}
