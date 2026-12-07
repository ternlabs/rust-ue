// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! A thin binding to the system libzmq (libzmq5), only what the UE uses.
//! Written from the public libzmq API (zmq.h, zmq_socket(3), zmq_msg_recv(3),
//! zmq_setsockopt(3)); the shape follows our sample broker's own binding
//! (Tern Labs code, not published). A pure-Rust ZMTP client may replace it
//! later, or our own transport may replace ZMQ.

#![allow(unsafe_code)]

use std::ffi::{c_char, c_int, c_long, c_short, c_void, CStr, CString};
use std::fmt;
use std::io;
use std::mem::size_of;
use std::sync::Arc;

pub const REQ: c_int = 3;
pub const REP: c_int = 4;
pub const ROUTER: c_int = 6;

pub const SNDMORE: c_int = 2;

pub const RCVMORE: c_int = 13;
pub const LINGER: c_int = 17;
pub const RCVTIMEO: c_int = 27;
pub const SNDTIMEO: c_int = 28;
pub const LAST_ENDPOINT: c_int = 32;

const POLLIN: c_short = 1;
const EAGAIN: c_int = 11;
const EINTR: c_int = 4;
const EINVAL: c_int = 22;

/// zmq_msg_t: 64 opaque bytes, pointer aligned.
#[repr(C, align(8))]
struct RawMsg([u8; 64]);

#[repr(C)]
struct RawPollItem {
    socket: *mut c_void,
    fd: c_int,
    events: c_short,
    revents: c_short,
}

#[link(name = "zmq")]
extern "C" {
    fn zmq_ctx_new() -> *mut c_void;
    fn zmq_ctx_term(ctx: *mut c_void) -> c_int;
    fn zmq_socket(ctx: *mut c_void, kind: c_int) -> *mut c_void;
    fn zmq_close(s: *mut c_void) -> c_int;
    fn zmq_setsockopt(s: *mut c_void, opt: c_int, v: *const c_void, len: usize) -> c_int;
    fn zmq_getsockopt(s: *mut c_void, opt: c_int, v: *mut c_void, len: *mut usize) -> c_int;
    fn zmq_bind(s: *mut c_void, addr: *const c_char) -> c_int;
    fn zmq_connect(s: *mut c_void, addr: *const c_char) -> c_int;
    fn zmq_send(s: *mut c_void, buf: *const c_void, len: usize, flags: c_int) -> c_int;
    fn zmq_msg_init(m: *mut RawMsg) -> c_int;
    fn zmq_msg_recv(m: *mut RawMsg, s: *mut c_void, flags: c_int) -> c_int;
    fn zmq_msg_data(m: *mut RawMsg) -> *mut c_void;
    fn zmq_msg_size(m: *const RawMsg) -> usize;
    fn zmq_msg_close(m: *mut RawMsg) -> c_int;
    fn zmq_errno() -> c_int;
    fn zmq_strerror(e: c_int) -> *const c_char;
    fn zmq_poll(items: *mut RawPollItem, n: c_int, timeout: c_long) -> c_int;
}

/// A libzmq error number.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Error(pub c_int);

impl Error {
    fn last() -> Self {
        Error(unsafe { zmq_errno() })
    }
    /// A timeout (RCVTIMEO/SNDTIMEO) or a would-block.
    pub fn is_again(self) -> bool {
        self.0 == EAGAIN
    }
    /// Interrupted by a signal.
    pub fn is_intr(self) -> bool {
        self.0 == EINTR
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // zmq_strerror returns a static string for every errno
        let s = unsafe { CStr::from_ptr(zmq_strerror(self.0)) };
        write!(f, "{} (errno {})", s.to_string_lossy(), self.0)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        let kind = if e.is_again() { io::ErrorKind::TimedOut } else { io::ErrorKind::Other };
        io::Error::new(kind, format!("zmq: {e}"))
    }
}

pub type Result<T> = std::result::Result<T, Error>;

fn check(rc: c_int) -> Result<c_int> {
    if rc < 0 {
        Err(Error::last())
    } else {
        Ok(rc)
    }
}

struct Ctx(*mut c_void);

// libzmq contexts are thread safe.
unsafe impl Send for Ctx {}
unsafe impl Sync for Ctx {}

impl Drop for Ctx {
    fn drop(&mut self) {
        // every socket holds an Arc<Ctx>, so all are closed by now
        unsafe { while zmq_ctx_term(self.0) != 0 && zmq_errno() == EINTR {} }
    }
}

/// A libzmq context, shared by the sockets made from it.
#[derive(Clone)]
pub struct Context(Arc<Ctx>);

impl Context {
    pub fn new() -> Self {
        let p = unsafe { zmq_ctx_new() };
        assert!(!p.is_null(), "zmq_ctx_new failed");
        Context(Arc::new(Ctx(p)))
    }

    pub fn socket(&self, kind: c_int) -> Result<Socket> {
        let raw = unsafe { zmq_socket(self.0 .0, kind) };
        if raw.is_null() {
            return Err(Error::last());
        }
        Ok(Socket { raw, _ctx: self.0.clone() })
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

/// One socket. Movable to another thread, not shareable (libzmq rule).
pub struct Socket {
    raw: *mut c_void,
    _ctx: Arc<Ctx>,
}

unsafe impl Send for Socket {}

impl Drop for Socket {
    fn drop(&mut self) {
        unsafe { zmq_close(self.raw) };
    }
}

impl Socket {
    pub fn set_int(&self, opt: c_int, v: c_int) -> Result<()> {
        let p = &v as *const c_int as *const c_void;
        check(unsafe { zmq_setsockopt(self.raw, opt, p, size_of::<c_int>()) }).map(|_| ())
    }

    pub fn get_int(&self, opt: c_int) -> Result<c_int> {
        let (mut v, mut len): (c_int, usize) = (0, size_of::<c_int>());
        let p = &mut v as *mut c_int as *mut c_void;
        check(unsafe { zmq_getsockopt(self.raw, opt, p, &mut len) })?;
        Ok(v)
    }

    /// The endpoint actually bound (resolves a `*` port).
    pub fn last_endpoint(&self) -> Result<String> {
        let mut buf = [0u8; 256];
        let mut len = buf.len();
        let p = buf.as_mut_ptr() as *mut c_void;
        check(unsafe { zmq_getsockopt(self.raw, LAST_ENDPOINT, p, &mut len) })?;
        let s = CStr::from_bytes_until_nul(&buf).map_err(|_| Error(EINVAL))?;
        Ok(s.to_string_lossy().into_owned())
    }

    pub fn bind(&self, addr: &str) -> Result<()> {
        let c = CString::new(addr).map_err(|_| Error(EINVAL))?;
        check(unsafe { zmq_bind(self.raw, c.as_ptr()) }).map(|_| ())
    }

    pub fn connect(&self, addr: &str) -> Result<()> {
        let c = CString::new(addr).map_err(|_| Error(EINVAL))?;
        check(unsafe { zmq_connect(self.raw, c.as_ptr()) }).map(|_| ())
    }

    pub fn send(&self, buf: &[u8], flags: c_int) -> Result<()> {
        let p = buf.as_ptr() as *const c_void;
        check(unsafe { zmq_send(self.raw, p, buf.len(), flags) }).map(|_| ())
    }

    /// Receive one frame into `msg` (its old content is released).
    pub fn recv(&self, msg: &mut Message, flags: c_int) -> Result<usize> {
        let n = check(unsafe { zmq_msg_recv(&mut msg.raw, self.raw, flags) })?;
        Ok(n as usize)
    }

    /// Whether the frame just received has more frames after it.
    pub fn more(&self) -> bool {
        self.get_int(RCVMORE).is_ok_and(|v| v != 0)
    }

    /// Wait up to `timeout_ms` for a frame to read.
    pub fn poll_in(&self, timeout_ms: i64) -> Result<bool> {
        let mut it = RawPollItem { socket: self.raw, fd: 0, events: POLLIN, revents: 0 };
        check(unsafe { zmq_poll(&mut it, 1, timeout_ms as c_long) })?;
        Ok(it.revents & POLLIN != 0)
    }
}

/// A received frame, owned by libzmq until dropped.
pub struct Message {
    raw: RawMsg,
}

impl Message {
    pub fn new() -> Self {
        let mut m = Message { raw: RawMsg([0; 64]) };
        // zmq_msg_init cannot fail
        unsafe { zmq_msg_init(&mut m.raw) };
        m
    }

    pub fn data(&mut self) -> &[u8] {
        unsafe {
            let n = zmq_msg_size(&self.raw);
            if n == 0 {
                return &[];
            }
            std::slice::from_raw_parts(zmq_msg_data(&mut self.raw) as *const u8, n)
        }
    }
}

impl Default for Message {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Message {
    fn drop(&mut self) {
        unsafe { zmq_msg_close(&mut self.raw) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn req_rep_over_loopback() {
        let ctx = Context::new();
        let rep = ctx.socket(REP).unwrap();
        rep.bind("tcp://127.0.0.1:*").unwrap();
        let ep = rep.last_endpoint().unwrap();
        assert!(ep.starts_with("tcp://127.0.0.1:"), "{ep}");
        let req = ctx.socket(REQ).unwrap();
        req.set_int(LINGER, 0).unwrap();
        req.connect(&ep).unwrap();
        req.send(&[0xFF], 0).unwrap();
        let mut m = Message::new();
        assert_eq!(rep.recv(&mut m, 0).unwrap(), 1);
        assert_eq!(m.data(), &[0xFF]);
        assert!(!rep.more());
        rep.send(b"abc", 0).unwrap();
        assert_eq!(req.recv(&mut m, 0).unwrap(), 3);
        assert_eq!(m.data(), b"abc");
    }

    #[test]
    fn timeout_is_again() {
        let ctx = Context::new();
        let rep = ctx.socket(REP).unwrap();
        rep.set_int(RCVTIMEO, 20).unwrap();
        rep.bind("tcp://127.0.0.1:*").unwrap();
        let mut m = Message::new();
        let e = rep.recv(&mut m, 0).unwrap_err();
        assert!(e.is_again(), "{e}");
        assert_eq!(io::Error::from(e).kind(), io::ErrorKind::TimedOut);
        assert!(!rep.poll_in(10).unwrap());
    }
}
