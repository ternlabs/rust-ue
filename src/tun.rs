// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! A Linux TUN device, so programs outside the UE send and receive IP
//! packets over the PDU session.
//!
//! Written from the Linux kernel's TUN/TAP interface
//! (Documentation/networking/tuntap.rst) and the uapi header
//! `linux/if_tun.h`: open `/dev/net/tun`, then the `TUNSETIFF` ioctl with
//! a `struct ifreq` naming the device and setting `IFF_TUN | IFF_NO_PI`.
//! After that each read(2) returns one IP packet, and each write(2)
//! sends one. With `IFF_NO_PI` a packet has no 4-octet header in front.
//!
//! The ioctl is the only call that safe Rust cannot make, so it is the
//! only `unsafe` here. Open, read and write go through `std::fs::File`.
//! The fd is non-blocking: the slot worker polls it once per slot and never
//! waits on it. Setting the address, the MTU and the routes runs
//! iproute2's `ip` on its own thread, once the PDU session gives the
//! address.
//!
//! The process needs CAP_NET_ADMIN (docker `cap_add: [NET_ADMIN]`) and
//! the device node `/dev/net/tun`.

#![allow(unsafe_code)]

use std::ffi::{c_int, c_ulong};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;

/// `IFNAMSIZ` (linux/if.h), the terminating NUL included.
const IFNAMSIZ: usize = 16;
/// `IFF_TUN` (linux/if_tun.h): an IP-level device, no Ethernet header.
const IFF_TUN: u16 = 0x0001;
/// `IFF_NO_PI` (linux/if_tun.h): no packet information header.
const IFF_NO_PI: u16 = 0x1000;
/// `TUNSETIFF` = `_IOW('T', 202, int)`: direction write (1 << 30), size 4
/// (<< 16), type 'T' (<< 8), number 202.
const TUNSETIFF: c_ulong = (1 << 30) | (4 << 16) | ((b'T' as c_ulong) << 8) | 202;
/// `O_NONBLOCK` on x86-64 and arm64 (asm-generic/fcntl.h, 00004000).
const O_NONBLOCK: c_int = 0o4000;
/// `struct ifreq` is 40 octets on 64-bit Linux: the name, then a 24-octet
/// union whose first member used here is `short ifr_flags`.
const IFREQ_LEN: usize = 40;

extern "C" {
    // libc ioctl(2); variadic, the third argument a pointer
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

/// The `struct ifreq` for TUNSETIFF: `name` (at most 15 octets, no NUL),
/// then the flags in host order.
fn ifreq(name: &str, flags: u16) -> io::Result<[u8; IFREQ_LEN]> {
    let n = name.as_bytes();
    if n.is_empty() || n.len() >= IFNAMSIZ || n.contains(&0) || n.contains(&b'/') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("bad interface name {name:?}")));
    }
    let mut r = [0u8; IFREQ_LEN];
    r[..n.len()].copy_from_slice(n);
    r[IFNAMSIZ..IFNAMSIZ + 2].copy_from_slice(&flags.to_ne_bytes());
    Ok(r)
}

/// An open TUN device.
pub struct Tun {
    f: File,
    /// the name the kernel gave it (the one asked for, or `tun%d` filled in)
    pub name: String,
}

impl Tun {
    /// Create (or attach to) the TUN device `name`, non-blocking.
    pub fn open(name: &str) -> io::Result<Tun> {
        let mut r = ifreq(name, IFF_TUN | IFF_NO_PI)?;
        let f = OpenOptions::new().read(true).write(true).custom_flags(O_NONBLOCK).open("/dev/net/tun")?;
        // SAFETY: `r` is a writable buffer of the size of struct ifreq and
        // lives for the call; the kernel reads the name and flags and
        // writes back the name. The fd is open for the whole call.
        let rc = unsafe { ioctl(f.as_raw_fd(), TUNSETIFF, r.as_mut_ptr()) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let end = r[..IFNAMSIZ].iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ);
        Ok(Tun { f, name: String::from_utf8_lossy(&r[..end]).into_owned() })
    }

    /// One packet the kernel routed into the device, or None when there is
    /// none now.
    pub fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self.f.read(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Hand one packet to the kernel, as received from the network.
    pub fn send(&mut self, pkt: &[u8]) -> io::Result<()> {
        let n = self.f.write(pkt)?;
        if n != pkt.len() {
            return Err(io::Error::other(format!("short write {n} of {}", pkt.len())));
        }
        Ok(())
    }
}

/// The `ip` commands that give device `dev` the address `addr`/32, the MTU
/// and the routes, and set it up. Routes are CIDR strings.
///
/// `old` is the address of the attach before a recovery, if any. A new
/// address replaces the old one. The same address is not put back: the
/// device kept it, unless something outside moved it on purpose (a gateway
/// that hands the address to a host behind the UE removes it from the
/// device), and adding it again would take that host's downlink back.
pub fn ip_commands(dev: &str, addr: [u8; 4], old: Option<[u8; 4]>, mtu: u16, routes: &[String]) -> Vec<Vec<String>> {
    let cidr = |a: [u8; 4]| format!("{}.{}.{}.{}/32", a[0], a[1], a[2], a[3]);
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut c = Vec::new();
    match old {
        Some(o) if o == addr => {}
        Some(o) => {
            c.push(s(&["addr", "del", &cidr(o), "dev", dev]));
            c.push(s(&["addr", "replace", &cidr(addr), "dev", dev]));
        }
        None => c.push(s(&["addr", "replace", &cidr(addr), "dev", dev])),
    }
    c.push(s(&["link", "set", "dev", dev, "mtu", &mtu.to_string(), "up"]));
    for r in routes {
        c.push(s(&["route", "replace", r, "dev", dev]));
    }
    c
}

/// Run `cmds` through `ip` on a new thread, in order, stopping at the first
/// failure; each outcome is printed as a `tun ip` line.
pub fn configure(cmds: Vec<Vec<String>>) -> std::thread::JoinHandle<bool> {
    std::thread::spawn(move || {
        for c in cmds {
            let out = std::process::Command::new("ip").args(&c).output();
            let (ok, why) = match out {
                Ok(o) if o.status.success() => (true, String::new()),
                Ok(o) => (false, String::from_utf8_lossy(&o.stderr).trim().to_string()),
                Err(e) => (false, e.to_string()),
            };
            println!(
                "tun ip ok={ok} cmd=\"ip {}\"{}",
                c.join(" "),
                if ok { String::new() } else { format!(" err=\"{why}\"") }
            );
            if !ok {
                return false;
            }
        }
        true
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunsetiff_value() {
        // the value of _IOW('T', 202, int) on Linux
        assert_eq!(TUNSETIFF, 0x4004_54ca);
    }

    #[test]
    fn ifreq_layout() {
        let r = ifreq("rue0", IFF_TUN | IFF_NO_PI).unwrap();
        assert_eq!(&r[..5], b"rue0\0");
        assert_eq!(u16::from_ne_bytes([r[16], r[17]]), 0x1001);
        assert!(r[18..].iter().all(|&b| b == 0));
        assert!(ifreq("", 0).is_err());
        assert!(ifreq("a-name-of-16-oct", 0).is_err(), "no room for the NUL");
        assert!(ifreq("fifteen-octets-", 0).is_ok());
        assert!(ifreq("a/b", 0).is_err());
    }

    #[test]
    fn ip_command_list() {
        let r = ["10.45.0.0/16".to_string()];
        let j = |c: Vec<Vec<String>>| c.iter().map(|x| x.join(" ")).collect::<Vec<_>>();
        let link = "link set dev rue0 mtu 1400 up";
        let route = "route replace 10.45.0.0/16 dev rue0";
        // first attach
        let c = j(ip_commands("rue0", [10, 45, 1, 7], None, 1400, &r));
        assert_eq!(c, ["addr replace 10.45.1.7/32 dev rue0", link, route]);
        // a recovery with a new address drops the old one
        let c = j(ip_commands("rue0", [10, 45, 1, 8], Some([10, 45, 1, 7]), 1400, &r));
        assert_eq!(c, ["addr del 10.45.1.7/32 dev rue0", "addr replace 10.45.1.8/32 dev rue0", link, route]);
        // a recovery with the same address leaves the address alone
        let c = j(ip_commands("rue0", [10, 45, 1, 7], Some([10, 45, 1, 7]), 1400, &r));
        assert_eq!(c, [link, route]);
    }
}
