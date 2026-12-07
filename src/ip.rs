// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Just enough IPv4 to ping over the PDU session, in-process (no TUN):
//! - The Internet checksum (RFC 1071 §1): the one's complement of the
//!   one's complement sum of the 16-bit words, an odd octet padded with 0.
//! - IPv4 header (RFC 791 §3.1): version 4, IHL 5 (no options), total
//!   length, identification, DF, TTL, protocol, header checksum, addresses.
//! - ICMP echo / echo reply (RFC 792): type 8 / 0, code 0, checksum over
//!   the ICMP message, identifier, sequence number, data.

pub const ICMP: u8 = 1;

/// RFC 1071 over `b`.
pub fn checksum(b: &[u8]) -> u16 {
    let mut s: u32 = b.chunks(2).map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0))).sum();
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// An IPv4 packet of `payload` from `src` to `dst`.
pub fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, id: u16, payload: &[u8]) -> Vec<u8> {
    let len = (20 + payload.len()) as u16;
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x40, 0, 64, proto, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    let c = checksum(&p);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// An ICMP echo request.
pub fn echo_request(ident: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut m = vec![8, 0, 0, 0];
    m.extend_from_slice(&ident.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(data);
    let c = checksum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    m
}

#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub src: [u8; 4],
    pub ident: u16,
    pub seq: u16,
    pub data_len: usize,
}

/// The echo reply in IPv4 packet `p` for us at `me`, if it is one with
/// good checksums.
pub fn echo_reply(p: &[u8], me: [u8; 4]) -> Option<Reply> {
    let ihl = (*p.first()? & 0x0f) as usize * 4;
    if p[0] >> 4 != 4 || ihl < 20 || p.len() < ihl + 8 || checksum(&p[..ihl]) != 0 {
        return None;
    }
    let total = u16::from_be_bytes([p[2], p[3]]) as usize;
    if p[9] != ICMP || p[16..20] != me || total > p.len() || total < ihl + 8 {
        return None;
    }
    let m = &p[ihl..total];
    if m[0] != 0 || m[1] != 0 || checksum(m) != 0 {
        return None;
    }
    Some(Reply {
        src: p[12..16].try_into().ok()?,
        ident: u16::from_be_bytes([m[4], m[5]]),
        seq: u16::from_be_bytes([m[6], m[7]]),
        data_len: m.len() - 8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example_and_header() {
        // RFC 1071 §3's example words: 0001 f203 f4f5 f6f7, sum ddf2
        assert_eq!(checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), !0xddf2);
        assert_eq!(checksum(&[0xff]), !0xff00);
        let p = ipv4([10, 45, 1, 7], [10, 45, 1, 1], ICMP, 0x1234, &echo_request(9, 3, &[0xab; 56]));
        assert_eq!(p.len(), 84);
        assert_eq!(&p[..10], &[0x45, 0, 0, 84, 0x12, 0x34, 0x40, 0, 64, 1]);
        assert_eq!(checksum(&p[..20]), 0, "a header with its checksum sums to 0");
        assert_eq!(checksum(&p[20..]), 0);
    }

    #[test]
    fn reply_parse() {
        // the far end's answer: swap the addresses, type 0, same id/seq/data
        let mut m = echo_request(9, 3, b"abcd");
        m[0] = 0;
        m[2..4].copy_from_slice(&[0, 0]);
        let c = checksum(&m);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        let p = ipv4([10, 45, 1, 1], [10, 45, 1, 7], ICMP, 1, &m);
        let want = Reply { src: [10, 45, 1, 1], ident: 9, seq: 3, data_len: 4 };
        assert_eq!(echo_reply(&p, [10, 45, 1, 7]), Some(want));
        assert_eq!(echo_reply(&p, [10, 45, 1, 8]), None, "not for us");
        let mut bad = p.clone();
        bad[25] ^= 1;
        assert_eq!(echo_reply(&bad, [10, 45, 1, 7]), None, "ICMP checksum");
        let req = ipv4([10, 45, 1, 1], [10, 45, 1, 7], ICMP, 1, &echo_request(9, 3, b""));
        assert_eq!(echo_reply(&req, [10, 45, 1, 7]), None, "a request is not a reply");
    }
}
