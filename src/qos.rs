// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! The QoS rules of a PDU session: which QoS flow an uplink packet belongs
//! to. TS 24.501 V15.7.0:
//! - QoS rules IE (§9.11.4.13, Figures 9.11.4.13.1 to .4, Table
//!   9.11.4.13.1): per rule its identifier, length, rule operation, DQR
//!   bit, packet filters (direction, identifier, components), precedence
//!   and QFI.
//! - QoS flow descriptions IE (§9.11.4.12): per QFI an operation and
//!   parameters; only the 5QI is kept, and without one the 5QI is the QFI.
//! - [`Rules::apply`]: the operations of an ESTABLISHMENT ACCEPT or a
//!   MODIFICATION COMMAND, all or nothing, with the 5GSM cause of §6.3.2.4
//!   when they are in error.
//! - [`Rules::classify`] (§6.2.5.1.3): the rules in increasing precedence
//!   value, their uplink and bidirectional filters; the first match gives
//!   the QFI, no match means the packet is discarded.
//!
//! Not done: the UE-requested PDU session modification and release that
//! §6.3.2.4 asks for when a command deletes the default rule, leaves a rule
//! without filters, or gives a rule the default rule's precedence. Those
//! are refused with cause 83. A GBR rule without a flow description is not
//! checked for. Filters on IPv6, MAC, VLAN, Ethertype or the flow label are
//! read but match no packet, since the session is IPv4. Only the first
//! fragment of a fragmented packet has ports to match.

use std::collections::BTreeMap;

pub const SEMANTIC_QOS: u8 = 83;
pub const SYNTAX_QOS: u8 = 84;
pub const SEMANTIC_FILTER: u8 = 44;
pub const SYNTAX_FILTER: u8 = 45;

/// A 5GSM cause (§9.11.4.2) and what was wrong, for the log.
pub type Fault = (u8, String);

fn fault<T>(cause: u8, why: impl Into<String>) -> Result<T, Fault> {
    Err((cause, why.into()))
}

/// A packet filter component. Remote is the far end, local is the UE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    Any,
    /// address and mask
    Remote(u32, u32),
    Local(u32, u32),
    Proto(u8),
    LocalPort(u16, u16),
    RemotePort(u16, u16),
    Spi(u32),
    /// type of service and mask
    Tos(u8, u8),
    /// a component no IPv4 packet has
    Never,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub id: u8,
    /// 1 downlink only, 2 uplink only, 3 both
    pub dir: u8,
    pub parts: Vec<Part>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: u8,
    pub default: bool,
    pub precedence: u8,
    pub qfi: u8,
    pub filters: Vec<Filter>,
}

/// A session's QoS rules and the 5QI of each described QoS flow.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    /// in the order they were last created or changed
    pub rules: Vec<Rule>,
    pub flows: BTreeMap<u8, u8>,
}

/// What the matching needs of an IPv4 packet (RFC 791).
struct Ip {
    tos: u8,
    proto: u8,
    src: u32,
    dst: u32,
    /// source and destination port
    ports: Option<(u16, u16)>,
    spi: Option<u32>,
}

fn be32(b: &[u8]) -> u32 {
    b.iter().fold(0, |a, &x| (a << 8) | x as u32)
}

fn be16(b: &[u8]) -> u16 {
    be32(b) as u16
}

impl Ip {
    fn parse(p: &[u8]) -> Option<Ip> {
        let ihl = (p.first()? & 0x0f) as usize * 4;
        if p[0] >> 4 != 4 || ihl < 20 || p.len() < ihl {
            return None;
        }
        let proto = p[9];
        // the transport header is in the first fragment only
        let l4 = if be16(&p[6..8]) & 0x1fff == 0 { &p[ihl..] } else { &[][..] };
        Some(Ip {
            tos: p[1],
            proto,
            src: be32(&p[12..16]),
            dst: be32(&p[16..20]),
            // TCP, UDP, DCCP and SCTP start with the two ports
            ports: l4.get(..4).filter(|_| matches!(proto, 6 | 17 | 33 | 132)).map(|b| (be16(&b[..2]), be16(&b[2..]))),
            // ESP (RFC 4303) and AH (RFC 4302)
            spi: match proto {
                50 => l4.get(..4).map(be32),
                51 => l4.get(4..8).map(be32),
                _ => None,
            },
        })
    }
}

impl Part {
    /// Whether an uplink packet has it: its source is the UE.
    fn matches(&self, p: &Ip) -> bool {
        match *self {
            Part::Any => true,
            Part::Remote(a, m) => p.dst & m == a & m,
            Part::Local(a, m) => p.src & m == a & m,
            Part::Proto(x) => p.proto == x,
            Part::LocalPort(lo, hi) => p.ports.is_some_and(|(s, _)| (lo..=hi).contains(&s)),
            Part::RemotePort(lo, hi) => p.ports.is_some_and(|(_, d)| (lo..=hi).contains(&d)),
            Part::Spi(x) => p.spi == Some(x),
            Part::Tos(v, m) => p.tos & m == v & m,
            Part::Never => false,
        }
    }
}

/// The components of one packet filter (Table 9.11.4.13.1).
fn parts(mut b: &[u8]) -> Result<Vec<Part>, Fault> {
    let (mut out, mut seen) = (vec![], vec![]);
    while let Some((&t, rest)) = b.split_first() {
        let n = match t {
            0x01 => 0,
            0x10 | 0x11 => 8,
            0x21 | 0x23 => 17,
            0x30 | 0x85 | 0x86 => 1,
            0x40 | 0x50 | 0x70 | 0x83 | 0x84 | 0x87 => 2,
            0x41 | 0x51 | 0x60 => 4,
            0x80 => 3,
            0x81 | 0x82 => 6,
            _ => return fault(SYNTAX_FILTER, format!("filter component type 0x{t:02x}")),
        };
        let Some(v) = rest.get(..n) else {
            return fault(SYNTAX_FILTER, format!("filter component 0x{t:02x} truncated"));
        };
        if seen.contains(&t) {
            return fault(SYNTAX_FILTER, format!("filter component 0x{t:02x} twice"));
        }
        seen.push(t);
        b = &rest[n..];
        out.push(match t {
            0x01 => Part::Any,
            0x10 => Part::Remote(be32(&v[..4]), be32(&v[4..])),
            0x11 => Part::Local(be32(&v[..4]), be32(&v[4..])),
            0x30 => Part::Proto(v[0]),
            0x40 => Part::LocalPort(be16(v), be16(v)),
            0x50 => Part::RemotePort(be16(v), be16(v)),
            0x41 | 0x51 => {
                let (lo, hi) = (be16(&v[..2]), be16(&v[2..]));
                if lo > hi {
                    return fault(SEMANTIC_FILTER, format!("port range {lo} to {hi}"));
                }
                if t == 0x41 {
                    Part::LocalPort(lo, hi)
                } else {
                    Part::RemotePort(lo, hi)
                }
            }
            0x60 => Part::Spi(be32(v)),
            0x70 => Part::Tos(v[0], v[1]),
            _ => Part::Never,
        });
    }
    if out.is_empty() {
        return fault(SYNTAX_FILTER, "filter without components");
    }
    if out.len() > 1 && out.contains(&Part::Any) {
        return fault(SYNTAX_FILTER, "match-all with other components");
    }
    Ok(out)
}

/// `n` packet filters from the start of `b`, and what follows them.
fn filters(mut b: &[u8], n: usize) -> Result<(Vec<Filter>, &[u8]), Fault> {
    let mut out: Vec<Filter> = vec![];
    for _ in 0..n {
        let body = b.get(1).and_then(|&l| b.get(2..2 + l as usize));
        let Some(body) = body else { return fault(SYNTAX_QOS, "packet filter truncated") };
        let (id, dir) = (b[0] & 0x0f, (b[0] >> 4) & 3);
        if dir == 0 {
            return fault(SYNTAX_FILTER, format!("filter {id} direction 0"));
        }
        if out.iter().any(|f| f.id == id) {
            return fault(SYNTAX_FILTER, format!("filter {id} twice"));
        }
        out.push(Filter { id, dir, parts: parts(body)? });
        b = &b[2 + body.len()..];
    }
    Ok((out, b))
}

impl Rules {
    /// Apply a QoS rules IE and a QoS flow descriptions IE (their values;
    /// empty when absent). On a fault nothing has changed.
    pub fn apply(&mut self, rules: &[u8], flows: &[u8]) -> Result<(), Fault> {
        let mut next = self.clone();
        next.apply_rules(rules)?;
        next.apply_flows(flows)?;
        *self = next;
        Ok(())
    }

    fn apply_rules(&mut self, mut b: &[u8]) -> Result<(), Fault> {
        while !b.is_empty() {
            let body = b.get(1..3).and_then(|l| b.get(3..3 + be16(l) as usize));
            let Some(body) = body else { return fault(SYNTAX_QOS, "QoS rule truncated") };
            self.apply_rule(b[0], body)?;
            b = &b[3 + body.len()..];
        }
        // case a 5: of two rules with one precedence the old one goes
        let mut i = 0;
        while i < self.rules.len() {
            let r = &self.rules[i];
            let twin = self.rules[i + 1..].iter().find(|x| x.precedence == r.precedence);
            match twin {
                Some(x) if x.default || r.default => {
                    return fault(SEMANTIC_QOS, format!("rules {} and {} share the default's precedence", r.id, x.id));
                }
                Some(_) => drop(self.rules.remove(i)),
                None => i += 1,
            }
        }
        Ok(())
    }

    /// One rule: its identifier, and what follows its length.
    fn apply_rule(&mut self, id: u8, b: &[u8]) -> Result<(), Fault> {
        let Some((&o, rest)) = b.split_first() else { return fault(SYNTAX_QOS, format!("rule {id} empty")) };
        let (op, dqr, n) = (o >> 5, o & 0x10 != 0, (o & 0x0f) as usize);
        if id == 0 || !(1..=6).contains(&op) {
            return fault(SYNTAX_QOS, format!("rule {id} operation {op}"));
        }
        // create, add, replace and delete filters need a list; delete the
        // rule and change no filter must have none
        if (n == 0) != matches!(op, 2 | 6) {
            return fault(SYNTAX_QOS, format!("rule {id} operation {op} with {n} filters"));
        }
        let at = self.rules.iter().position(|r| r.id == id);
        if op == 2 {
            return match at {
                _ if !rest.is_empty() => fault(SYNTAX_QOS, format!("rule {id} delete with {} octets", rest.len())),
                Some(i) if self.rules[i].default => fault(SEMANTIC_QOS, format!("rule {id} is the default, deleted")),
                Some(i) => {
                    self.rules.remove(i);
                    Ok(())
                }
                None => Ok(()),
            };
        }
        let (list, ids, tail) = if op == 5 {
            let Some(ids) = rest.get(..n) else { return fault(SYNTAX_QOS, format!("rule {id} filter list truncated")) };
            (vec![], ids.iter().map(|x| x & 0x0f).collect::<Vec<u8>>(), &rest[n..])
        } else {
            let (list, tail) = filters(rest, n)?;
            (list, vec![], tail)
        };
        let (precedence, qfi) = match *tail {
            [p, q] => (Some(p), Some(q & 0x3f)),
            [p] if op != 1 => (Some(p), None),
            [] if op != 1 => (None, None),
            _ => return fault(SYNTAX_QOS, format!("rule {id} with {} octets after the filters", tail.len())),
        };
        if qfi == Some(0) {
            return fault(SYNTAX_QOS, format!("rule {id} QFI 0"));
        }
        if let (1, Some(precedence), Some(qfi)) = (op, precedence, qfi) {
            if let Some(i) = at {
                if self.rules[i].default {
                    return fault(SEMANTIC_QOS, format!("rule {id} is the default, created again"));
                }
                self.rules.remove(i);
            }
            if dqr && self.rules.iter().any(|r| r.default) {
                return fault(SEMANTIC_QOS, format!("rule {id} is a second default"));
            }
            self.rules.push(Rule { id, default: dqr, precedence, qfi, filters: list });
            return Ok(());
        }
        let Some(i) = at else { return fault(SEMANTIC_QOS, format!("rule {id} changed but not there")) };
        if self.rules[i].default != dqr {
            return fault(SEMANTIC_QOS, format!("rule {id} changed with DQR {}", u8::from(dqr)));
        }
        let mut r = self.rules.remove(i);
        match op {
            // a filter with an identifier already there replaces it
            3 => {
                r.filters.retain(|f| list.iter().all(|x| x.id != f.id));
                r.filters.extend(list);
            }
            4 => r.filters = list,
            5 => r.filters.retain(|f| !ids.contains(&f.id)),
            _ => {}
        }
        if r.filters.is_empty() {
            return fault(SEMANTIC_QOS, format!("rule {id} left without filters"));
        }
        r.precedence = precedence.unwrap_or(r.precedence);
        r.qfi = qfi.unwrap_or(r.qfi);
        self.rules.push(r);
        Ok(())
    }

    fn apply_flows(&mut self, mut b: &[u8]) -> Result<(), Fault> {
        while !b.is_empty() {
            let &[q, o, e, ref rest @ ..] = b else { return fault(SYNTAX_QOS, "QoS flow description truncated") };
            let (qfi, op, replace) = (q & 0x3f, o >> 5, e & 0x40 != 0);
            b = rest;
            let mut five_qi = None;
            for _ in 0..e & 0x3f {
                let v = b.get(1).and_then(|&l| b.get(2..2 + l as usize));
                let Some(v) = v else { return fault(SYNTAX_QOS, format!("QFI {qfi} parameters truncated")) };
                if b[0] == 0x01 {
                    let &[x] = v else { return fault(SYNTAX_QOS, format!("QFI {qfi} 5QI of {} octets", v.len())) };
                    five_qi = Some(x);
                }
                b = &b[2 + v.len()..];
            }
            match op {
                1 if qfi != 0 => drop(self.flows.insert(qfi, five_qi.unwrap_or(qfi))),
                2 => drop(self.flows.remove(&qfi)),
                3 => match self.flows.get_mut(&qfi) {
                    Some(x) if replace => *x = five_qi.unwrap_or(qfi),
                    Some(x) => *x = five_qi.unwrap_or(*x),
                    None => return fault(SEMANTIC_QOS, format!("QFI {qfi} changed but not described")),
                },
                _ => return fault(SYNTAX_QOS, format!("QFI {qfi} operation {op}")),
            }
        }
        Ok(())
    }

    /// The QFI of an uplink IP packet; None when no rule matches.
    pub fn classify(&self, pkt: &[u8]) -> Option<u8> {
        let ip = Ip::parse(pkt)?;
        let hit = |f: &Filter| f.dir & 2 != 0 && f.parts.iter().all(|p| p.matches(&ip));
        self.rules.iter().filter(|r| r.filters.iter().any(hit)).min_by_key(|r| r.precedence).map(|r| r.qfi)
    }

    /// The 5QI of a QoS flow: the QFI itself when none is described.
    pub fn five_qi(&self, qfi: u8) -> u8 {
        self.flows.get(&qfi).copied().unwrap_or(qfi)
    }

    /// One log line per rule, without its addresses.
    pub fn lines(&self) -> Vec<String> {
        let line = |r: &Rule| {
            format!(
                "nas qos_rule id={} precedence={} qfi={} 5qi={} default={} filters={}",
                r.id,
                r.precedence,
                r.qfi,
                self.five_qi(r.qfi),
                u8::from(r.default),
                r.filters.len()
            )
        };
        self.rules.iter().map(line).collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A rule as it is coded: identifier, operation, DQR, filter list, the rest.
    pub(crate) fn rule(id: u8, op: u8, dqr: bool, n: u8, list: &[u8], tail: &[u8]) -> Vec<u8> {
        let len = (1 + list.len() + tail.len()) as u16;
        let mut b = vec![id];
        b.extend_from_slice(&len.to_be_bytes());
        b.push(op << 5 | u8::from(dqr) << 4 | n);
        b.extend_from_slice(list);
        b.extend_from_slice(tail);
        b
    }

    /// The default rule: match-all both ways, precedence 255, QFI 1.
    pub(crate) fn default_rule() -> Vec<u8> {
        rule(1, 1, true, 1, &[0x31, 1, 0x01], &[255, 1])
    }

    /// UDP to remote port 7000 both ways, precedence 10, QFI 2.
    pub(crate) fn udp_rule() -> Vec<u8> {
        rule(2, 1, false, 1, &[0x31, 5, 0x30, 17, 0x50, 0x1b, 0x58], &[10, 2])
    }

    /// An IPv4 packet from 10.45.0.2 to 10.45.0.1 with these ports.
    pub(crate) fn packet(proto: u8, sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, proto, 0, 0, 10, 45, 0, 2, 10, 45, 0, 1];
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&[0, 8, 0, 0]);
        p
    }

    fn two() -> Rules {
        let mut r = Rules::default();
        // QFI 1 without a 5QI parameter beyond its own; QFI 2 with 5QI 5 and
        // an averaging window, which is skipped
        let flows = [1, 0x20, 0x41, 1, 1, 9, 2, 0x20, 0x42, 6, 2, 7, 208, 1, 1, 5];
        r.apply(&[default_rule(), udp_rule()].concat(), &flows).unwrap();
        r
    }

    #[test]
    fn the_lowest_precedence_value_wins() {
        let r = two();
        assert_eq!((r.five_qi(1), r.five_qi(2), r.five_qi(7)), (9, 5, 7));
        assert_eq!(r.classify(&packet(17, 4000, 7000)), Some(2));
        assert_eq!(r.classify(&packet(17, 7000, 4000)), Some(1), "the local port is not the remote one");
        assert_eq!(r.classify(&packet(6, 4000, 7000)), Some(1));
        // a later fragment has no ports; header options move them
        let mut f = packet(17, 4000, 7000);
        f[7] = 1;
        assert_eq!(r.classify(&f), Some(1));
        let mut o = packet(17, 4000, 7000);
        o[0] = 0x46;
        o.splice(20..20, [1, 1, 1, 0]);
        assert_eq!(r.classify(&o), Some(2));
        // not IPv4, and cut short
        assert_eq!(r.classify(&[0x60; 40]), None);
        assert_eq!(r.classify(&[0x45; 19]), None);
        assert_eq!(r.lines()[1], "nas qos_rule id=2 precedence=10 qfi=2 5qi=5 default=0 filters=1");
    }

    #[test]
    fn every_ipv4_component_matches_what_it_says() {
        let one = |parts: &[u8], dir: u8, pkt: &[u8]| {
            let mut r = Rules::default();
            let list = [&[dir << 4, parts.len() as u8], parts].concat();
            r.apply(&rule(3, 1, false, 1, &list, &[1, 4]), &[]).unwrap();
            r.classify(pkt).is_some()
        };
        let p = packet(17, 4000, 7000);
        assert!(one(&[0x10, 10, 45, 0, 0, 255, 255, 255, 0], 3, &p));
        assert!(!one(&[0x10, 10, 45, 1, 0, 255, 255, 255, 0], 3, &p));
        assert!(one(&[0x11, 10, 45, 0, 2, 255, 255, 255, 255], 2, &p), "uplink only");
        assert!(!one(&[0x11, 10, 45, 0, 1, 255, 255, 255, 255], 3, &p));
        assert!(!one(&[0x01], 1, &p), "downlink only");
        assert!(one(&[0x41, 0x0f, 0xa0, 0x0f, 0xa1], 3, &p), "local ports 4000 to 4001");
        assert!(!one(&[0x51, 0x0f, 0xa0, 0x0f, 0xa1], 3, &p));
        assert!(one(&[0x40, 0x0f, 0xa0], 3, &p));
        let mut t = p.clone();
        t[1] = 0xb9;
        assert!(one(&[0x70, 0xb8, 0xfc], 3, &t));
        assert!(!one(&[0x70, 0xb8, 0xfc], 3, &p));
        let esp = packet(50, 0x1234, 0x5678);
        assert!(one(&[0x60, 0x12, 0x34, 0x56, 0x78], 3, &esp));
        assert!(!one(&[0x40, 0x12, 0x34], 3, &esp), "ESP has no ports");
        assert!(!one(&[0x87, 8, 0], 3, &p), "an Ethertype matches no IPv4 packet");
    }

    #[test]
    fn modifications() {
        let mut r = two();
        let tcp = [0x32, 2, 0x30, 6];
        // add a filter, then move the rule to QFI 5 without touching them
        r.apply(&rule(2, 3, false, 1, &tcp, &[]), &[]).unwrap();
        assert_eq!(r.classify(&packet(6, 1, 2)), Some(2));
        r.apply(&rule(2, 6, false, 0, &[], &[11, 5]), &[]).unwrap();
        assert_eq!(r.classify(&packet(6, 1, 2)), Some(5));
        // delete the first filter; replace them all
        r.apply(&rule(2, 5, false, 1, &[1], &[]), &[]).unwrap();
        assert_eq!(r.classify(&packet(17, 4000, 7000)), Some(1));
        r.apply(&rule(2, 4, false, 1, &[0x31, 2, 0x30, 1], &[12]), &[]).unwrap();
        assert_eq!((r.classify(&packet(1, 8, 0)), r.classify(&packet(6, 1, 2))), (Some(5), Some(1)));
        // a new rule with the precedence of an old one takes its place
        r.apply(&rule(4, 1, false, 1, &tcp, &[12, 3]), &[]).unwrap();
        assert_eq!(r.rules.iter().map(|r| r.id).collect::<Vec<_>>(), [1, 4]);
        // create again replaces; delete, also of what is not there
        r.apply(&rule(4, 1, false, 1, &tcp, &[13, 6]), &[6, 0x20, 0]).unwrap();
        assert_eq!((r.classify(&packet(6, 1, 2)), r.five_qi(6)), (Some(6), 6));
        r.apply(&[rule(4, 2, false, 0, &[], &[]), rule(9, 2, false, 0, &[], &[])].concat(), &[6, 0x40, 0]).unwrap();
        assert_eq!((r.rules.len(), r.flows.len()), (1, 2));
        // 5QI of a described flow: extended without one, then replaced
        r.apply(&[], &[2, 0x60, 0, 1, 0x60, 0x41, 1, 1, 8]).unwrap();
        assert_eq!((r.five_qi(1), r.five_qi(2)), (8, 5));
    }

    #[test]
    fn faults_have_their_cause_and_change_nothing() {
        let any = [0x31, 1, 0x01];
        let r = |id, op, dqr, n, list: &[u8], tail: &[u8]| rule(id, op, dqr, n, list, tail);
        let cases: Vec<(u8, Vec<u8>)> = vec![
            (83, r(1, 6, false, 0, &[], &[9])),
            (83, r(2, 6, true, 0, &[], &[9])),
            (83, r(3, 1, true, 1, &any, &[9, 3])),
            (83, r(3, 6, false, 0, &[], &[9])),
            (83, default_rule()),
            (83, r(1, 2, false, 0, &[], &[])),
            (83, r(2, 5, false, 1, &[1], &[])),
            (83, r(3, 1, false, 1, &any, &[255, 3])),
            (84, r(3, 1, false, 0, &[], &[9, 3])),
            (84, r(2, 2, false, 1, &any, &[])),
            (84, r(2, 6, false, 1, &any, &[])),
            (84, r(2, 7, false, 0, &[], &[])),
            (84, r(2, 0, false, 0, &[], &[])),
            (84, r(0, 1, false, 1, &any, &[9, 3])),
            (84, r(3, 1, false, 1, &any, &[9])),
            (84, r(3, 1, false, 1, &any, &[9, 0])),
            (84, r(3, 1, false, 1, &any, &[9, 3, 0])),
            (84, r(3, 1, false, 2, &any, &[])),
            (84, vec![3, 0, 9, 0x21]),
            (84, vec![3, 0]),
            (84, vec![3, 0, 0]),
            (45, r(3, 1, false, 2, &[any, any].concat(), &[9, 3])),
            (45, r(3, 1, false, 1, &[0x01, 1, 0x01], &[9, 3])),
            (45, r(3, 1, false, 1, &[0x31, 1, 0x02], &[9, 3])),
            (45, r(3, 1, false, 1, &[0x31, 2, 0x50, 1], &[9, 3])),
            (45, r(3, 1, false, 1, &[0x31, 4, 0x30, 6, 0x30, 6], &[9, 3])),
            (45, r(3, 1, false, 1, &[0x31, 3, 0x01, 0x30, 6], &[9, 3])),
            (45, r(3, 1, false, 1, &[0x31, 0], &[9, 3])),
            (44, r(3, 1, false, 1, &[0x31, 5, 0x51, 0, 9, 0, 8], &[9, 3])),
        ];
        for (cause, bad) in cases {
            let mut x = two();
            // a good rule before the bad one is not kept either
            let ie = [r(7, 1, false, 1, &any, &[77, 7]), bad.clone()].concat();
            let e = x.apply(&ie, &[]).unwrap_err();
            assert_eq!(e.0, cause, "{} for {bad:02x?}", e.1);
            assert_eq!(x, two());
        }
        for (cause, bad) in
            [(83, &[9, 0x60, 0][..]), (84, &[9, 0x80, 0]), (84, &[9, 0x20]), (84, &[9, 0x20, 1, 1, 2, 0])]
        {
            let mut x = two();
            assert_eq!(x.apply(&[], bad).unwrap_err().0, cause, "{bad:02x?}");
            assert_eq!(x, two());
        }
    }
}
