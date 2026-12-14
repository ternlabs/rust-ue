// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! The radio bearers an RRCReconfiguration asks for (TS 38.331 V15.8.0):
//! - radioBearerConfig drb-ToAddModList (§6.3.2 RadioBearerConfig,
//!   DRB-ToAddMod): drb-Identity, sdap-Config (pdu-Session, the QFIs it
//!   maps or releases, defaultDRB, the SDAP header switches), and PDCP-Config: pdcp-SN-SizeUL /
//!   -DL (len12bits / len18bits), integrityProtection (present = on),
//!   t-Reordering (msN; absent = infinity, the field description).
//! - masterCellGroup rlc-BearerToAddModList (§6.3.2 RLC-BearerConfig,
//!   RLC-Config, LogicalChannelConfig): the logicalChannelIdentity whose
//!   servedRadioBearer is that DRB; its am ul-AM-RLC (sn-FieldLength,
//!   t-PollRetransmit, pollPDU, pollByte, maxRetxThreshold) and dl-AM-RLC
//!   (sn-FieldLength, t-Reassembly, t-StatusProhibit); its
//!   ul-SpecificParameters priority, prioritisedBitRate, bucketSizeDuration
//!   and logicalChannelGroup.
//! - [`drbs_after`] gives every DRB in force after the message (§5.3.5.6.4
//!   DRB release, §5.3.5.6.5 DRB addition/modification, §5.3.5.5.4 RLC
//!   bearer addition/modification): any number of DRBs, added, released,
//!   or changed in their QoS flows and uplink scheduling parameters. A QoS
//!   flow belongs to one DRB of its PDU session, the latest mapping wins,
//!   and at most one DRB per session is the default one.
//! - An error, not handled: a DRB that is not RLC AM or has SDAP headers, a
//!   change of a DRB's PDCP or RLC configuration or of its logical channel,
//!   a PDCP or RLC re-establishment, a release and an addition of one DRB
//!   in the same message.
//! - pollByte kBN / mBN are taken as N·1000 / N·10^6 bytes, kBpsN as N·1000
//!   bytes per second.

use crate::asn1::per::Val;
use crate::rlc::Config;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub struct DrbSetup {
    pub drb_id: u8,
    pub pdu_session: u8,
    pub qfis: Vec<u8>,
    /// takes the session's QoS flows that no DRB maps
    pub default_drb: bool,
    pub pdcp_ul_bits: u8,
    pub pdcp_dl_bits: u8,
    pub integrity: bool,
    /// t-Reordering in ms; None = infinity
    pub t_reordering: Option<u64>,
    pub lcid: u8,
    pub rlc: Config,
    /// the uplink logical channel priority, 1 the highest
    pub priority: u8,
    /// prioritisedBitRate in bytes per ms; None = infinity
    pub pbr: Option<u32>,
    /// bucketSizeDuration in ms
    pub bsd: u32,
    pub lcg: u8,
}

/// The DRBs in force, by drb-Identity.
pub type Drbs = BTreeMap<u8, DrbSetup>;

/// SRB2, as an RRCReconfiguration adds it.
#[derive(Clone, Debug, PartialEq)]
pub struct SrbSetup {
    pub srb_id: u8,
    pub lcid: u8,
    pub rlc: Config,
    pub priority: u8,
    pub lcg: u8,
}

/// SRB2's logical channel priority when the cell group gives none (38.331 §9.2.1).
pub const SRB2_PRIORITY: u8 = 3;

fn en<'a>(v: &'a Val, p: &str) -> Option<&'a str> {
    match v.get(p) {
        Some(Val::Enum(e)) => Some(e),
        _ => None,
    }
}

/// "ms100" → 100, "len18bits" → 18, "p16" → 16, "t32" → 32.
fn num(e: &str) -> Option<u64> {
    e.trim_start_matches(|c: char| c.is_ascii_alphabetic()).trim_end_matches("bits").parse().ok()
}

fn need(v: &Val, p: &str) -> Result<u64, String> {
    en(v, p).and_then(num).ok_or(format!("{p} missing or not a number"))
}

fn pdcp_bits(v: &Val, p: &str) -> Result<u8, String> {
    match need(v, p)? {
        b @ (12 | 18) => Ok(b as u8),
        b => Err(format!("{p} {b}")),
    }
}

/// An RLC-Config am's parameters.
fn am_config(am: &Val) -> Result<Config, String> {
    let (ul, dl) = (am.get("ul-AM-RLC").ok_or("ul-AM-RLC")?, am.get("dl-AM-RLC").ok_or("dl-AM-RLC")?);
    let sn = need(ul, "sn-FieldLength")?;
    if need(dl, "sn-FieldLength")? != sn || !(sn == 12 || sn == 18) {
        return Err(format!("RLC SN lengths {sn} / {:?}", en(dl, "sn-FieldLength")));
    }
    let inf = |p: &str| -> Result<Option<u64>, String> {
        match en(ul, p) {
            Some("infinity") => Ok(None),
            Some(e) => {
                let n = num(e).ok_or(format!("{p} {e}"))?;
                Ok(Some(if e.starts_with("mB") {
                    n * 1_000_000
                } else if e.starts_with("kB") {
                    n * 1000
                } else {
                    n
                }))
            }
            None => Err(format!("{p} missing")),
        }
    };
    Ok(Config {
        sn_bits: sn as u8,
        t_poll_retransmit: need(ul, "t-PollRetransmit")?,
        poll_pdu: inf("pollPDU")?.map(|x| x as u32),
        poll_byte: inf("pollByte")?,
        max_retx: need(ul, "maxRetxThreshold")? as u32,
        t_reassembly: need(dl, "t-Reassembly")?,
        t_status_prohibit: need(dl, "t-StatusProhibit")?,
    })
}

/// SRB2 when RadioBearerConfig `rbc` adds it, with its RLC bearer in
/// CellGroupConfig `cg`. An absent rlc-Config or mac-LogicalChannelConfig
/// takes the SRB defaults of §9.2.1.
pub fn srb2_setup(rbc: &Val, cg: &Val) -> Result<Option<SrbSetup>, String> {
    let Some(Val::List(srbs)) = rbc.get("srb-ToAddModList") else { return Ok(None) };
    if !srbs.iter().any(|x| x.get("srb-Identity").and_then(Val::int) == Some(2)) {
        return Ok(None);
    }
    let Some(Val::List(rbs)) = cg.get("rlc-BearerToAddModList") else {
        return Err("SRB2 without rlc-BearerToAddModList".into());
    };
    let rb = rbs
        .iter()
        .find(|b| b.get("servedRadioBearer.srb-Identity").and_then(Val::int) == Some(2))
        .ok_or("no RLC bearer for SRB2")?;
    let lcid = rb.get("logicalChannelIdentity").and_then(Val::int).ok_or("SRB2 logicalChannelIdentity")? as u8;
    let rlc = match rb.get("rlc-Config") {
        None => Config::srb(),
        Some(c) => am_config(c.get("am").ok_or("SRB2 RLC is not AM")?)?,
    };
    let ulp = rb.get("mac-LogicalChannelConfig.ul-SpecificParameters");
    Ok(Some(SrbSetup {
        srb_id: 2,
        lcid,
        rlc,
        priority: ulp.and_then(|u| u.get("priority")).and_then(Val::int).map_or(SRB2_PRIORITY, |x| x as u8),
        lcg: ulp.and_then(|u| u.get("logicalChannelGroup")).and_then(Val::int).unwrap_or(0) as u8,
    }))
}

fn list<'a>(v: Option<&'a Val>, p: &str) -> &'a [Val] {
    match v.and_then(|v| v.get(p)) {
        Some(Val::List(l)) => l,
        _ => &[],
    }
}

fn int8(v: &Val, p: &str) -> Result<u8, String> {
    v.get(p).and_then(Val::int).and_then(|x| u8::try_from(x).ok()).ok_or(format!("{p} missing"))
}

fn int8s(l: &[Val]) -> impl Iterator<Item = u8> + '_ {
    l.iter().filter_map(|x| x.int().and_then(|x| u8::try_from(x).ok()))
}

/// A LogicalChannelConfig's uplink scheduling parameters.
struct Sched {
    priority: u8,
    pbr: Option<u32>,
    bsd: u32,
    lcg: u8,
}

fn sched(rb: &Val) -> Result<Sched, String> {
    let u = rb.get("mac-LogicalChannelConfig.ul-SpecificParameters").ok_or("no ul-SpecificParameters")?;
    let pbr = match en(u, "prioritisedBitRate") {
        Some("infinity") => None,
        _ => Some(need(u, "prioritisedBitRate")? as u32),
    };
    Ok(Sched {
        priority: int8(u, "priority")?,
        pbr,
        bsd: need(u, "bucketSizeDuration")? as u32,
        lcg: u.get("logicalChannelGroup").and_then(Val::int).unwrap_or(0) as u8,
    })
}

fn t_reordering(pc: &Val) -> Result<Option<u64>, String> {
    en(pc, "t-Reordering").map(|e| num(e).ok_or(format!("t-Reordering {e}"))).transpose()
}

/// A DRB that is not set up yet: DRB-ToAddMod `d`, its RLC bearer in `cg`.
/// Its QoS flows are left out.
fn new_drb(drb_id: u8, d: &Val, cg: Option<&Val>) -> Result<DrbSetup, String> {
    let sdap = d.get("cnAssociation.sdap-Config").ok_or("DRB without sdap-Config")?;
    let pc = d.get("pdcp-Config").ok_or("DRB without pdcp-Config")?;
    let rb = list(cg, "rlc-BearerToAddModList")
        .iter()
        .find(|b| b.get("servedRadioBearer.drb-Identity").and_then(Val::int) == Some(drb_id as i64))
        .ok_or(format!("no RLC bearer for DRB {drb_id}"))?;
    let s = sched(rb)?;
    Ok(DrbSetup {
        drb_id,
        pdu_session: int8(sdap, "pdu-Session")?,
        qfis: vec![],
        default_drb: false,
        pdcp_ul_bits: pdcp_bits(pc, "drb.pdcp-SN-SizeUL")?,
        pdcp_dl_bits: pdcp_bits(pc, "drb.pdcp-SN-SizeDL")?,
        integrity: pc.get("drb.integrityProtection").is_some(),
        t_reordering: t_reordering(pc)?,
        lcid: int8(rb, "logicalChannelIdentity")?,
        rlc: am_config(rb.get("rlc-Config.am").ok_or(format!("DRB {drb_id} RLC is not AM"))?)?,
        priority: s.priority,
        pbr: s.pbr,
        bsd: s.bsd,
        lcg: s.lcg,
    })
}

/// A PDCP-Config for the DRB `b` that is already set up: only the same
/// configuration again is taken.
fn same_pdcp(b: &DrbSetup, pc: &Val) -> Result<(), String> {
    let mut same = t_reordering(pc)? == b.t_reordering;
    if pc.get("drb").is_some() {
        same &= pc.get("drb.integrityProtection").is_some() == b.integrity;
        // the SN sizes are there at setup only, or again unchanged
        for (p, have) in [("drb.pdcp-SN-SizeUL", b.pdcp_ul_bits), ("drb.pdcp-SN-SizeDL", b.pdcp_dl_bits)] {
            same &= pc.get(p).is_none() || pdcp_bits(pc, p)? == have;
        }
    }
    same.then_some(()).ok_or(format!("DRB {}: a PDCP change is not handled", b.drb_id))
}

/// The DRBs in force after a reconfiguration, from those before (`cur`),
/// its RadioBearerConfig `rbc` and a CellGroupConfig `cg`. `fresh`: `cg`
/// came in this message, so it may change the DRBs already there; a kept
/// one only completes new DRBs.
pub fn drbs_after(cur: &Drbs, rbc: Option<&Val>, cg: Option<&Val>, fresh: bool) -> Result<Drbs, String> {
    let mut next = cur.clone();
    let released: Vec<u8> = int8s(list(rbc, "drb-ToReleaseList")).collect();
    next.retain(|id, _| !released.contains(id));
    for d in list(rbc, "drb-ToAddModList") {
        let id = int8(d, "drb-Identity")?;
        if released.contains(&id) {
            return Err(format!("DRB {id} released and added in one message: not handled"));
        }
        if d.get("reestablishPDCP").is_some() || d.get("recoverPDCP").is_some() {
            return Err(format!("DRB {id}: PDCP re-establishment or recovery not handled"));
        }
        let mut b = match next.remove(&id) {
            Some(b) => {
                if let Some(pc) = d.get("pdcp-Config") {
                    same_pdcp(&b, pc)?;
                }
                b
            }
            None => new_drb(id, d, cg)?,
        };
        if let Some(sdap) = d.get("cnAssociation.sdap-Config") {
            for h in ["sdap-HeaderDL", "sdap-HeaderUL"] {
                if en(sdap, h) != Some("absent") {
                    return Err(format!("{h} {:?}: SDAP headers not handled", en(sdap, h)));
                }
            }
            if int8(sdap, "pdu-Session")? != b.pdu_session {
                return Err(format!("DRB {id} moved to another PDU session"));
            }
            b.default_drb = sdap.get("defaultDRB") == Some(&Val::Bool(true));
            let gone: Vec<u8> = int8s(list(Some(sdap), "mappedQoS-FlowsToRelease")).collect();
            b.qfis.retain(|q| !gone.contains(q));
            for q in int8s(list(Some(sdap), "mappedQoS-FlowsToAdd")) {
                if !b.qfis.contains(&q) {
                    b.qfis.push(q);
                }
            }
            for o in next.values_mut().filter(|o| o.pdu_session == b.pdu_session) {
                o.qfis.retain(|q| !b.qfis.contains(q));
                o.default_drb &= !b.default_drb;
            }
        }
        next.insert(id, b);
    }
    if fresh {
        let gone: Vec<u8> = int8s(list(cg, "rlc-BearerToReleaseList")).collect();
        for b in next.values_mut().filter(|b| cur.contains_key(&b.drb_id)) {
            let (id, lcid) = (b.drb_id, b.lcid);
            if gone.contains(&lcid) {
                return Err(format!("DRB {id} kept without its RLC bearer: not handled"));
            }
            for rb in list(cg, "rlc-BearerToAddModList") {
                let (lc, served) = (int8(rb, "logicalChannelIdentity")?, rb.get("servedRadioBearer.drb-Identity"));
                let ours = served.and_then(Val::int).is_some_and(|x| x == id as i64);
                if lc != lcid && !ours {
                    continue;
                }
                // servedRadioBearer is there when the RLC bearer is set up
                if lc != lcid || (rb.get("servedRadioBearer").is_some() && !ours) {
                    return Err(format!("DRB {id}: a change of its logical channel is not handled"));
                }
                if rb.get("reestablishRLC").is_some() {
                    return Err(format!("DRB {id}: RLC re-establishment not handled"));
                }
                if let Some(c) = rb.get("rlc-Config") {
                    if am_config(c.get("am").ok_or(format!("DRB {id} RLC is not AM"))?)? != b.rlc {
                        return Err(format!("DRB {id}: an RLC change is not handled"));
                    }
                }
                if rb.get("mac-LogicalChannelConfig").is_some() {
                    let s = sched(rb)?;
                    (b.priority, b.pbr, b.bsd, b.lcg) = (s.priority, s.pbr, s.bsd, s.lcg);
                }
            }
        }
    }
    let mut lcids: Vec<u8> = next.values().map(|b| b.lcid).collect();
    lcids.sort_unstable();
    if lcids.windows(2).any(|w| w[0] == w[1]) {
        return Err(format!("two DRBs on one logical channel: {lcids:?}"));
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::per;
    use crate::rrc::sib1::schema;

    #[test]
    fn lab_reconfiguration_drb() {
        let b = crate::sec::aes::hex(include_str!("../testdata/lab_drb_reconf.hex").trim());
        let m = per::decode(schema(), "DL-DCCH-Message", &b).unwrap();
        let ies = "message.c1.rrcReconfiguration.criticalExtensions.rrcReconfiguration";
        let Some(Val::Octets(cg)) = m.get(&format!("{ies}.nonCriticalExtension.masterCellGroup")) else { panic!() };
        let cg = per::decode(schema(), "CellGroupConfig", cg).unwrap();
        let rbc = m.get(&format!("{ies}.radioBearerConfig")).unwrap();
        let d = drbs_after(&Drbs::new(), Some(rbc), Some(&cg), true).unwrap();
        let d = d.values().collect::<Vec<_>>();
        let want = DrbSetup {
            drb_id: 1,
            pdu_session: 1,
            qfis: vec![1],
            default_drb: true,
            pdcp_ul_bits: 18,
            pdcp_dl_bits: 18,
            integrity: false,
            t_reordering: Some(220),
            lcid: 4,
            rlc: Config {
                sn_bits: 18,
                t_poll_retransmit: 100,
                poll_pdu: Some(16),
                poll_byte: None,
                max_retx: 32,
                t_reassembly: 20,
                t_status_prohibit: 10,
            },
            priority: 5,
            pbr: Some(8),
            bsd: 300,
            lcg: 2,
        };
        assert_eq!(d, [&want]);
        assert_eq!(srb2_setup(rbc, &cg).unwrap().unwrap().lcid, 2);
        assert_eq!(num("len12bits"), Some(12));
        assert_eq!(num("ms0"), Some(0));
    }

    /// The RRCReconfiguration our lab gNB sent at a rejoin: SRB2 and the DRB
    /// in one message, with the registration accept.
    #[test]
    fn lab_reconfiguration_srb2() {
        let b = crate::sec::aes::hex(include_str!("../testdata/lab_srb2_reconf.hex").trim());
        let m = per::decode(schema(), "DL-DCCH-Message", &b).unwrap();
        let ies = "message.c1.rrcReconfiguration.criticalExtensions.rrcReconfiguration";
        let Some(Val::Octets(cg)) = m.get(&format!("{ies}.nonCriticalExtension.masterCellGroup")) else { panic!() };
        let cg = per::decode(schema(), "CellGroupConfig", cg).unwrap();
        let rbc = m.get(&format!("{ies}.radioBearerConfig")).unwrap();
        let s = srb2_setup(rbc, &cg).unwrap().unwrap();
        let rlc = Config {
            sn_bits: 12,
            t_poll_retransmit: 45,
            poll_pdu: None,
            poll_byte: None,
            max_retx: 8,
            t_reassembly: 35,
            t_status_prohibit: 0,
        };
        assert_eq!(s, SrbSetup { srb_id: 2, lcid: 2, rlc, priority: 3, lcg: 0 });
        assert!(drbs_after(&Drbs::new(), Some(rbc), Some(&cg), true).unwrap().contains_key(&1));
    }

    /// `v`'s member `k`, added when it is not there.
    fn at<'a>(v: &'a mut Val, k: &str) -> &'a mut Val {
        match v {
            Val::Seq(m) => {
                let i = m.iter().position(|(n, _)| n == k).unwrap_or_else(|| {
                    m.push((k.into(), Val::Null));
                    m.len() - 1
                });
                &mut m[i].1
            }
            Val::Choice(n, x) => {
                assert_eq!(n, k);
                x
            }
            Val::List(l) => &mut l[k.parse::<usize>().unwrap()],
            _ => panic!("{k} has no parent"),
        }
    }

    fn set(v: &mut Val, path: &str, x: Val) {
        *path.split('.').fold(v, at) = x;
    }

    fn ints(q: &[i64]) -> Val {
        Val::List(q.iter().map(|&x| Val::Int(x)).collect())
    }

    /// The lab DRB as a template: a RadioBearerConfig and a CellGroupConfig
    /// with one DRB per (id, LCID, QFI, default).
    fn config(drbs: &[(i64, i64, i64, bool)]) -> (Val, Val) {
        let b = crate::sec::aes::hex(include_str!("../testdata/lab_drb_reconf.hex").trim());
        let m = per::decode(schema(), "DL-DCCH-Message", &b).unwrap();
        let ies = "message.c1.rrcReconfiguration.criticalExtensions.rrcReconfiguration";
        let Some(Val::Octets(cg)) = m.get(&format!("{ies}.nonCriticalExtension.masterCellGroup")) else { panic!() };
        let cg = per::decode(schema(), "CellGroupConfig", cg).unwrap();
        let rbc = m.get(&format!("{ies}.radioBearerConfig")).unwrap();
        let d0 = &list(Some(rbc), "drb-ToAddModList")[0];
        let served = "servedRadioBearer.drb-Identity";
        let rb0 = list(Some(&cg), "rlc-BearerToAddModList").iter().find(|x| x.get(served).is_some()).unwrap();
        let (mut ds, mut rbs) = (vec![], vec![]);
        for &(id, lcid, qfi, default) in drbs {
            let (mut d, mut rb) = (d0.clone(), rb0.clone());
            set(&mut d, "drb-Identity", Val::Int(id));
            set(&mut d, "cnAssociation.sdap-Config.defaultDRB", Val::Bool(default));
            set(&mut d, "cnAssociation.sdap-Config.mappedQoS-FlowsToAdd", ints(&[qfi]));
            set(&mut rb, "logicalChannelIdentity", Val::Int(lcid));
            set(&mut rb, served, Val::Int(id));
            ds.push(d);
            rbs.push(rb);
        }
        let one = |k: &str, l: Vec<Val>| Val::Seq(vec![(k.to_string(), Val::List(l))]);
        (one("drb-ToAddModList", ds), one("rlc-BearerToAddModList", rbs))
    }

    const UL: &str = "rlc-BearerToAddModList.0.mac-LogicalChannelConfig.ul-SpecificParameters";

    #[test]
    fn two_drbs_then_flows_move_and_one_goes() {
        let (rbc, mut cg) = config(&[(1, 4, 1, true), (2, 5, 7, false)]);
        set(&mut cg, &UL.replace('0', "1"), Val::Null);
        assert!(drbs_after(&Drbs::new(), Some(&rbc), Some(&cg), true).is_err(), "no uplink parameters");
        let (rbc, mut cg) = config(&[(1, 4, 1, true), (2, 5, 7, false)]);
        let ul1 = UL.replace('0', "1");
        set(&mut cg, &format!("{ul1}.priority"), Val::Int(3));
        set(&mut cg, &format!("{ul1}.prioritisedBitRate"), Val::Enum("infinity".into()));
        set(&mut cg, &format!("{ul1}.logicalChannelGroup"), Val::Int(1));
        set(&mut cg, &format!("{UL}.prioritisedBitRate"), Val::Enum("kBps64".into()));
        set(&mut cg, &format!("{UL}.bucketSizeDuration"), Val::Enum("ms300".into()));
        let two = drbs_after(&Drbs::new(), Some(&rbc), Some(&cg), true).unwrap();
        let (a, b) = (&two[&1], &two[&2]);
        assert_eq!((a.lcid, &a.qfis[..], a.default_drb, a.pbr, a.bsd), (4, &[1][..], true, Some(64), 300));
        assert_eq!((b.lcid, &b.qfis[..], b.default_drb, b.pbr, b.priority, b.lcg), (5, &[7][..], false, None, 3, 1));
        // the same message again changes nothing
        assert_eq!(drbs_after(&two, Some(&rbc), Some(&cg), true).unwrap(), two);

        // QFI 1 moves to DRB 2, which gives up QFI 7 and becomes the default;
        // the cell group is the kept one, so it changes nothing
        let mut m = config(&[(2, 5, 1, true)]).0;
        set(&mut m, "drb-ToAddModList.0.cnAssociation.sdap-Config.mappedQoS-FlowsToRelease", ints(&[7]));
        let moved = drbs_after(&two, Some(&m), Some(&config(&[(2, 5, 1, true)]).1), false).unwrap();
        assert_eq!((&moved[&1].qfis[..], moved[&1].default_drb), (&[][..], false));
        assert_eq!((&moved[&2].qfis[..], moved[&2].default_drb, moved[&2].priority), (&[1][..], true, 3));

        // a fresh cell group alone changes the uplink parameters, by LCID only
        let mut g = config(&[(1, 4, 1, true)]).1;
        set(&mut g, &format!("{UL}.priority"), Val::Int(9));
        if let Val::Seq(m) = at(at(&mut g, "rlc-BearerToAddModList"), "0") {
            m.retain(|(k, _)| k != "servedRadioBearer" && k != "rlc-Config");
        }
        assert_eq!(drbs_after(&two, None, Some(&g), true).unwrap()[&1].priority, 9);
        assert_eq!(drbs_after(&two, None, Some(&g), false).unwrap(), two, "a kept cell group is not applied again");

        // a release; one of a DRB that is not there is ignored
        let rel = Val::Seq(vec![("drb-ToReleaseList".into(), ints(&[2, 6]))]);
        let one = drbs_after(&two, Some(&rel), None, false).unwrap();
        assert_eq!(one.keys().collect::<Vec<_>>(), [&1]);
    }

    #[test]
    fn what_is_not_handled_is_an_error() {
        let (rbc, cg) = config(&[(1, 4, 1, true)]);
        let cur = drbs_after(&Drbs::new(), Some(&rbc), Some(&cg), true).unwrap();
        let bad = |rbc: &Val, cg: &Val, why: &str| {
            let e = drbs_after(&cur, Some(rbc), Some(cg), true).unwrap_err();
            assert!(e.contains(why), "{e} / {why}");
        };
        let with = |v: &Val, p: &str, x: Val| {
            let mut v = v.clone();
            set(&mut v, p, x);
            v
        };
        let (d, rb) = ("drb-ToAddModList.0", "rlc-BearerToAddModList.0");
        let yes = || Val::Enum("true".into());
        bad(&with(&rbc, &format!("{d}.reestablishPDCP"), yes()), &cg, "re-establishment");
        bad(&with(&rbc, &format!("{d}.pdcp-Config.t-Reordering"), Val::Enum("ms40".into())), &cg, "PDCP change");
        let hdr = format!("{d}.cnAssociation.sdap-Config.sdap-HeaderUL");
        bad(&with(&rbc, &hdr, Val::Enum("present".into())), &cg, "SDAP headers");
        bad(&with(&rbc, "drb-ToReleaseList", ints(&[1])), &cg, "released and added");
        bad(&rbc, &with(&cg, &format!("{rb}.reestablishRLC"), yes()), "RLC re-establishment");
        bad(&rbc, &with(&cg, &format!("{rb}.logicalChannelIdentity"), Val::Int(6)), "logical channel");
        bad(&rbc, &with(&cg, "rlc-BearerToReleaseList", ints(&[4])), "without its RLC bearer");
        let poll = format!("{rb}.rlc-Config.am.ul-AM-RLC.pollPDU");
        bad(&rbc, &with(&cg, &poll, Val::Enum("p4".into())), "RLC change");
        let (rbc2, cg2) = config(&[(2, 4, 2, false)]);
        bad(&rbc2, &cg2, "logical channel");
    }
}
