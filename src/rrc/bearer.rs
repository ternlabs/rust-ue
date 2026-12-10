// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! The data radio bearer an RRCReconfiguration adds (TS 38.331 V15.8.0):
//! - radioBearerConfig drb-ToAddModList (§6.3.2 RadioBearerConfig,
//!   DRB-ToAddMod): drb-Identity, sdap-Config (pdu-Session, the QFIs it
//!   maps, the SDAP header switches), and PDCP-Config: pdcp-SN-SizeUL /
//!   -DL (len12bits / len18bits), integrityProtection (present = on),
//!   t-Reordering (msN; absent = infinity, the field description).
//! - masterCellGroup rlc-BearerToAddModList (§6.3.2 RLC-BearerConfig,
//!   RLC-Config, LogicalChannelConfig): the logicalChannelIdentity whose
//!   servedRadioBearer is that DRB; its am ul-AM-RLC (sn-FieldLength,
//!   t-PollRetransmit, pollPDU, pollByte, maxRetxThreshold) and dl-AM-RLC
//!   (sn-FieldLength, t-Reassembly, t-StatusProhibit); its
//!   ul-SpecificParameters priority and logicalChannelGroup.
//! - Only one AM DRB without SDAP headers is handled; anything else is an
//!   error. pollByte kBN / mBN are taken as N·1000 / N·10^6 bytes.

use crate::asn1::per::Val;
use crate::rlc::Config;

#[derive(Clone, Debug, PartialEq)]
pub struct DrbSetup {
    pub drb_id: u8,
    pub pdu_session: u8,
    pub qfis: Vec<u8>,
    pub pdcp_ul_bits: u8,
    pub pdcp_dl_bits: u8,
    pub integrity: bool,
    /// t-Reordering in ms; None = infinity
    pub t_reordering: Option<u64>,
    pub lcid: u8,
    pub rlc: Config,
    pub priority: u8,
    pub lcg: u8,
}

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

/// The DRB of RadioBearerConfig `rbc` with its RLC bearer in CellGroupConfig `cg`.
pub fn drb_setup(rbc: &Val, cg: &Val) -> Result<Option<DrbSetup>, String> {
    let Some(Val::List(drbs)) = rbc.get("drb-ToAddModList") else { return Ok(None) };
    let [d] = &drbs[..] else { return Err(format!("{} DRBs added: only one handled", drbs.len())) };
    let drb_id = d.get("drb-Identity").and_then(Val::int).ok_or("drb-Identity")? as u8;
    let sdap = d.get("cnAssociation.sdap-Config").ok_or("DRB without sdap-Config")?;
    for h in ["sdap-HeaderDL", "sdap-HeaderUL"] {
        if en(sdap, h) != Some("absent") {
            return Err(format!("{h} {:?}: SDAP headers not handled", en(sdap, h)));
        }
    }
    let qfis = match sdap.get("mappedQoS-FlowsToAdd") {
        Some(Val::List(q)) => q.iter().filter_map(|x| x.int().map(|x| x as u8)).collect(),
        _ => vec![],
    };
    let pc = d.get("pdcp-Config").ok_or("DRB without pdcp-Config")?;
    let pdcp_ul_bits = pdcp_bits(pc, "drb.pdcp-SN-SizeUL")?;
    let pdcp_dl_bits = pdcp_bits(pc, "drb.pdcp-SN-SizeDL")?;
    let integrity = pc.get("drb.integrityProtection").is_some();
    let t_reordering = en(pc, "t-Reordering").map(|e| num(e).ok_or(format!("t-Reordering {e}"))).transpose()?;
    let Some(Val::List(rbs)) = cg.get("rlc-BearerToAddModList") else { return Err("no rlc-BearerToAddModList".into()) };
    let rb = rbs
        .iter()
        .find(|b| b.get("servedRadioBearer.drb-Identity").and_then(Val::int) == Some(drb_id as i64))
        .ok_or(format!("no RLC bearer for DRB {drb_id}"))?;
    let lcid = rb.get("logicalChannelIdentity").and_then(Val::int).ok_or("logicalChannelIdentity")? as u8;
    let am = rb.get("rlc-Config.am").ok_or(format!("DRB {drb_id} RLC is not AM"))?;
    let rlc = am_config(am)?;
    let ulp = rb.get("mac-LogicalChannelConfig.ul-SpecificParameters").ok_or("no ul-SpecificParameters")?;
    Ok(Some(DrbSetup {
        drb_id,
        pdu_session: sdap.get("pdu-Session").and_then(Val::int).ok_or("pdu-Session")? as u8,
        qfis,
        pdcp_ul_bits,
        pdcp_dl_bits,
        integrity,
        t_reordering,
        lcid,
        rlc,
        priority: ulp.get("priority").and_then(Val::int).ok_or("priority")? as u8,
        lcg: ulp.get("logicalChannelGroup").and_then(Val::int).unwrap_or(0) as u8,
    }))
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
        let d = drb_setup(m.get(&format!("{ies}.radioBearerConfig")).unwrap(), &cg).unwrap().unwrap();
        let want = DrbSetup {
            drb_id: 1,
            pdu_session: 1,
            qfis: vec![1],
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
            lcg: 2,
        };
        assert_eq!(d, want);
        assert_eq!(srb2_setup(m.get(&format!("{ies}.radioBearerConfig")).unwrap(), &cg).unwrap().unwrap().lcid, 2);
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
        assert_eq!(drb_setup(rbc, &cg).unwrap().unwrap().drb_id, 1);
    }
}
