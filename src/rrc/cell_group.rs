// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! The CellGroupConfig an RRCSetup carries (TS 38.331 clause 6.3.2):
//! what the UE reads from it for the uplink (`Dedicated`: PUCCH, SR, CSI
//! report, PUSCH DM-RS and UCI on PUSCH), the dedicated PDCCH (CORESETs and
//! search spaces of the initial DL BWP), and the CSI-RS a PDSCH is rate
//! matched around. `from_setup` reads all three at once.

use crate::asn1::per::Val;
use crate::phy::csirs::{CsiRs, ReSkip};
use crate::phy::pdcch::{self, Coreset};
use crate::phy::pucch::{Format1, Format2};
use crate::phy::{pusch, uci};

/// What the UE takes from the RRCSetup's CellGroupConfig for the uplink.
#[derive(Clone, Debug, PartialEq)]
pub struct Dedicated {
    /// PUCCH resource set 0, in resourceList order (Δ_PRI indexes it)
    pub set0: Vec<Format1>,
    /// the SR resource, its periodicity and offset in slots
    pub sr: Option<(Format1, u32, u32)>,
    /// sr-TransMax of that resource's SR configuration: the SRs sent
    /// without an answer before the link counts as lost (38.321 §5.4.4)
    pub sr_max: Option<u32>,
    /// sr-ProhibitTimer of that SR configuration, in slots (ms at 15 kHz;
    /// 0 when absent)
    pub sr_prohibit: u32,
    /// PUCCH resource set 1 (3 or more UCI bits), in resourceList order;
    /// the RNTI in each is filled in when it is used
    pub set1: Vec<Format2>,
    /// the periodic CSI report's format 2 resource, periodicity and offset in slots
    pub csi: Option<(Format2, u32, u32)>,
    /// nzp-CSI-RS-ResourceId of that report's channel measurement resource
    /// (the CQI is measured on it, TS 38.214 §5.2.2.1)
    pub csi_nzp: Option<i64>,
    /// timeRestrictionForChannelMeasurements of that report is configured:
    /// the CQI uses one CSI-RS occasion, no averaging (38.214 §5.2.2.1)
    pub csi_one_shot: bool,
    /// simultaneousHARQ-ACK-CSI of PUCCH-FormatConfig for format 2
    pub ack_csi: bool,
    /// dmrs-AdditionalPosition of dmrs-UplinkForPUSCH-MappingTypeA (2 when absent)
    pub add_pos: u8,
    /// uci-OnPUSCH of pusch-Config; None: UCI in a PUSCH's slot is dropped
    pub uci_pusch: Option<pusch::UciOnPusch>,
}

fn int(v: &Val, p: &str) -> Option<i64> {
    v.get(p).and_then(Val::int)
}

/// PUCCH-Resource `r` as format 1 (38.331 PUCCH-Config): startingPRB,
/// secondHopPRB when intraSlotFrequencyHopping is enabled.
fn format1(r: &Val, n_id: u16) -> Result<Format1, String> {
    let id = int(r, "pucch-ResourceId").unwrap_or(-1);
    let f = r.get("format.format1").ok_or(format!("PUCCH resource {id} is not format 1"))?;
    let start = int(r, "startingPRB").ok_or("startingPRB")? as usize;
    let hop = r.get("intraSlotFrequencyHopping").is_some();
    let second = if hop { int(r, "secondHopPRB").ok_or("secondHopPRB")? as usize } else { start };
    Ok(Format1 {
        prb: [start, second],
        hop,
        first_sym: int(f, "startingSymbolIndex").ok_or("startingSymbolIndex")? as usize,
        n_sym: int(f, "nrofSymbols").ok_or("nrofSymbols")? as usize,
        m0: int(f, "initialCyclicShift").ok_or("initialCyclicShift")? as u8,
        occ: int(f, "timeDomainOCC").ok_or("timeDomainOCC")? as u8,
        n_id,
    })
}

/// The maxCodeRate names of PUCCH-FormatConfig, in the order of TS 38.213
/// Table 9.2.5.2-1.
const MAX_CODE_RATES: [&str; 7] =
    ["zeroDot08", "zeroDot15", "zeroDot25", "zeroDot35", "zeroDot45", "zeroDot60", "zeroDot80"];

/// The scrambling identities a format 2 takes from the PUSCH config
/// (TS 38.211 §6.3.2.5.1, §6.4.1.3.2): dataScramblingIdentityPUSCH and
/// scramblingID0 of the mapping type A DM-RS, each N_ID^cell when absent.
#[derive(Clone, Copy)]
struct F2Ids {
    max_rate: Option<f32>,
    n_id: u16,
    n_id0: u16,
}

/// PUCCH-Resource `r` as format 2 (38.331 PUCCH-format2).
fn format2(r: &Val, ids: F2Ids) -> Result<Format2, String> {
    let id = int(r, "pucch-ResourceId").unwrap_or(-1);
    let f = r.get("format.format2").ok_or(format!("PUCCH resource {id} is not format 2"))?;
    if r.get("intraSlotFrequencyHopping").is_some() {
        return Err(format!("PUCCH format 2 resource {id} with frequency hopping not handled"));
    }
    Ok(Format2 {
        prb: int(r, "startingPRB").ok_or("startingPRB")? as usize,
        n_prb: int(f, "nrofPRBs").ok_or("nrofPRBs")? as usize,
        first_sym: int(f, "startingSymbolIndex").ok_or("startingSymbolIndex")? as usize,
        n_sym: int(f, "nrofSymbols").ok_or("nrofSymbols")? as usize,
        max_rate: ids.max_rate.ok_or("format 2 without maxCodeRate")?,
        n_id: ids.n_id,
        n_id0: ids.n_id0,
        rnti: 0,
    })
}

/// A list item of `v` at `path` whose `key` is `id`.
fn item<'a>(v: &'a Val, path: &str, key: &str, id: i64) -> Option<&'a Val> {
    match v.get(path) {
        Some(Val::List(l)) => l.iter().find(|x| int(x, key) == Some(id)),
        _ => None,
    }
}

/// The periodic CSI report of csi-MeasConfig `mc`, if it is one this UE
/// makes: its PUCCH resource id, periodicity and offset, and the NZP
/// CSI-RS resource it measures.
/// What `csi_report` reads: PUCCH resource id, period and offset in slots,
/// the NZP resource measured, and whether timeRestrictionForChannelMeasurements is configured.
struct CsiReport {
    res: i64,
    period: u32,
    off: u32,
    nzp: i64,
    one_shot: bool,
}

fn csi_report(mc: &Val) -> Result<Option<CsiReport>, String> {
    let l = match mc.get("csi-ReportConfigToAddModList") {
        None => return Ok(None),
        Some(Val::List(l)) => l,
        Some(_) => return Err("csi-ReportConfigToAddModList".into()),
    };
    let [r] = &l[..] else { return Err(format!("{} CSI reports not handled", l.len())) };
    let p = r.get("reportConfigType.periodic").ok_or("only a periodic CSI report is handled")?;
    let Some(Val::Choice(per, off)) = p.get("reportSlotConfig") else { return Err("reportSlotConfig".into()) };
    let period: u32 = per.strip_prefix("slots").and_then(|x| x.parse().ok()).ok_or(format!("CSI period {per}"))?;
    let res = int(p, "pucch-CSI-ResourceList.0.pucch-Resource").ok_or("pucch-CSI-ResourceList")?;
    // what the report holds: CQI, with CRI, RI, PMI and LI of 0 bits for
    // one resource of one port (38.212 Table 6.3.1.1.2-3 ff.)
    let q = match r.get("reportQuantity") {
        Some(Val::Choice(q, _)) => q.as_str(),
        _ => "",
    };
    if !matches!(q, "cri-RI-PMI-CQI" | "cri-RI-CQI" | "cri-RI-LI-PMI-CQI") {
        return Err(format!("CSI reportQuantity {q} not handled"));
    }
    for (k, ok) in [("reportFreqConfiguration.cqi-FormatIndicator", "widebandCQI"), ("cqi-Table", "table1")] {
        match r.get(k) {
            None => {}
            Some(Val::Enum(e)) if e == ok => {}
            other => return Err(format!("CSI {k} {other:?} not handled")),
        }
    }
    let rc = int(r, "resourcesForChannelMeasurement").ok_or("resourcesForChannelMeasurement")?;
    let cfg = item(mc, "csi-ResourceConfigToAddModList", "csi-ResourceConfigId", rc).ok_or("CSI resource config")?;
    let sets = match cfg.get("csi-RS-ResourceSetList.nzp-CSI-RS-SSB.nzp-CSI-RS-ResourceSetList") {
        Some(Val::List(l)) => l.iter().filter_map(Val::int).collect::<Vec<_>>(),
        _ => vec![],
    };
    let [set] = sets[..] else { return Err(format!("{} NZP CSI-RS sets for CSI not handled", sets.len())) };
    let s = item(mc, "nzp-CSI-RS-ResourceSetToAddModList", "nzp-CSI-ResourceSetId", set).ok_or("NZP CSI-RS set")?;
    let ids = match s.get("nzp-CSI-RS-Resources") {
        Some(Val::List(l)) => l.iter().filter_map(Val::int).collect::<Vec<_>>(),
        _ => vec![],
    };
    let [nzp] = ids[..] else { return Err(format!("{} CSI-RS resources (CRI) not handled", ids.len())) };
    let x = item(mc, "nzp-CSI-RS-ResourceToAddModList", "nzp-CSI-RS-ResourceId", nzp).ok_or("NZP CSI-RS")?;
    match x.get("resourceMapping.nrofPorts") {
        Some(Val::Enum(e)) if e == "p1" => {}
        other => return Err(format!("CSI-RS ports {other:?}: only 1 port handled")),
    }
    let one_shot = matches!(r.get("timeRestrictionForChannelMeasurements"), Some(Val::Enum(e)) if e == "configured");
    Ok(Some(CsiReport { res, period, off: off.int().unwrap_or(0) as u32, nzp, one_shot }))
}

/// The uplink parts of a CellGroupConfig (the RRCSetup's masterCellGroup).
pub fn dedicated_from_cg(cg: &Val, n_id: u16) -> Result<Dedicated, String> {
    let bwp = "spCellConfig.spCellConfigDedicated.uplinkConfig.initialUplinkBWP";
    let pc = cg.get(&format!("{bwp}.pucch-Config.setup")).ok_or("no pucch-Config")?;
    let Some(Val::List(res)) = pc.get("resourceToAddModList") else { return Err("no PUCCH resources".into()) };
    let by_id = |id: i64| res.iter().find(|r| int(r, "pucch-ResourceId") == Some(id));
    let Some(Val::List(sets)) = pc.get("resourceSetToAddModList") else { return Err("no PUCCH resource sets".into()) };
    let set_ids = |n: i64| -> Result<Vec<i64>, String> {
        let s = sets.iter().find(|s| int(s, "pucch-ResourceSetId") == Some(n));
        match s.and_then(|s| s.get("resourceList")) {
            Some(Val::List(ids)) => ids.iter().map(|i| i.int().ok_or("resource id".to_string())).collect(),
            _ => Ok(vec![]),
        }
    };
    let res_of = |id: i64| by_id(id).ok_or(format!("PUCCH resource {id} not configured"));
    let set0 = set_ids(0)?.into_iter().map(|id| format1(res_of(id)?, n_id)).collect::<Result<Vec<_>, String>>()?;
    if set0.is_empty() {
        return Err("no PUCCH resource set 0".into());
    }
    let pusch = format!("{bwp}.pusch-Config.setup");
    let id_or = |p: String| cg.get(&p).and_then(Val::int).map_or(n_id, |x| x as u16);
    let ids = F2Ids {
        max_rate: match pc.get("format2.setup.maxCodeRate") {
            Some(Val::Enum(e)) => MAX_CODE_RATES.iter().position(|x| x == e).and_then(|i| uci::max_code_rate(i as u8)),
            _ => None,
        },
        n_id: id_or(format!("{pusch}.dataScramblingIdentityPUSCH")),
        n_id0: id_or(format!(
            "{pusch}.dmrs-UplinkForPUSCH-MappingTypeA.setup.transformPrecodingDisabled.scramblingID0"
        )),
    };
    let ack_csi = pc.get("format2.setup.simultaneousHARQ-ACK-CSI").is_some();
    let set1 = set_ids(1)?.into_iter().map(|id| format2(res_of(id)?, ids)).collect::<Result<Vec<_>, String>>()?;
    let (csi, csi_nzp, csi_one_shot) = match cg.get("spCellConfig.spCellConfigDedicated.csi-MeasConfig.setup") {
        None => (None, None, false),
        Some(mc) => match csi_report(mc)? {
            None => (None, None, false),
            Some(c) => (Some((format2(res_of(c.res)?, ids)?, c.period, c.off)), Some(c.nzp), c.one_shot),
        },
    };
    let sr = match pc.get("schedulingRequestResourceToAddModList.0") {
        None => None,
        Some(s) => {
            let id = int(s, "resource").ok_or("SR resource")?;
            let f = format1(by_id(id).ok_or(format!("SR resource {id} not configured"))?, n_id)?;
            let Some(Val::Choice(p, off)) = s.get("periodicityAndOffset") else { return Err("SR periodicity".into()) };
            let period: u32 = p
                .strip_prefix("sl")
                .and_then(|x| x.parse().ok())
                .ok_or(format!("SR periodicity {p} (symbol periods not handled)"))?;
            Some((f, period, off.int().unwrap_or(0) as u32))
        }
    };
    // the SR configuration the resource belongs to (38.331
    // SchedulingRequestResourceConfig, SchedulingRequestConfig)
    let sr_id = pc.get("schedulingRequestResourceToAddModList.0").and_then(|s| int(s, "schedulingRequestID"));
    let sr_cfg = match cg.get("mac-CellGroupConfig.schedulingRequestConfig.schedulingRequestToAddModList") {
        Some(Val::List(l)) => l.iter().find(|c| sr_id.is_some() && int(c, "schedulingRequestId") == sr_id),
        _ => None,
    };
    let sr_enum = |f: &str, unit: &str| match sr_cfg.and_then(|c| c.get(f)) {
        None => Ok(None),
        Some(Val::Enum(e)) => {
            e.strip_prefix(unit).and_then(|n| n.parse::<u32>().ok()).map(Some).ok_or(format!("{f} {e}"))
        }
        Some(_) => Err(f.to_string()),
    };
    let (sr_max, sr_prohibit) = (sr_enum("sr-TransMax", "n")?, sr_enum("sr-ProhibitTimer", "ms")?.unwrap_or(0));
    let dm = format!("{bwp}.pusch-Config.setup.dmrs-UplinkForPUSCH-MappingTypeA.setup");
    if cg.get(&format!("{dm}.dmrs-Type")).is_some() || cg.get(&format!("{dm}.maxLength")).is_some() {
        return Err("PUSCH DM-RS type 2 or double symbol not handled".into());
    }
    let add_pos = match cg.get(&format!("{dm}.dmrs-AdditionalPosition")) {
        Some(Val::Enum(e)) => e.trim_start_matches("pos").parse().map_err(|_| "dmrs-AdditionalPosition")?,
        _ => 2,
    };
    // uci-OnPUSCH (38.331 PUSCH-Config): betaOffsets dynamic is for DCI
    // 0_1; semiStatic, or absent, applies to DCI 0_0
    let uo = format!("{bwp}.pusch-Config.setup.uci-OnPUSCH.setup");
    let uci_pusch = match cg.get(&uo) {
        None => None,
        Some(u) => {
            if u.get("betaOffsets.dynamic").is_some() {
                return Err("uci-OnPUSCH betaOffsets dynamic not handled".into());
            }
            let scaling = match u.get("scaling") {
                Some(Val::Enum(e)) => e.clone(),
                _ => return Err("uci-OnPUSCH scaling".into()),
            };
            let b = |f: &str| int(u, &format!("betaOffsets.semiStatic.{f}"));
            Some(pusch::UciOnPusch::new(b("betaOffsetACK-Index1"), b("betaOffsetCSI-Part1-Index1"), &scaling)?)
        }
    };
    Ok(Dedicated { set0, sr, sr_max, sr_prohibit, set1, csi, csi_nzp, csi_one_shot, ack_csi, add_pos, uci_pusch })
}

/// The search spaces a CellGroupConfig adds on the initial DL BWP of the
/// SpCell: (id, CORESET id, "common" or the UE-specific DCI formats).
pub fn search_spaces(cg: &Val) -> Vec<(i64, i64, String)> {
    let base = "spCellConfig.spCellConfigDedicated.initialDownlinkBWP.pdcch-Config.setup.searchSpacesToAddModList";
    let Some(Val::List(l)) = cg.get(base) else { return Vec::new() };
    l.iter()
        .map(|s| {
            let id = s.get("searchSpaceId").and_then(Val::int).unwrap_or(-1);
            let cs = s.get("controlResourceSetId").and_then(Val::int).unwrap_or(-1);
            (id, cs, ss_kind(s))
        })
        .collect()
}

/// searchSpaceType of a SearchSpace: "common", or the ue-Specific dci-Formats.
fn ss_kind(s: &Val) -> String {
    match s.get("searchSpaceType") {
        Some(Val::Choice(k, x)) if k == "ue-Specific" => match x.get("dci-Formats") {
            Some(Val::Enum(e)) => e.clone(),
            _ => "ue-Specific".into(),
        },
        Some(Val::Choice(k, _)) => k.clone(),
        _ => "?".into(),
    }
}

/// A ControlResourceSet as RRC gives it (TS 38.331).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrcCoreset {
    pub id: i64,
    /// frequencyDomainResources: one flag per group of 6 RBs, first group first
    pub groups: Vec<bool>,
    pub duration: usize,
    pub interleaved: bool,
    pub dmrs_scrambling_id: Option<u16>,
}

/// A SearchSpace as RRC gives it (TS 38.331): the monitoring slots are
/// those with (slot - offset) mod period == 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrcSearchSpace {
    pub id: i64,
    pub coreset: i64,
    pub period: u32,
    pub offset: u32,
    /// monitoringSymbolsWithinSlot: the first symbols of the occasions
    pub first_syms: Vec<usize>,
    /// (aggregation level, candidates), candidates > 0 only
    pub cands: Vec<(usize, usize)>,
    /// "common" or the ue-Specific dci-Formats
    pub kind: String,
}

fn bit(b: &[u8], i: usize) -> bool {
    (b[i / 8] >> (7 - i % 8)) & 1 == 1
}

/// The CORESETs and search spaces the CellGroupConfig adds to the initial DL BWP.
pub fn dedicated_pdcch(cg: &Val) -> Result<(Vec<RrcCoreset>, Vec<RrcSearchSpace>), String> {
    let base = "spCellConfig.spCellConfigDedicated.initialDownlinkBWP.pdcch-Config.setup";
    let mut cs = Vec::new();
    if let Some(Val::List(l)) = cg.get(&format!("{base}.controlResourceSetToAddModList")) {
        for c in l {
            let Some(Val::Bits(b, n)) = c.get("frequencyDomainResources") else {
                return Err("ControlResourceSet without frequencyDomainResources".into());
            };
            cs.push(RrcCoreset {
                id: c.get("controlResourceSetId").and_then(Val::int).ok_or("controlResourceSetId")?,
                groups: (0..*n).map(|i| bit(b, i)).collect(),
                duration: c.get("duration").and_then(Val::int).ok_or("duration")? as usize,
                interleaved: c.get("cce-REG-MappingType.interleaved").is_some(),
                dmrs_scrambling_id: c.get("pdcch-DMRS-ScramblingID").and_then(Val::int).map(|v| v as u16),
            });
        }
    }
    let mut ss = Vec::new();
    if let Some(Val::List(l)) = cg.get(&format!("{base}.searchSpacesToAddModList")) {
        for s in l {
            let (period, offset) = match s.get("monitoringSlotPeriodicityAndOffset") {
                Some(Val::Choice(k, v)) => {
                    let p: u32 = k.trim_start_matches("sl").parse().map_err(|_| format!("periodicity {k}"))?;
                    (p, v.int().unwrap_or(0) as u32)
                }
                _ => (1, 0),
            };
            let first_syms = match s.get("monitoringSymbolsWithinSlot") {
                Some(Val::Bits(b, n)) => (0..*n).filter(|&i| bit(b, i)).collect(),
                _ => vec![0],
            };
            let mut cands = Vec::new();
            for (al, n) in [
                (1, "aggregationLevel1"),
                (2, "aggregationLevel2"),
                (4, "aggregationLevel4"),
                (8, "aggregationLevel8"),
                (16, "aggregationLevel16"),
            ] {
                if let Some(Val::Enum(e)) = s.get(&format!("nrofCandidates.{n}")) {
                    let m: usize = e.trim_start_matches('n').parse().unwrap_or(0);
                    if m > 0 {
                        cands.push((al, m));
                    }
                }
            }
            ss.push(RrcSearchSpace {
                id: s.get("searchSpaceId").and_then(Val::int).ok_or("searchSpaceId")?,
                coreset: s.get("controlResourceSetId").and_then(Val::int).unwrap_or(-1),
                period,
                offset,
                first_syms,
                cands,
                kind: ss_kind(s),
            });
        }
    }
    Ok((cs, ss))
}

fn csi_rs(r: &Val) -> Option<CsiRs> {
    let m = r.get("resourceMapping")?;
    let (row, bitmap) = match m.get("frequencyDomainAllocation")? {
        Val::Choice(k, v) => match v.as_ref() {
            Val::Bits(b, n) => (k.trim_start_matches("row").parse().unwrap_or(0), (0..*n).map(|i| bit(b, i)).collect()),
            _ => return None,
        },
        _ => return None,
    };
    let density = match m.get("density") {
        Some(Val::Choice(k, _)) if k == "one" => 1,
        Some(Val::Choice(k, _)) if k == "three" => 3,
        _ => 0,
    };
    let (period, offset) = match r.get("periodicityAndOffset")? {
        Val::Choice(k, v) => (k.trim_start_matches("slots").parse().ok()?, v.int().unwrap_or(0) as u32),
        _ => return None,
    };
    let start = m.get("freqBand.startingRB").and_then(Val::int)? as usize;
    let n = m.get("freqBand.nrofRBs").and_then(Val::int)? as usize;
    Some(CsiRs {
        row,
        bitmap,
        l0: m.get("firstOFDMSymbolInTimeDomain").and_then(Val::int)? as usize,
        density,
        period,
        offset,
        crbs: start..start + n,
        n_id: r.get("scramblingID").and_then(Val::int).unwrap_or(0) as u16,
        pc_offset_db: r.get("powerControlOffset").and_then(Val::int).unwrap_or(0) as i8,
    })
}

/// The CSI-RS a C-RNTI PDSCH is rate matched around: the NZP CSI-RS
/// resources with a periodicityAndOffset (periodic or semi-persistent;
/// aperiodic ones have none) of csi-MeasConfig (TS 38.211 §7.3.1.6), and the
/// ZP resources of p-ZP-CSI-RS-ResourceSet (TS 38.214 §5.1.4). Each entry
/// is (name, resource or why it was not read).
pub fn rate_match_csi_rs(cg: &Val) -> Vec<(String, Result<CsiRs, String>)> {
    let d = "spCellConfig.spCellConfigDedicated";
    let mut out = Vec::new();
    if let Some(Val::List(l)) = cg.get(&format!("{d}.csi-MeasConfig.setup.nzp-CSI-RS-ResourceToAddModList")) {
        for r in l {
            if r.get("periodicityAndOffset").is_none() {
                continue;
            }
            let id = r.get("nzp-CSI-RS-ResourceId").and_then(Val::int).unwrap_or(-1);
            out.push((format!("nzp{id}"), csi_rs(r).ok_or_else(|| "fields".to_string())));
        }
    }
    let pd = format!("{d}.initialDownlinkBWP.pdsch-Config.setup");
    let ids: Vec<i64> = match cg.get(&format!("{pd}.p-ZP-CSI-RS-ResourceSet.setup.zp-CSI-RS-ResourceIdList")) {
        Some(Val::List(l)) => l.iter().filter_map(Val::int).collect(),
        _ => Vec::new(),
    };
    if let Some(Val::List(l)) = cg.get(&format!("{pd}.zp-CSI-RS-ResourceToAddModList")) {
        for r in l {
            let id = r.get("zp-CSI-RS-ResourceId").and_then(Val::int).unwrap_or(-1);
            if ids.contains(&id) {
                out.push((format!("zp{id}"), csi_rs(r).ok_or_else(|| "fields".to_string())));
            }
        }
    }
    out
}

/// A rate-matching CSI-RS resource and its REs in a CRB, or why it is not used.
pub type SetupCsiRs = Result<(CsiRs, ReSkip), String>;

/// A dedicated search space with its CORESET, or why it is not used.
pub type SetupSs = Result<(Coreset, RrcSearchSpace), String>;

/// What the UE reads from an RRCSetup's CellGroupConfig.
pub struct Setup {
    /// the uplink parts, or why they do not read
    pub ded: Result<Dedicated, String>,
    /// (id, CORESET id, kind) of every search space it adds
    pub search_spaces: Vec<(i64, i64, String)>,
    /// the CSI-RS a C-RNTI PDSCH is rate matched around: (name, the
    /// resource and its REs in a CRB, or why it is not used)
    pub csi_rs: Vec<(String, SetupCsiRs)>,
    /// the dedicated search spaces with their CORESET, by search space id;
    /// only common ones are used (a UE-specific one is an Err of its
    /// kind); a search space whose CORESET is not configured is left out.
    /// Err when the pdcch-Config does not read.
    pub pdcch: Result<Vec<(i64, SetupSs)>, String>,
}

/// Reads `cg` for a cell of PCI `pci` whose initial DL BWP starts at CRB
/// `dl_bwp_start`, with subcarrier 0 of CRB 0 at `point_a` from DC.
pub fn from_setup(cg: &Val, pci: u16, dl_bwp_start: usize, point_a: i32) -> Setup {
    let csi_rs =
        rate_match_csi_rs(cg).into_iter().map(|(name, r)| (name, r.and_then(|r| r.res().map(|x| (r, x))))).collect();
    let pdcch = dedicated_pdcch(cg).map(|(rcs, rss)| {
        rss.into_iter()
            .filter_map(|sp| {
                let rc = rcs.iter().find(|x| x.id == sp.coreset)?;
                if sp.kind != "common" {
                    return Some((sp.id, Err(sp.kind)));
                }
                let n_id = rc.dmrs_scrambling_id.unwrap_or(pci);
                let r = pdcch::coreset_rrc(&rc.groups, rc.duration, rc.interleaved, n_id, dl_bwp_start, point_a).map(
                    |mut x| {
                        x.first_sym = sp.first_syms.first().copied().unwrap_or(0);
                        (x, sp.clone())
                    },
                );
                Some((sp.id, r))
            })
            .collect()
    });
    Setup { ded: dedicated_from_cg(cg, pci), search_spaces: search_spaces(cg), csi_rs, pdcch }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test gNB's RRCSetup masterCellGroup, from a capture of an
    /// emulated test cell (PCI 1).
    fn lab_cell_group_val() -> Val {
        let b = crate::sec::aes::hex(include_str!("../testdata/lab_cell_group.hex"));
        crate::asn1::per::decode(crate::rrc::sib1::schema(), "CellGroupConfig", &b).unwrap()
    }

    fn lab_cell_group() -> Dedicated {
        dedicated_from_cg(&lab_cell_group_val(), 1).unwrap()
    }

    /// powerControlOffset reaches the NZP CSI-RS the CQI measures, and the
    /// report allows averaging over occasions (38.214 §5.2.2.1).
    #[test]
    fn lab_cell_group_csi_rs_power_and_time_restriction() {
        let cg = lab_cell_group_val();
        let mc = cg.get("spCellConfig.spCellConfigDedicated.csi-MeasConfig.setup").unwrap();
        let Some(Val::List(l)) = mc.get("nzp-CSI-RS-ResourceToAddModList") else { panic!("no NZP CSI-RS") };
        let nzp = rate_match_csi_rs(&cg);
        assert_eq!(nzp.iter().filter(|x| x.0.starts_with("nzp")).count(), l.len());
        for r in l {
            // the field is sent (mandatory), so 0 here is the gNB's value, not the default
            let sent = r.get("powerControlOffset").and_then(Val::int).expect("powerControlOffset");
            let id = r.get("nzp-CSI-RS-ResourceId").and_then(Val::int).unwrap();
            let got = &nzp.iter().find(|x| x.0 == format!("nzp{id}")).unwrap().1;
            assert_eq!(got.as_ref().unwrap().pc_offset_db as i64, sent, "nzp{id}");
        }
        // the test cell lets the CQI average over occasions
        assert!(!lab_cell_group().csi_one_shot);
    }

    #[test]
    fn lab_cell_group_gives_csi_and_set1() {
        let d = lab_cell_group();
        assert_eq!(d.set0.len(), 8);
        assert_eq!(d.set1.len(), 8);
        let f2 =
            |prb, first_sym| Format2 { prb, n_prb: 1, first_sym, n_sym: 2, max_rate: 0.35, n_id: 1, n_id0: 1, rnti: 0 };
        assert_eq!(d.set1[0], f2(6, 0));
        assert_eq!(d.set1[6], f2(6, 12));
        assert_eq!(d.set1[7], f2(45, 0));
        assert_eq!(d.csi, Some((f2(7, 4), 20, 6)));
        assert_eq!(d.csi_nzp, Some(0));
        assert!(d.ack_csi);
        assert_eq!(d.sr.as_ref().map(|s| (s.0.prb[0], s.1, s.2)), Some((4, 20, 0)));
        assert_eq!((d.sr_max, d.sr_prohibit), (Some(64), 0));
    }

    #[test]
    fn dedicated_pdcch_fields() {
        // an invented pdcch-Config: CORESET 3 on groups 2..5, SS 7 every 4th slot from 1
        let v = |k: &str, x: Val| (k.to_string(), x);
        let coreset = Val::Seq(vec![
            v("controlResourceSetId", Val::Int(3)),
            v("frequencyDomainResources", Val::Bits(vec![0x3c, 0, 0, 0, 0, 0], 45)),
            v("duration", Val::Int(2)),
            v("cce-REG-MappingType", Val::Choice("nonInterleaved".into(), Box::new(Val::Null))),
        ]);
        let ss = Val::Seq(vec![
            v("searchSpaceId", Val::Int(7)),
            v("controlResourceSetId", Val::Int(3)),
            v("monitoringSlotPeriodicityAndOffset", Val::Choice("sl4".into(), Box::new(Val::Int(1)))),
            v("monitoringSymbolsWithinSlot", Val::Bits(vec![0x80, 0x00], 14)),
            v(
                "nrofCandidates",
                Val::Seq(vec![
                    v("aggregationLevel2", Val::Enum("n3".into())),
                    v("aggregationLevel4", Val::Enum("n0".into())),
                ]),
            ),
            v("searchSpaceType", Val::Choice("common".into(), Box::new(Val::Seq(vec![])))),
        ]);
        let pc = Val::Seq(vec![
            v("controlResourceSetToAddModList", Val::List(vec![coreset])),
            v("searchSpacesToAddModList", Val::List(vec![ss])),
        ]);
        let cg = Val::Seq(vec![v(
            "spCellConfig",
            Val::Seq(vec![v(
                "spCellConfigDedicated",
                Val::Seq(vec![v(
                    "initialDownlinkBWP",
                    Val::Seq(vec![v("pdcch-Config", Val::Choice("setup".into(), Box::new(pc)))]),
                )]),
            )]),
        )]);
        let (c, s) = dedicated_pdcch(&cg).unwrap();
        assert_eq!(c[0].id, 3);
        assert_eq!(c[0].groups.iter().enumerate().filter(|g| *g.1).map(|g| g.0).collect::<Vec<_>>(), vec![2, 3, 4, 5]);
        assert_eq!((c[0].duration, c[0].interleaved, c[0].dmrs_scrambling_id), (2, false, None));
        assert_eq!((s[0].id, s[0].coreset, s[0].period, s[0].offset), (7, 3, 4, 1));
        assert_eq!(
            (s[0].first_syms.clone(), s[0].cands.clone(), s[0].kind.as_str()),
            (vec![0], vec![(2, 3)], "common")
        );
    }
}
