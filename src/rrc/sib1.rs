// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! BCCH-DL-SCH-Message carrying SIB1 (TS 38.331 clause 6.2.1, 6.2.2),
//! decoded with the generic PER decoder against the 38.331 module, plus
//! the few fields the UE acts on next.

use crate::asn1::per::{self, Val};
use crate::asn1::schema::Schema;
use crate::phy::pdcch;
use crate::phy::prach::RachConfig;
use crate::phy::pusch::UlCell;
use std::sync::OnceLock;

/// The TS 38.331 NR-RRC-Definitions module (scripts/spec_asn1.py).
pub const NR_RRC_ASN: &str = include_str!("nr-rrc.asn");

pub fn schema() -> &'static Schema {
    static S: OnceLock<Schema> = OnceLock::new();
    S.get_or_init(|| Schema::parse(NR_RRC_ASN).expect("the 38.331 module parses (unit-tested)"))
}

const SIB1: &str = "message.c1.systemInformationBlockType1";
const RACH: &str = "servingCellConfigCommon.uplinkConfigCommon.initialUplinkBWP.rach-ConfigCommon.setup";

/// What the UE needs from SIB1 to go on to random access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sib1 {
    /// MCC and MNC digits of the first PLMN, e.g. "00101"
    pub plmn: String,
    pub tac: u32,
    pub prach_config_index: u8,
    pub msg1_frequency_start: u16,
    pub zero_correlation_zone: u8,
    /// l839 or l139, and the index
    pub root_sequence: (String, u16),
}

/// Decode a BCCH-DL-SCH transport block. Returns the full value tree and,
/// if it is SIB1, the summary.
pub fn decode(tb: &[u8]) -> Result<(Val, Option<Sib1>), String> {
    let v = per::decode(schema(), "BCCH-DL-SCH-Message", tb)?;
    let Some(s) = v.get(SIB1) else { return Ok((v, None)) };
    let num = |p: &str| s.get(p).and_then(Val::int).ok_or(format!("SIB1 has no {p}"));
    let first = "cellAccessRelatedInfo.plmn-IdentityInfoList.0";
    let digits = |p: &str| -> Result<String, String> {
        match s.get(&format!("{first}.plmn-IdentityList.0.{p}")) {
            Some(Val::List(d)) => Ok(d.iter().filter_map(Val::int).map(|x| x.to_string()).collect()),
            _ => Err(format!("SIB1 has no {p} in the first PLMN")),
        }
    };
    let root = match s.get(&format!("{RACH}.prach-RootSequenceIndex")) {
        Some(Val::Choice(n, x)) => (n.clone(), x.int().ok_or("root sequence")? as u16),
        _ => return Err("SIB1 has no prach-RootSequenceIndex".into()),
    };
    let sum = Sib1 {
        plmn: digits("mcc")? + &digits("mnc")?,
        tac: num(&format!("{first}.trackingAreaCode"))? as u32,
        prach_config_index: num(&format!("{RACH}.rach-ConfigGeneric.prach-ConfigurationIndex"))? as u8,
        msg1_frequency_start: num(&format!("{RACH}.rach-ConfigGeneric.msg1-FrequencyStart"))? as u16,
        zero_correlation_zone: num(&format!("{RACH}.rach-ConfigGeneric.zeroCorrelationZoneConfig"))? as u8,
        root_sequence: root,
    };
    Ok((v, Some(sum)))
}

/// A TDRA row from a ConfigCommon list: k0 or k2, S, L (TS 38.214 §5.1.2.1, §6.1.2.1).
#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub k: u32,
    pub s: usize,
    pub l: usize,
}

/// SLIV to (S, L) for a 14-symbol slot (TS 38.214 §5.1.2.1).
pub fn sliv(v: u32) -> Option<(usize, usize)> {
    for s in 0..14usize {
        for l in 1..=14 - s {
            let e = if l - 1 <= 7 { 14 * (l - 1) + s } else { 14 * (14 - l + 1) + (14 - 1 - s) };
            if e as u32 == v {
                return Some((s, l));
            }
        }
    }
    None
}

/// What the UE takes from SIB1 to receive and transmit in the cell.
pub struct Cell {
    pub n_ul: usize,
    pub pdsch: Vec<Row>,
    pub pusch: Vec<Row>,
    /// (aggregation level, candidates) of the ra-SearchSpace, from commonSearchSpaceList
    pub ra_ss: Vec<(usize, usize)>,
    /// offsetToPointA: the CRB holding the SSB's subcarrier 0 minus k_SSB (38.211 §4.4.4.2)
    pub offset_to_point_a: i32,
    /// the CRB of CORESET#0's lowest RB, set once the SSB position is known
    pub c0_crb: usize,
    /// point A (subcarrier 0 of CRB 0) from DC, set with c0_crb
    pub point_a: i32,
    /// the first CRB of the initial DL BWP
    pub dl_bwp_start: usize,
    /// what a preamble needs, or why this cell's RACH is not handled
    pub rach: Result<RachConfig, String>,
    /// ra-ResponseWindow, slots
    pub ra_window: u32,
    /// ra-ContentionResolutionTimer, subframes (slots at 15 kHz)
    pub ra_conres_timer: u32,
    /// preambleTransMax and powerRampingStep (dB) of RACH-ConfigGeneric
    /// (None: SIB1 leaves one out, though both are mandatory)
    pub ra_ramping: Option<(u32, u8)>,
    /// n-TimingAdvanceOffset, Tc (None when SIB1 leaves it out)
    pub n_ta_offset: Option<u64>,
    /// the UL carrier and BWP for PUSCH and PUCCH, or why they are not handled
    pub ul: Result<UlCell, String>,
    /// pucch-ResourceCommon and the PUCCH n_ID (hoppingId, else N_ID^cell when known)
    pub pucch: Result<(u8, Option<u16>), String>,
    /// T310, N310, N311 of SIB1's ue-TimersAndConstants (38.331 §5.2.2.4.2)
    pub rlf_timers: Option<crate::rlm::Timers>,
    /// T300 of the same, ms
    pub t300: Option<u32>,
    /// contention-based preambles of SSB 0 (None: the SIB1 form is not handled)
    pub cb_preambles: Option<u8>,
}

pub fn enum_of<'a>(v: &'a Val, path: &str) -> Option<&'a str> {
    match v.get(path) {
        Some(Val::Enum(e)) => Some(e),
        _ => None,
    }
}

/// RACH-ConfigCommon of the initial UL BWP (38.331), for 38.211 §5.3.2 / §6.3.3.
/// `rb_start`: RB_start of the UL BWP's locationAndBandwidth, counted from
/// the carrier's first RB (38.213 §12: N_BWP^start = O_carrier + RB_start).
pub fn rach_from_sib1(v: &Val, rb_start: usize) -> Result<RachConfig, String> {
    let sc = "message.c1.systemInformationBlockType1.servingCellConfigCommon.uplinkConfigCommon";
    let r = format!("{sc}.initialUplinkBWP.rach-ConfigCommon.setup");
    let g = format!("{r}.rach-ConfigGeneric");
    let int = |p: &str| v.get(p).and_then(Val::int).ok_or(format!("SIB1 has no {}", p.rsplit('.').next().unwrap_or(p)));
    if enum_of(v, &format!("{g}.msg1-FDM")) != Some("one") {
        return Err("msg1-FDM other than one".into());
    }
    let car = format!("{sc}.frequencyInfoUL.scs-SpecificCarrierList.0");
    if enum_of(v, &format!("{car}.subcarrierSpacing")) != Some("kHz15") {
        return Err("UL carrier not at 15 kHz".into());
    }
    if v.get(&format!("{r}.msg1-SubcarrierSpacing")).is_some() {
        return Err("msg1-SubcarrierSpacing given (short preambles not handled)".into());
    }
    Ok(RachConfig {
        config_index: int(&format!("{g}.prach-ConfigurationIndex"))? as u8,
        root: int(&format!("{r}.prach-RootSequenceIndex.l839"))? as u16,
        zero_correlation_zone: int(&format!("{g}.zeroCorrelationZoneConfig"))? as u8,
        msg1_frequency_start: int(&format!("{g}.msg1-FrequencyStart"))? as i32,
        bwp_from_grid: rb_start as i32,
        grid_rbs: int(&format!("{car}.carrierBandwidth"))? as i32,
        restricted: enum_of(v, &format!("{r}.restrictedSetConfig")) != Some("unrestrictedSet"),
    })
}

/// The number of contention-based preambles per SSB (TS 38.331
/// RACH-ConfigCommon `ssb-perRACH-OccasionAndCB-PreamblesPerSSB`, an `nX`
/// value in its oneEighth..two choices); absent, all of
/// totalNumberOfRA-Preambles (default 64). The integer forms of the four,
/// eight and sixteen choices are not handled: None.
pub fn cb_preambles(v: &Val) -> Option<u8> {
    let r = "message.c1.systemInformationBlockType1.servingCellConfigCommon.uplinkConfigCommon.initialUplinkBWP.rach-ConfigCommon.setup";
    let total = match v.get(&format!("{r}.totalNumberOfRA-Preambles")) {
        Some(x) => x.int()?,
        None => 64,
    };
    // TS 38.321 §5.1.2: with group B configured, a Msg3 no larger than
    // ra-Msg3SizeGroupA (our CCCH one) takes a group A preamble
    let group_a = match v.get(&format!("{r}.groupBconfigured.numberOfRA-PreamblesGroupA")) {
        Some(x) => Some(u8::try_from(x.int()?).ok()?),
        None => None,
    };
    let cb = match v.get(&format!("{r}.ssb-perRACH-OccasionAndCB-PreamblesPerSSB")) {
        None => u8::try_from(total).ok(),
        Some(Val::Choice(_, x)) => match &**x {
            Val::Enum(e) => e.strip_prefix('n')?.parse::<u8>().ok().filter(|&n| (1..=64).contains(&n)),
            _ => None,
        },
        Some(_) => None,
    }?;
    Some(group_a.map_or(cb, |a| a.min(cb)))
}

/// preambleTransMax (n3 .. n200) and powerRampingStep (dB0 .. dB6) of the
/// initial UL BWP's RACH-ConfigGeneric (TS 38.331), for TS 38.321 §5.1.3 and
/// §5.1.4.
pub fn ra_ramping(v: &Val) -> Option<(u32, u8)> {
    let g = "message.c1.systemInformationBlockType1.servingCellConfigCommon.uplinkConfigCommon.initialUplinkBWP.rach-ConfigCommon.setup.rach-ConfigGeneric";
    let n = enum_of(v, &format!("{g}.preambleTransMax"))?.strip_prefix('n')?.parse().ok()?;
    let d = enum_of(v, &format!("{g}.powerRampingStep"))?.strip_prefix("dB")?.parse().ok()?;
    Some((n, d))
}

pub fn cell_from_sib1(v: &Val) -> Result<Cell, String> {
    let sc = "message.c1.systemInformationBlockType1.servingCellConfigCommon";
    let dl = format!("{sc}.downlinkConfigCommon.initialDownlinkBWP");
    let ul = format!("{sc}.uplinkConfigCommon.initialUplinkBWP");
    let loc = v
        .get(&format!("{ul}.genericParameters.locationAndBandwidth"))
        .and_then(Val::int)
        .ok_or("SIB1 has no UL locationAndBandwidth")?;
    // locationAndBandwidth is a RIV over 275 RBs (38.331 BWP, 38.214 §5.1.2.2.2)
    let (ul_rb_start, n_ul) = pdcch::riv_decode(loc as u32, 275).ok_or("UL locationAndBandwidth")?;
    let dl_loc = v
        .get(&format!("{dl}.genericParameters.locationAndBandwidth"))
        .and_then(Val::int)
        .ok_or("SIB1 has no DL locationAndBandwidth")?;
    let (dl_bwp_start, _) = pdcch::riv_decode(dl_loc as u32, 275).ok_or("DL locationAndBandwidth")?;
    let rows = |path: &str, k: &str| -> Vec<Row> {
        let Some(Val::List(l)) = v.get(path) else { return Vec::new() };
        l.iter()
            .filter_map(|r| {
                let (s, len) = sliv(r.get("startSymbolAndLength")?.int()? as u32)?;
                Some(Row { k: r.get(k).and_then(Val::int).unwrap_or(0) as u32, s, l: len })
            })
            .collect()
    };
    let pdsch = rows(&format!("{dl}.pdsch-ConfigCommon.setup.pdsch-TimeDomainAllocationList"), "k0");
    // k2 absent: j, 1 for μ = 0 (TS 38.214 §6.1.2.1.1)
    let pusch = rows(&format!("{ul}.pusch-ConfigCommon.setup.pusch-TimeDomainAllocationList"), "k2")
        .into_iter()
        .map(|r| Row { k: if r.k == 0 { 1 } else { r.k }, ..r })
        .collect();
    let pc = format!("{dl}.pdcch-ConfigCommon.setup");
    let ra_id = v.get(&format!("{pc}.ra-SearchSpace")).and_then(Val::int).ok_or("SIB1 has no ra-SearchSpace")?;
    let mut ra_ss = Vec::new();
    if let Some(Val::List(l)) = v.get(&format!("{pc}.commonSearchSpaceList")) {
        for s in l.iter().filter(|s| s.get("searchSpaceId").and_then(Val::int) == Some(ra_id)) {
            if s.get("controlResourceSetId").and_then(Val::int) != Some(0) {
                return Err("ra-SearchSpace is not on CORESET#0".into());
            }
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
                        ra_ss.push((al, m));
                    }
                }
            }
        }
    }
    if ra_ss.is_empty() {
        return Err(format!("ra-SearchSpace {ra_id} not in commonSearchSpaceList (searchSpaceZero not handled)"));
    }
    let offset_to_point_a = v
        .get(&format!("{sc}.downlinkConfigCommon.frequencyInfoDL.offsetToPointA"))
        .and_then(Val::int)
        .ok_or("SIB1 has no offsetToPointA")? as i32;
    let rach = rach_from_sib1(v, ul_rb_start);
    let ul_cell = ul_from_sib1(v, ul_rb_start, n_ul);
    let pucch = pucch_from_sib1(v);
    let ra_window = enum_of(v, &format!("{ul}.rach-ConfigCommon.setup.rach-ConfigGeneric.ra-ResponseWindow"))
        .and_then(|e| e.trim_start_matches("sl").parse().ok())
        .unwrap_or(10);
    // TS 38.331 RACH-ConfigCommon: sf8 .. sf64 (no default: it is mandatory)
    let ra_conres_timer = enum_of(v, &format!("{ul}.rach-ConfigCommon.setup.ra-ContentionResolutionTimer"))
        .and_then(|e| e.trim_start_matches("sf").parse().ok())
        .unwrap_or(64);
    let ra_ramping = ra_ramping(v);
    let n_ta_offset =
        enum_of(v, "message.c1.systemInformationBlockType1.servingCellConfigCommon.n-TimingAdvanceOffset")
            .and_then(|e| e.trim_start_matches('n').parse().ok());
    let ut = "message.c1.systemInformationBlockType1.ue-TimersAndConstants";
    let rlf_timers =
        match (enum_of(v, &format!("{ut}.t310")), enum_of(v, &format!("{ut}.n310")), enum_of(v, &format!("{ut}.n311")))
        {
            (Some(t), Some(n), Some(m)) => crate::rlm::Timers::from_names(t, n, m),
            _ => None,
        };
    let t300 = enum_of(v, &format!("{ut}.t300")).and_then(|e| e.strip_prefix("ms")?.parse().ok());
    Ok(Cell {
        n_ul,
        pdsch,
        pusch,
        ra_ss,
        offset_to_point_a,
        c0_crb: 0,
        point_a: 0,
        dl_bwp_start,
        rach,
        ra_window,
        ra_conres_timer,
        ra_ramping,
        n_ta_offset,
        ul: ul_cell,
        pucch,
        rlf_timers,
        t300,
        cb_preambles: cb_preambles(v),
    })
}

/// The UL grid the UE transmits: the carrier of frequencyInfoUL centred on
/// DC (the stream's centre), the BWP at RB_start in it, f0 the carrier
/// centre (38.211 §5.4, F_REF of 38.104 §5.4.2.1 for ARFCN < 600000).
/// type_a_pos and pci are the MIB's and the cell's, set by the caller.
pub fn ul_from_sib1(v: &Val, rb_start: usize, n_ul: usize) -> Result<UlCell, String> {
    let f = "message.c1.systemInformationBlockType1.servingCellConfigCommon.uplinkConfigCommon.frequencyInfoUL";
    let int = |p: &str| v.get(&format!("{f}.{p}")).and_then(Val::int).ok_or(format!("SIB1 has no UL {p}"));
    let car = "scs-SpecificCarrierList.0";
    let off = int(&format!("{car}.offsetToCarrier"))? as usize;
    let n_car = int(&format!("{car}.carrierBandwidth"))? as usize;
    let point_a = int("absoluteFrequencyPointA")? as u64;
    if point_a >= 600_000 {
        return Err("UL ARFCN above 3 GHz not handled".into());
    }
    if rb_start + n_ul > n_car {
        return Err("UL BWP outside the carrier".into());
    }
    if v.get("message.c1.systemInformationBlockType1.servingCellConfigCommon.uplinkConfigCommon.initialUplinkBWP.rach-ConfigCommon.setup.msg3-transformPrecoder").is_some() {
        return Err("msg3-transformPrecoder enabled (DFT-s-OFDM not handled)".into());
    }
    Ok(UlCell {
        k_bwp: 12 * rb_start as i32 - 6 * n_car as i32,
        bwp_crb: off + rb_start,
        n_bwp: n_ul,
        f0_hz: point_a * 5_000 + ((12 * off + 6 * n_car) * 15_000) as u64,
        type_a_pos: 2,
        pci: 0,
    })
}

/// pucch-ConfigCommon: the common resource row, group hopping off, hoppingId.
pub fn pucch_from_sib1(v: &Val) -> Result<(u8, Option<u16>), String> {
    let p = "message.c1.systemInformationBlockType1.servingCellConfigCommon.uplinkConfigCommon.initialUplinkBWP.pucch-ConfigCommon.setup";
    if enum_of(v, &format!("{p}.pucch-GroupHopping")) != Some("neither") {
        return Err("pucch-GroupHopping other than neither".into());
    }
    let row =
        v.get(&format!("{p}.pucch-ResourceCommon")).and_then(Val::int).ok_or("SIB1 has no pucch-ResourceCommon")?;
    Ok((row as u8, v.get(&format!("{p}.hoppingId")).and_then(Val::int).map(|x| x as u16)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A SIB1 value holding `leaf` under rach-ConfigCommon.setup (the
    /// path walk does not tell a SEQUENCE field from a CHOICE arm).
    fn sib1_rach(leaf: Vec<(String, Val)>) -> Val {
        let path = "message.c1.systemInformationBlockType1.servingCellConfigCommon.uplinkConfigCommon.initialUplinkBWP.rach-ConfigCommon.setup";
        path.split('.').rev().fold(Val::Seq(leaf), |v, name| Val::Seq(vec![(name.into(), v)]))
    }

    #[test]
    fn trans_max_and_ramping_step() {
        let generic = |n: &str, d: &str| {
            let e = |k: &str, x: &str| (k.to_string(), Val::Enum(x.into()));
            ("rach-ConfigGeneric".to_string(), Val::Seq(vec![e("preambleTransMax", n), e("powerRampingStep", d)]))
        };
        assert_eq!(ra_ramping(&sib1_rach(vec![generic("n7", "dB2")])), Some((7, 2)));
        assert_eq!(ra_ramping(&sib1_rach(vec![generic("n200", "dB0")])), Some((200, 0)));
        assert_eq!(ra_ramping(&sib1_rach(vec![])), None);
    }

    #[test]
    fn cb_preambles_of_ssb_0() {
        let ssb = |c: &str, e: &str| {
            (
                "ssb-perRACH-OccasionAndCB-PreamblesPerSSB".to_string(),
                Val::Choice(c.into(), Box::new(Val::Enum(e.into()))),
            )
        };
        assert_eq!(cb_preambles(&sib1_rach(vec![ssb("one", "n8")])), Some(8));
        assert_eq!(cb_preambles(&sib1_rach(vec![ssb("oneHalf", "n64")])), Some(64));
        assert_eq!(cb_preambles(&sib1_rach(vec![])), Some(64), "absent: all 64");
        let total = ("totalNumberOfRA-Preambles".to_string(), Val::Int(52));
        assert_eq!(cb_preambles(&sib1_rach(vec![total])), Some(52));
        let group_b =
            ("groupBconfigured".to_string(), Val::Seq(vec![("numberOfRA-PreamblesGroupA".to_string(), Val::Int(24))]));
        assert_eq!(cb_preambles(&sib1_rach(vec![ssb("one", "n32"), group_b.clone()])), Some(24), "group A");
        assert_eq!(cb_preambles(&sib1_rach(vec![ssb("one", "n16"), group_b])), Some(16));
        let four = (
            "ssb-perRACH-OccasionAndCB-PreamblesPerSSB".to_string(),
            Val::Choice("four".into(), Box::new(Val::Int(4))),
        );
        assert_eq!(cb_preambles(&sib1_rach(vec![four])), None);
    }

    #[test]
    fn sliv_rows_of_the_lab_cell() {
        assert_eq!(sliv(40), Some((1, 13)));
        assert_eq!(sliv(27), Some((0, 14)));
    }

    #[test]
    fn module_loads_and_bad_input_errors() {
        assert!(schema().get("SIB1").is_some());
        assert!(decode(&[]).is_err());
    }
}
