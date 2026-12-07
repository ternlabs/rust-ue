// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! DL-DCCH-Message (TS 38.331 clause 6.2.1) through the generic PER
//! decoder: the c1 alternative's name, its transaction id, and for a
//! DLInformationTransfer (clause 6.2.2) the dedicatedNAS-Message.

use crate::asn1::per::{self, Val};

pub struct DlDcch {
    pub msg: Val,
    /// the c1 alternative's name, e.g. "dlInformationTransfer"
    pub kind: String,
    pub tid: Option<i64>,
    pub nas: Option<Vec<u8>>,
}

pub fn decode(sdu: &[u8]) -> Result<DlDcch, String> {
    let msg = per::decode(super::sib1::schema(), "DL-DCCH-Message", sdu)?;
    let kind = match msg.get("message.c1") {
        Some(Val::Choice(k, _)) => k.clone(),
        _ => return Err("DL-DCCH message outside c1".into()),
    };
    let base = format!("message.c1.{kind}");
    let tid = msg.get(&format!("{base}.rrc-TransactionIdentifier")).and_then(Val::int);
    let nas = match msg.get(&format!("{base}.criticalExtensions.dlInformationTransfer.dedicatedNAS-Message")) {
        Some(Val::Octets(o)) => Some(o.clone()),
        _ => None,
    };
    Ok(DlDcch { msg, kind, tid, nas })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dl_information_transfer() {
        // c1 (0), index 5 (0101), tid 2 (10), critical ext 0, presence 100,
        // length 3, 7e 00 56: 0 0101 10 0 100 | 00000011 | ...
        let mut bits: Vec<u8> = "0010110010000000011".bytes().map(|c| c - b'0').collect();
        for b in [0x7eu8, 0x00, 0x56] {
            (0..8).rev().for_each(|i| bits.push((b >> i) & 1));
        }
        let mut o = vec![0u8; bits.len().div_ceil(8)];
        bits.iter().enumerate().for_each(|(i, &b)| o[i / 8] |= b << (7 - i % 8));
        let d = decode(&o).unwrap();
        assert_eq!(d.kind, "dlInformationTransfer");
        assert_eq!(d.tid, Some(2));
        assert_eq!(d.nas, Some(vec![0x7e, 0x00, 0x56]));
    }
}
