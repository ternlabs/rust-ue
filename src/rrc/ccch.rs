// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! DL-CCCH-Message (TS 38.331 clause 6.2.1) through the generic PER
//! decoder, and the CellGroupConfig an RRCSetup carries in its
//! masterCellGroup OCTET STRING (clause 6.2.2, RRCSetup-IEs).

use crate::asn1::per::{self, Val};

const SETUP: &str = "message.c1.rrcSetup";

/// A decoded DL-CCCH message, and for an RRCSetup its transaction id and
/// the decoded masterCellGroup.
pub struct DlCcch {
    pub msg: Val,
    /// the c1 alternative's name, e.g. "rrcSetup"
    pub kind: String,
    pub setup: Option<(i64, Val)>,
}

pub fn decode(sdu: &[u8]) -> Result<DlCcch, String> {
    let schema = super::sib1::schema();
    let msg = per::decode(schema, "DL-CCCH-Message", sdu)?;
    let kind = match msg.get("message") {
        Some(Val::Choice(c1, x)) if c1 == "c1" => match &**x {
            Val::Choice(k, _) => k.clone(),
            _ => return Err("c1 is not a CHOICE".into()),
        },
        Some(Val::Choice(k, _)) => k.clone(),
        _ => return Err("no message".into()),
    };
    let setup = match msg.get(SETUP) {
        None => None,
        Some(s) => {
            let tid = s.get("rrc-TransactionIdentifier").and_then(Val::int).ok_or("RRCSetup has no transaction id")?;
            let mcg = match s.get("criticalExtensions.rrcSetup.masterCellGroup") {
                Some(Val::Octets(o)) => o.clone(),
                _ => return Err("RRCSetup has no masterCellGroup".into()),
            };
            Some((tid, per::decode(schema, "CellGroupConfig", &mcg)?))
        }
    };
    Ok(DlCcch { msg, kind, setup })
}

#[cfg(test)]
mod tests {
    #[test]
    fn module_has_the_types_and_bad_input_errors() {
        let s = super::super::sib1::schema();
        assert!(s.get("DL-CCCH-Message").is_some());
        assert!(s.get("CellGroupConfig").is_some());
        assert!(super::decode(&[]).is_err());
    }
}
