// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! 5GMM in the UE, TS 24.501 V15.7.0, as far as an initial registration
//! with 5G-AKA and a mobility registration update after a lost connection
//! go:
//! - REGISTRATION REQUEST (§8.2.6, Table 8.2.6.1.1), plain, for an
//!   initial registration with a SUCI under the null protection scheme:
//!   extended protocol discriminator 0x7e (§9.2), security header type 0
//!   (§9.3), message type 0x41 (§9.7); 5GS registration type (§9.11.3.7:
//!   initial = 1, FOR bit 4) in bits 4-1 and ngKSI (§9.11.3.32: TSC 0,
//!   value 7 "no key is available") in bits 8-5; 5GS mobile identity
//!   LV-E (§9.11.3.4, Figures 9.11.3.4.3 and .3a): SUCI (1), SUPI format
//!   IMSI (0), MCC and MNC in BCD, routing indicator "0" (digits 2-4
//!   "1111"), protection scheme 0, home network public key id 0, the
//!   MSIN in BCD; UE security capability, IEI 0x2E (§9.11.3.54): 5G-EA0
//!   and 128-5G-EA2 (0xA0), 128-5G-IA2 (0x20), the algorithms `sec::nxa2`
//!   implements. An AMF refuses a UE that offers only 5G-IA0.
//! - AUTHENTICATION REQUEST (§8.2.1): ngKSI, ABBA (LV), RAND (TV 0x21),
//!   AUTN (TLV 0x20); 5G-AKA in `sec::kdf::aka`. The answer is an
//!   AUTHENTICATION RESPONSE (§8.2.2) with RES* (TLV 0x2D), or an
//!   AUTHENTICATION FAILURE (§8.2.4) with cause #20 "MAC failure" or #26
//!   "non-5G authentication unacceptable" (§5.4.1.3.7).
//! - SECURITY MODE COMMAND (§8.2.25): selected NAS security algorithms
//!   (§9.11.3.34, ciphering in bits 8-5, integrity in bits 4-1), ngKSI,
//!   replayed UE security capabilities (LV), IMEISV request (type 1 IEI
//!   0xE, value 1 = requested, 24.008 §10.5.5.10), Additional 5G security
//!   information (TLV 0x36, RINMR bit 2). It comes with security header
//!   type 3 (integrity protected with a new 5G NAS security context); the
//!   UE checks the MAC with the new KNASint and that the replayed
//!   capabilities are the ones it sent (§5.4.2.3), else SECURITY MODE
//!   REJECT (§8.2.27) with #23 or #24.
//! - SECURITY MODE COMPLETE (§8.2.26), security header type 4 at uplink
//!   NAS COUNT 0: IMEISV (TLV-E 0x77, Figure 9.11.3.4.2) when requested,
//!   and the NAS message container (TLV-E 0x71, §9.11.3.33) holding the
//!   whole REGISTRATION REQUEST, which §8.2.26.3 b) asks for in an
//!   initial registration with no valid 5G NAS security context before.
//! - REGISTRATION ACCEPT (§8.2.7) is answered by REGISTRATION COMPLETE
//!   (§8.2.8); REGISTRATION REJECT (§8.2.9), AUTHENTICATION REJECT
//!   (§8.2.5) and 5GMM STATUS (§8.2.29) are logged with their cause.
//! - CONFIGURATION UPDATE COMMAND (§8.2.19, §5.4.4.3): when its
//!   Configuration update indication (type 1, IEI 0xD, §9.11.3.18) asks
//!   for an acknowledgement (bit 1), a CONFIGURATION UPDATE COMPLETE
//!   (§8.2.20). Its other IEs (5G-GUTI, TAI list, NSSAI, network names,
//!   time zone, ...) are not applied; a registration request (RED, bit 2)
//!   is logged and not acted on.
//! - With a `pdu_request`, the REGISTRATION COMPLETE is followed by an UL
//!   NAS TRANSPORT with the PDU SESSION ESTABLISHMENT REQUEST (`sm`,
//!   §6.4.1.2); a DL NAS TRANSPORT (§8.2.11) with N1 SM information goes to
//!   `sm` and an accepted session is kept in `session`, with its QoS rules
//!   (`qos`); a PDU SESSION MODIFICATION COMMAND changes those and is
//!   answered.
//! - REGISTRATION ACCEPT's 5G-GUTI (TLV-E 0x77, Figure 9.11.3.4.1) is
//!   kept. After a lost connection (§5.5.1.3.2 f) `Mm::recover` builds a
//!   REGISTRATION REQUEST for mobility registration updating with it and
//!   the kept context's ngKSI, integrity protected, the full message in a
//!   ciphered NAS message container (§4.4.6), with the PDU session status
//!   (IEI 0x50) and Uplink data status (0x40) of the kept session; KgNB
//!   then comes from that message's COUNT (TS 33.501 A.9). Its ACCEPT is
//!   answered per §5.5.1.3.4; a reject leaves the caller to start over.
//! - IDENTITY REQUEST (§8.2.21) for the SUCI or the IMEISV: IDENTITY
//!   RESPONSE (§8.2.22), plain when the request came plain.
//! - §4.4.4.2: before security, only the messages listed there are taken
//!   plain; everything else must be integrity protected.
//! - SECURITY PROTECTED 5GS NAS MESSAGE (§8.2.28): EPD, security header
//!   type, MAC (4), sequence number (1), the message. §4.4.3.3: the MAC
//!   covers the sequence number and the message, the message ciphered
//!   first (§4.4.4.1); 33.501 §6.4.3.1: BEARER = the NAS connection
//!   identifier, 0x01 for 3GPP access; COUNT = 0x00 | NAS overflow (16) |
//!   sequence number (8) (§4.4.3.1); DIRECTION 0 uplink, 1 downlink. The
//!   downlink overflow is the stored one, plus one when the sequence
//!   number went backwards (§4.4.3.1).
//!
//! The IMEISV is an invented test value, not a real device's.

use crate::sec::kdf::{self, AkaError};
use crate::sec::milenage::Milenage;
use crate::sec::nxa2::{nea2, nia2, DOWNLINK, UPLINK};
use crate::sm;

pub const EPD_5GMM: u8 = 0x7e;

/// Message types, Table 9.7.1.
pub const REGISTRATION_REQUEST: u8 = 0x41;
pub const REGISTRATION_ACCEPT: u8 = 0x42;
pub const REGISTRATION_COMPLETE: u8 = 0x43;
pub const REGISTRATION_REJECT: u8 = 0x44;
pub const AUTHENTICATION_REQUEST: u8 = 0x56;
pub const AUTHENTICATION_RESPONSE: u8 = 0x57;
pub const AUTHENTICATION_REJECT: u8 = 0x58;
pub const AUTHENTICATION_FAILURE: u8 = 0x59;
pub const AUTHENTICATION_RESULT: u8 = 0x5a;
pub const IDENTITY_REQUEST: u8 = 0x5b;
pub const IDENTITY_RESPONSE: u8 = 0x5c;
pub const CONFIGURATION_UPDATE_COMMAND: u8 = 0x54;
pub const CONFIGURATION_UPDATE_COMPLETE: u8 = 0x55;
pub const SECURITY_MODE_COMMAND: u8 = 0x5d;
pub const SECURITY_MODE_COMPLETE: u8 = 0x5e;
pub const SECURITY_MODE_REJECT: u8 = 0x5f;
pub const STATUS_5GMM: u8 = 0x64;
pub const DL_NAS_TRANSPORT: u8 = 0x68;

/// Security header types, §9.3.
pub const SHT_PLAIN: u8 = 0;
pub const SHT_INT: u8 = 1;
pub const SHT_INT_ENC: u8 = 2;
pub const SHT_INT_NEW: u8 = 3;
pub const SHT_INT_ENC_NEW: u8 = 4;

/// The NAS connection identifier for 3GPP access, 33.501 §6.4.3.1.
pub const BEARER_3GPP: u8 = 0x01;

/// The UE security capability octets this UE sends (EA0 + EA2, IA2).
pub const UE_SEC_CAP: [u8; 2] = [0xa0, 0x20];

/// The invented IMEISV (16 digits, TS 23.003 §6.2.2: TAC 8, SNR 6, SVN 2)
/// sent when the network asks for one. TAC 00000000 and SVN 00; the SNR is
/// the MSIN's last six digits, so every test USIM has its own (MSIN
/// ...0042 gives 0000000000004200).
pub fn imeisv_for(msin: &str) -> String {
    let d: String = msin.chars().filter(char::is_ascii_digit).collect();
    let snr = &d[d.len().saturating_sub(6)..];
    format!("00000000{snr:0>6}00")
}

fn bcd(a: u8, b: u8) -> u8 {
    (b << 4) | (a & 0x0f)
}

fn digits(s: &str) -> Result<Vec<u8>, String> {
    s.bytes().map(|c| if c.is_ascii_digit() { Ok(c - b'0') } else { Err(format!("'{s}' is not digits")) }).collect()
}

/// REGISTRATION REQUEST for IMSI `mcc` `mnc` `msin` (an even number of MSIN digits).
pub fn registration_request(mcc: &str, mnc: &str, msin: &str) -> Result<Vec<u8>, String> {
    let id = suci(mcc, mnc, msin)?;
    let mut out = vec![EPD_5GMM, SHT_PLAIN, REGISTRATION_REQUEST, 0x70 | 0x08 | 0x01];
    out.extend_from_slice(&(id.len() as u16).to_be_bytes());
    out.extend(id);
    out.extend_from_slice(&[0x2e, 0x02, UE_SEC_CAP[0], UE_SEC_CAP[1]]);
    Ok(out)
}

/// 5GS mobile identity contents for a SUCI under the null scheme (Figure
/// 9.11.3.4.3): see the module notes.
pub fn suci(mcc: &str, mnc: &str, msin: &str) -> Result<Vec<u8>, String> {
    let (c, n, m) = (digits(mcc)?, digits(mnc)?, digits(msin)?);
    if c.len() != 3 || !(2..=3).contains(&n.len()) || m.is_empty() || m.len() % 2 != 0 {
        return Err("MCC 3 digits, MNC 2 or 3, MSIN an even number of digits".into());
    }
    let mnc3 = if n.len() == 3 { n[2] } else { 0x0f };
    let mut id = vec![0x01, bcd(c[0], c[1]), bcd(c[2], mnc3), bcd(n[0], n[1]), 0xf0, 0xff, 0x00, 0x00];
    id.extend(m.chunks(2).map(|p| bcd(p[0], p[1])));
    Ok(id)
}

/// A 5G-GUTI as 5GS mobile identity contents (Figure 9.11.3.4.1): "1111",
/// type 2 in octet 4; MCC and MNC (3 octets), AMF Region ID (1), AMF Set
/// ID (10 bits) and AMF Pointer (6 bits) (2), 5G-TMSI (4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guti(pub [u8; GUTI_LEN]);

pub const GUTI_LEN: usize = 11;

impl Guti {
    pub fn parse(v: &[u8]) -> Result<Self, String> {
        let a: [u8; GUTI_LEN] = v.try_into().map_err(|_| format!("5G-GUTI of {} octets, not {GUTI_LEN}", v.len()))?;
        if a[0] & 0x07 != 2 {
            return Err(format!("mobile identity type {}, not 5G-GUTI (2)", a[0] & 0x07));
        }
        Ok(Guti(a))
    }

    /// The 5G-S-TMSI (TS 23.003 §2.11): AMF Set ID, AMF Pointer, 5G-TMSI;
    /// 48 bits.
    pub fn s_tmsi(&self) -> u64 {
        self.0[5..].iter().fold(0, |a, &b| (a << 8) | b as u64)
    }
}

/// 5GS mobile identity contents for an IMEISV (Figure 9.11.3.4.2): digit
/// 1 and type 5 with "even" (bit 4 = 0) in the first octet, the next
/// digits in BCD pairs, end mark "1111" in the last high nibble.
pub fn imeisv_identity(imeisv: &str) -> Result<Vec<u8>, String> {
    let d = digits(imeisv)?;
    if d.len() != 16 {
        return Err("an IMEISV has 16 digits".into());
    }
    let mut out = vec![(d[0] << 4) | 0x05];
    out.extend(d[1..15].chunks(2).map(|p| bcd(p[0], p[1])));
    out.push(0xf0 | d[15]);
    Ok(out)
}

fn tlv_e(iei: u8, v: &[u8]) -> Vec<u8> {
    let mut o = vec![iei];
    o.extend_from_slice(&(v.len() as u16).to_be_bytes());
    o.extend_from_slice(v);
    o
}

pub fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What the UE knows about itself.
#[derive(Clone)]
pub struct Identity {
    pub mcc: String,
    pub mnc: String,
    pub msin: String,
    pub k: [u8; 16],
    pub opc: [u8; 16],
}

impl Identity {
    pub fn supi(&self) -> String {
        format!("{}{}{}", self.mcc, self.mnc, self.msin)
    }
}

/// A 5G NAS security context.
#[derive(Clone, Debug)]
pub struct Context {
    pub ngksi: u8,
    pub kamf: [u8; 32],
    /// selected algorithms (§9.11.3.34): 0 or 2
    pub enc_alg: u8,
    pub int_alg: u8,
    pub k_enc: [u8; 16],
    pub k_int: [u8; 16],
    /// the next uplink NAS COUNT
    pub ul: u32,
    /// the last accepted downlink NAS COUNT
    pub dl: Option<u32>,
}

impl Context {
    pub fn new(ngksi: u8, kamf: [u8; 32], enc_alg: u8, int_alg: u8) -> Self {
        Context {
            ngksi,
            kamf,
            enc_alg,
            int_alg,
            k_enc: kdf::alg_key(&kamf, kdf::NAS_ENC, enc_alg),
            k_int: kdf::alg_key(&kamf, kdf::NAS_INT, int_alg),
            ul: 0,
            dl: None,
        }
    }

    /// The downlink NAS COUNT a received sequence number stands for.
    fn dl_estimate(&self, sqn: u8) -> u32 {
        match self.dl {
            None => sqn as u32,
            Some(last) => {
                let ovf = last >> 8;
                if (sqn as u32) < (last & 0xff) {
                    ((ovf + 1) << 8) | sqn as u32
                } else {
                    (ovf << 8) | sqn as u32
                }
            }
        }
    }

    fn mac(&self, count: u32, dir: u8, seq_and_msg: &[u8]) -> [u8; 4] {
        match self.int_alg {
            2 => nia2(&self.k_int, count, BEARER_3GPP, dir, seq_and_msg),
            _ => [0; 4],
        }
    }

    fn cipher(&self, count: u32, dir: u8, msg: &mut [u8]) {
        if self.enc_alg == 2 {
            nea2(&self.k_enc, count, BEARER_3GPP, dir, msg);
        }
    }

    /// Protect `plain` with security header type `sht` at the next
    /// COUNT, in direction `dir` (the tests play the network with it).
    fn protect_dir(&mut self, sht: u8, plain: &[u8], dir: u8) -> Vec<u8> {
        let count = self.ul;
        self.ul += 1;
        let mut body = vec![count as u8];
        body.extend_from_slice(plain);
        if sht == SHT_INT_ENC || sht == SHT_INT_ENC_NEW {
            self.cipher(count, dir, &mut body[1..]);
        }
        let mac = self.mac(count, dir, &body);
        let mut out = vec![EPD_5GMM, sht];
        out.extend_from_slice(&mac);
        out.extend(body);
        out
    }

    /// Protect an uplink message.
    pub fn protect(&mut self, sht: u8, plain: &[u8]) -> Vec<u8> {
        self.protect_dir(sht, plain, UPLINK)
    }

    /// Check and open a protected downlink message: the plain message.
    pub fn open(&mut self, pdu: &[u8]) -> Result<Vec<u8>, String> {
        if pdu.len() < 8 {
            return Err("protected NAS message under 8 octets".into());
        }
        let sht = pdu[1] & 0x0f;
        let count = self.dl_estimate(pdu[6]);
        let mac = self.mac(count, DOWNLINK, &pdu[6..]);
        if self.int_alg != 0 && mac != pdu[2..6] {
            return Err(format!("NAS MAC mismatch count={count} got={} want={}", hexs(&pdu[2..6]), hexs(&mac)));
        }
        if self.dl.is_some_and(|d| count <= d) {
            return Err(format!("NAS replay count={count}"));
        }
        self.dl = Some(count);
        let mut m = pdu[7..].to_vec();
        if sht == SHT_INT_ENC || sht == SHT_INT_ENC_NEW {
            self.cipher(count, DOWNLINK, &mut m);
        }
        Ok(m)
    }
}

/// The 5GMM states this UE walks through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Deregistered,
    /// REGISTRATION REQUEST sent
    Initiated,
    Authenticated,
    /// SECURITY MODE COMPLETE sent
    Secured,
    /// REGISTRATION ACCEPT received, REGISTRATION COMPLETE sent
    Registered,
    Rejected(u8),
}

/// The optional IEs after a message's mandatory part, as (IEI, value).
/// Type 1 IEs (IEI in the high half-octet, 0x80 and up) come back with
/// the half-octet IEI. `tv` lists fixed-length TV IEs with their whole
/// length; `tlv_e` the TLV-E IEIs; anything else is TLV.
pub(crate) fn optional_ies(mut b: &[u8], tv: &[(u8, usize)], tlv_e: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut out = Vec::new();
    while let Some(&iei) = b.first() {
        let short = |what: &str| format!("IE 0x{iei:02x} {what} truncated");
        if let Some(&(_, n)) = tv.iter().find(|&&(i, _)| i == iei) {
            out.push((iei, b.get(1..n).ok_or(short("TV"))?.to_vec()));
            b = &b[n..];
        } else if iei & 0x80 != 0 {
            out.push((iei >> 4, vec![iei & 0x0f]));
            b = &b[1..];
        } else if tlv_e.contains(&iei) {
            let l = u16::from_be_bytes([*b.get(1).ok_or(short("TLV-E"))?, *b.get(2).ok_or(short("TLV-E"))?]) as usize;
            out.push((iei, b.get(3..3 + l).ok_or(short("TLV-E"))?.to_vec()));
            b = &b[3 + l..];
        } else {
            let l = *b.get(1).ok_or(short("TLV"))? as usize;
            out.push((iei, b.get(2..2 + l).ok_or(short("TLV"))?.to_vec()));
            b = &b[2 + l..];
        }
    }
    Ok(out)
}

type Out = Result<Vec<Vec<u8>>, String>;

/// The UE's 5GMM entity.
pub struct Mm {
    id: Identity,
    mil: Milenage,
    /// the REGISTRATION REQUEST, kept for the SMC Complete container
    initial: Vec<u8>,
    /// ngKSI and KAMF of the last successful authentication
    auth: Option<(u8, [u8; 32])>,
    pub ctx: Option<Context>,
    pub state: State,
    /// the KgNB input (33.501 A.9): the uplink NAS COUNT of the SECURITY
    /// MODE COMPLETE, or of the mobility REGISTRATION REQUEST when no
    /// SECURITY MODE COMMAND follows it
    pub smc_ul_count: Option<u32>,
    /// the 5G-GUTI the last REGISTRATION ACCEPT assigned
    pub guti: Option<Guti>,
    /// the registration under way is a mobility registration update
    pub mobility: bool,
    /// the REGISTRATION ACCEPT, plain
    pub accept: Option<Vec<u8>>,
    /// the PDU session to ask for once registered (`sm`)
    pub pdu_request: Option<sm::Request>,
    /// the PDU session the network accepted
    pub session: Option<sm::Session>,
    pub log: Vec<String>,
}

impl Mm {
    pub fn new(id: Identity) -> Result<Self, String> {
        let initial = registration_request(&id.mcc, &id.mnc, &id.msin)?;
        let mil = Milenage::new(&id.k, &id.opc);
        Ok(Mm {
            id,
            mil,
            initial,
            auth: None,
            ctx: None,
            state: State::Deregistered,
            smc_ul_count: None,
            guti: None,
            mobility: false,
            accept: None,
            pdu_request: None,
            session: None,
            log: vec![],
        })
    }

    /// The initial NAS message (for the RRCSetupComplete).
    pub fn initial(&mut self) -> Vec<u8> {
        self.state = State::Initiated;
        self.initial.clone()
    }

    /// After a lost connection (TS 24.501 §5.5.1.3.2 f, an "RRC Connection
    /// failure" from the lower layers): when the UE holds a 5G-GUTI and a
    /// 5G NAS security context, the initial NAS message of the next
    /// connection, a REGISTRATION REQUEST for mobility registration
    /// updating (§9.11.3.7, value 2) with the GUTI, the context's ngKSI,
    /// the PDU session status of the session kept (§9.11.3.44) and its
    /// Uplink data status (§9.11.3.57), so the network sets its user plane
    /// up again. §4.4.6: the message goes integrity protected (security
    /// header type 1) with the cleartext IEs only, the whole message in a
    /// NAS message container ciphered under the same context and COUNT.
    /// None: no GUTI, no context, or rejected; the caller starts over
    /// with a fresh `Mm` and an initial registration.
    pub fn recover(&mut self) -> Option<Vec<u8>> {
        if matches!(self.state, State::Rejected(_)) {
            return None;
        }
        let guti = self.guti?;
        let ctx = self.ctx.as_mut()?;
        let mut head = vec![EPD_5GMM, SHT_PLAIN, REGISTRATION_REQUEST, (ctx.ngksi & 0x07) << 4 | 0x08 | 0x02];
        head.extend_from_slice(&(GUTI_LEN as u16).to_be_bytes());
        head.extend_from_slice(&guti.0);
        head.extend_from_slice(&[0x2e, 0x02, UE_SEC_CAP[0], UE_SEC_CAP[1]]);
        let mut full = head.clone();
        if let Some(psi) = self.session.as_ref().map(|s| s.psi).filter(|p| (1..=15).contains(p)) {
            let bits = (1u16 << psi).to_le_bytes(); // PSI(7)..PSI(0), then PSI(15)..PSI(8)
            full.extend_from_slice(&[0x40, 2, bits[0], bits[1], 0x50, 2, bits[0], bits[1]]);
        }
        let count = ctx.ul;
        let container = full.len() > head.len();
        let mut out = head;
        if container {
            let mut c = full.clone();
            ctx.cipher(count, UPLINK, &mut c);
            out.extend(tlv_e(0x71, &c));
        }
        let pdu = ctx.protect(SHT_INT, &out);
        self.smc_ul_count = Some(count);
        self.initial = full;
        self.mobility = true;
        self.state = State::Initiated;
        self.accept = None;
        self.log.push(format!(
            "nas mobility_registration ngksi={} ul_count={count} session={} container={}",
            ctx.ngksi,
            self.session.as_ref().map_or("none".into(), |s| s.psi.to_string()),
            u8::from(container)
        ));
        Some(pdu)
    }

    /// KgNB for this connection's AS security (33.501 A.9), once the
    /// SECURITY MODE COMPLETE or the protected mobility REGISTRATION
    /// REQUEST has gone.
    pub fn kgnb(&self) -> Option<[u8; 32]> {
        Some(kdf::kgnb(&self.ctx.as_ref()?.kamf, self.smc_ul_count?))
    }

    /// A downlink NAS PDU: the uplink NAS PDUs it calls for.
    pub fn on_dl(&mut self, pdu: &[u8]) -> Out {
        if pdu.len() < 3 || pdu[0] != EPD_5GMM {
            return Err(format!("not a 5GMM message: {}", hexs(&pdu[..pdu.len().min(8)])));
        }
        match pdu[1] & 0x0f {
            SHT_PLAIN => self.plain(pdu, false),
            SHT_INT_NEW => self.smc(pdu),
            SHT_INT | SHT_INT_ENC => {
                let ctx = self.ctx.as_mut().ok_or("protected NAS message with no security context")?;
                let m = ctx.open(pdu)?;
                self.plain(&m, true)
            }
            sht => Err(format!("security header type {sht} not handled")),
        }
    }

    fn send(&mut self, plain: Vec<u8>) -> Vec<u8> {
        match self.ctx.as_mut() {
            Some(c) => c.protect(SHT_INT_ENC, &plain),
            None => plain,
        }
    }

    fn plain(&mut self, m: &[u8], protected: bool) -> Out {
        if m.len() < 3 || m[0] != EPD_5GMM || m[1] & 0x0f != SHT_PLAIN {
            return Err(format!("inner NAS message not plain 5GMM: {}", hexs(&m[..m.len().min(8)])));
        }
        let t = m[2];
        let allowed_plain = matches!(
            t,
            AUTHENTICATION_REQUEST
                | AUTHENTICATION_RESULT
                | AUTHENTICATION_REJECT
                | IDENTITY_REQUEST
                | REGISTRATION_REJECT
                | STATUS_5GMM
        );
        if !protected && !allowed_plain {
            return Err(format!("plain 5GMM message type 0x{t:02x} refused (§4.4.4.2)"));
        }
        match t {
            AUTHENTICATION_REQUEST => self.auth_request(m),
            REGISTRATION_ACCEPT => self.registration_accept(m),
            IDENTITY_REQUEST => {
                // §5.4.3.3, §8.2.21: identity type in bits 3-1 (§9.11.3.3)
                let ty = *m.get(3).ok_or("IDENTITY REQUEST short")? & 0x07;
                let id = match ty {
                    1 => suci(&self.id.mcc, &self.id.mnc, &self.id.msin)?,
                    5 => imeisv_identity(&imeisv_for(&self.id.msin))?,
                    _ => {
                        self.log.push(format!("nas identity_request type={ty} not handled"));
                        return Ok(vec![]);
                    }
                };
                self.log.push(format!("nas identity_request type={ty} protected={}", u8::from(protected)));
                let mut r = vec![EPD_5GMM, SHT_PLAIN, IDENTITY_RESPONSE];
                r.extend_from_slice(&(id.len() as u16).to_be_bytes());
                r.extend(id);
                // a plain request means the network holds no context to check
                // a protected answer with
                Ok(vec![if protected { self.send(r) } else { r }])
            }
            DL_NAS_TRANSPORT => {
                let Some(p) = sm::dl_payload(m)? else {
                    self.log.push(format!("nas dl_nas_transport payload_type={} not handled", m[3] & 0x0f));
                    return Ok(vec![]);
                };
                match sm::on_dl(p)? {
                    sm::Answer::Accept(mut s, qos) => {
                        self.log.push(format!(
                            "nas pdu_session_accept psi={} ipv4={} qfi={} ssc={}",
                            s.psi,
                            s.ipv4.map_or("none".into(), |a| format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])),
                            s.qfi.map_or("none".into(), |q| q.to_string()),
                            s.ssc
                        ));
                        // a session whose rules cannot be used still works:
                        // all its packets take the default bearer
                        if let Err((cause, why)) = s.rules.apply(&qos.rules, &qos.flows) {
                            self.log.push(format!("nas qos_rules_unused cause={cause} why={}", why.replace(' ', "_")));
                        }
                        self.log.extend(s.rules.lines());
                        self.session = Some(s);
                    }
                    sm::Answer::Modify { psi, pti, qos } => {
                        let s = self.session.as_mut().filter(|s| s.psi == psi);
                        let (t, cause, why) = match s.map(|s| s.rules.apply(&qos.rules, &qos.flows)) {
                            Some(Ok(())) => (sm::PDU_SESSION_MODIFICATION_COMPLETE, None, String::new()),
                            Some(Err((c, why))) => (sm::PDU_SESSION_MODIFICATION_COMMAND_REJECT, Some(c), why),
                            None => (sm::STATUS_5GSM, Some(sm::INVALID_PSI), "no such session".into()),
                        };
                        match cause {
                            None => {
                                self.log.push(format!("nas pdu_session_modified psi={psi}"));
                                self.log.extend(self.session.iter().flat_map(|s| s.rules.lines()));
                            }
                            Some(c) => self.log.push(format!(
                                "nas pdu_session_modification_refused psi={psi} cause={c} why={}",
                                why.replace(' ', "_")
                            )),
                        }
                        return Ok(vec![self.send(sm::ul_answer(psi, pti, t, cause))]);
                    }
                    sm::Answer::Reject(c) => self.log.push(format!("nas pdu_session_reject cause={c}")),
                    sm::Answer::Other(t) => self.log.push(format!("nas 5gsm type=0x{t:02x} not handled")),
                }
                Ok(vec![])
            }
            CONFIGURATION_UPDATE_COMMAND => {
                // the indication, when present, is the first IE (Table 8.2.19.1.1)
                let ind = m.get(3).filter(|x| *x >> 4 == 0xd).map_or(0, |x| x & 0x0f);
                let (ack, red) = (ind & 1 == 1, ind & 2 == 2);
                self.log.push(format!(
                    "nas configuration_update ack={} red={} bytes={}",
                    ack as u8,
                    red as u8,
                    m.len()
                ));
                Ok(if ack { vec![self.send(vec![EPD_5GMM, SHT_PLAIN, CONFIGURATION_UPDATE_COMPLETE])] } else { vec![] })
            }
            REGISTRATION_REJECT | AUTHENTICATION_REJECT | STATUS_5GMM => {
                let cause = if t == AUTHENTICATION_REJECT { 0 } else { m.get(3).copied().unwrap_or(0) };
                if t != STATUS_5GMM {
                    self.state = State::Rejected(cause);
                }
                self.log.push(format!("nas type=0x{t:02x} cause={cause}"));
                Ok(vec![])
            }
            _ => {
                self.log.push(format!("nas type=0x{t:02x} not handled bytes={}", m.len()));
                Ok(vec![])
            }
        }
    }

    /// REGISTRATION ACCEPT (§8.2.7): the 5GS registration result (LV),
    /// then the optional IEs of Table 8.2.7.1.1. A 5G-GUTI (0x77) is kept.
    /// After a mobility registration (§5.5.1.3.4) the PDU session status
    /// (0x50) says whether the kept session lives on, and a REGISTRATION
    /// COMPLETE goes only when a new 5G-GUTI came; after an initial
    /// registration it always goes. A PDU session is asked for when none
    /// is kept.
    fn registration_accept(&mut self, m: &[u8]) -> Out {
        let lr = *m.get(3).ok_or("REGISTRATION ACCEPT short")? as usize;
        let rest = m.get(4 + lr..).ok_or("5GS registration result truncated")?;
        let ies = optional_ies(rest, &[], &[0x77, 0x72, 0x79, 0x7a, 0x73, 0x78, 0x76])?;
        let get = |i: u8| ies.iter().find(|(x, _)| *x == i).map(|(_, v)| v.as_slice());
        let new_guti = match get(0x77).map(Guti::parse) {
            Some(Ok(g)) => {
                self.guti = Some(g);
                true
            }
            Some(Err(e)) => return Err(format!("REGISTRATION ACCEPT: {e}")),
            None => false,
        };
        let psi_bit = |v: &[u8], psi: u8| v.get(psi as usize / 8).is_some_and(|o| o >> (psi % 8) & 1 == 1);
        if let (Some(st), Some(psi)) = (get(0x50), self.session.as_ref().map(|s| s.psi)) {
            if !psi_bit(st, psi) {
                self.log.push(format!("nas pdu_session_status psi={psi} inactive_in_network"));
                self.session = None;
            }
        }
        let reactivation = get(0x26).zip(self.session.as_ref()).map(|(r, s)| !psi_bit(r, s.psi));
        self.accept = Some(m.to_vec());
        self.state = State::Registered;
        self.log.push(format!(
            "nas registration_accept bytes={} mobility={} guti={} session_kept={} up_reactivated={}",
            m.len(),
            u8::from(self.mobility),
            u8::from(new_guti),
            u8::from(self.session.is_some()),
            reactivation.map_or("none", |ok| if ok { "1" } else { "0" })
        ));
        let mut out = vec![];
        if !self.mobility || new_guti {
            out.push(self.send(vec![EPD_5GMM, SHT_PLAIN, REGISTRATION_COMPLETE]));
        }
        if self.session.is_none() {
            if let Some(r) = self.pdu_request.clone() {
                self.log.push(format!("nas pdu_session_request psi={} dnn={} sst={}", r.psi, r.dnn, r.sst));
                out.push(self.send(sm::ul_nas_transport(&r)));
            }
        }
        Ok(out)
    }

    fn auth_request(&mut self, m: &[u8]) -> Out {
        let ngksi = *m.get(3).ok_or("AUTHENTICATION REQUEST short")? & 0x07;
        let la = *m.get(4).ok_or("no ABBA")? as usize;
        let abba = m.get(5..5 + la).ok_or("ABBA truncated")?.to_vec();
        let ies = optional_ies(&m[5 + la..], &[(0x21, 17)], &[0x78])?;
        let get = |i: u8| ies.iter().find(|(x, _)| *x == i).map(|(_, v)| v.clone());
        let rand: [u8; 16] = get(0x21).ok_or("no RAND (EAP not handled)")?.try_into().map_err(|_| "RAND length")?;
        let autn: [u8; 16] = get(0x20).ok_or("no AUTN")?.try_into().map_err(|_| "AUTN length")?;
        let snn = kdf::snn(&self.id.mcc, &self.id.mnc);
        match kdf::aka(&self.mil, &rand, &autn, &snn, &self.id.supi(), &abba) {
            Ok(r) => {
                self.auth = Some((ngksi, r.kamf));
                self.state = State::Authenticated;
                self.log.push(format!("nas auth_request ngksi={ngksi} abba={} result=ok", hexs(&abba)));
                let mut o = vec![EPD_5GMM, SHT_PLAIN, AUTHENTICATION_RESPONSE, 0x2d, 16];
                o.extend_from_slice(&r.res_star);
                Ok(vec![o])
            }
            Err(e) => {
                let cause = if e == AkaError::Mac { 20 } else { 26 };
                self.log.push(format!("nas auth_request ngksi={ngksi} result={e:?} cause={cause}"));
                Ok(vec![vec![EPD_5GMM, SHT_PLAIN, AUTHENTICATION_FAILURE, cause]])
            }
        }
    }

    fn smc_reject(&mut self, cause: u8, why: String) -> Out {
        self.log.push(format!("nas smc reject cause={cause} {why}"));
        Ok(vec![vec![EPD_5GMM, SHT_PLAIN, SECURITY_MODE_REJECT, cause]])
    }

    /// SECURITY MODE COMMAND under security header type 3.
    fn smc(&mut self, pdu: &[u8]) -> Out {
        let m = pdu.get(7..).ok_or("SMC short")?;
        if m.len() < 6 || m[0] != EPD_5GMM || m[2] != SECURITY_MODE_COMMAND {
            return Err(format!("security header type 3 around a non-SMC: {}", hexs(&m[..m.len().min(8)])));
        }
        let (enc, int) = (m[3] >> 4, m[3] & 0x0f);
        let ngksi = m[4] & 0x07;
        let lc = m[5] as usize;
        let caps = m.get(6..6 + lc).ok_or("replayed capabilities truncated")?.to_vec();
        let ies = optional_ies(&m[6 + lc..], &[(0x57, 2)], &[0x78])?;
        let imeisv = ies.iter().any(|(i, v)| *i == 0xe && v[0] & 0x07 == 1);
        let rinmr = ies.iter().any(|(i, v)| *i == 0x36 && v.first().is_some_and(|x| x & 0x02 != 0));
        let (ak, kamf) = self.auth.ok_or("SMC before authentication")?;
        // #23 "UE security capabilities mismatch", #24 "security mode rejected, unspecified"
        if caps.get(..2) != Some(&UE_SEC_CAP[..]) {
            return self.smc_reject(23, format!("replayed_caps={}", hexs(&caps)));
        }
        if !matches!(enc, 0 | 2) || int != 2 || ngksi != ak {
            return self.smc_reject(24, format!("enc={enc} int={int} ngksi={ngksi} auth_ngksi={ak}"));
        }
        let mut ctx = Context::new(ngksi, kamf, enc, int);
        let mac = ctx.mac(pdu[6] as u32, DOWNLINK, &pdu[6..]);
        if mac != pdu[2..6] {
            let why = format!("mac got={} want={}", hexs(&pdu[2..6]), hexs(&mac));
            return self.smc_reject(24, why);
        }
        ctx.dl = Some(pdu[6] as u32);
        let mut c = vec![EPD_5GMM, SHT_PLAIN, SECURITY_MODE_COMPLETE];
        if imeisv {
            c.extend(tlv_e(0x77, &imeisv_identity(&imeisv_for(&self.id.msin))?));
        }
        // §5.4.2.3: the whole REGISTRATION REQUEST when the initial one went
        // plain, or when the AMF asks for it (RINMR)
        if !self.mobility || rinmr {
            c.extend(tlv_e(0x71, &self.initial));
        }
        self.smc_ul_count = Some(ctx.ul);
        let out = ctx.protect(SHT_INT_ENC_NEW, &c);
        self.ctx = Some(ctx);
        self.state = State::Secured;
        self.log.push(format!(
            "nas smc enc=EA{enc} int=IA{int} ngksi={ngksi} imeisv_req={} rinmr={} result=ok",
            u8::from(imeisv),
            u8::from(rinmr)
        ));
        Ok(vec![out])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sec::aes::h16;
    use crate::sec::milenage::opc;

    #[test]
    fn suci_null_scheme_layout() {
        // invented test identity in the test PLMN 001/01
        let r = registration_request("001", "01", "0000000042").unwrap();
        assert_eq!(&r[..4], &[0x7e, 0x00, 0x41, 0x79]);
        assert_eq!(u16::from_be_bytes([r[4], r[5]]) as usize, 8 + 5);
        assert_eq!(&r[6..14], &[0x01, 0x00, 0xf1, 0x10, 0xf0, 0xff, 0x00, 0x00]);
        assert_eq!(&r[14..19], &[0x00, 0x00, 0x00, 0x00, 0x24]);
        assert_eq!(&r[19..], &[0x2e, 0x02, 0xa0, 0x20]);
        assert!(registration_request("001", "01", "123").is_err());
        // three-digit MNC fills octet 6's high nibble
        assert_eq!(registration_request("310", "260", "12").unwrap()[7..10], [0x13, 0x00, 0x62]);
    }

    #[test]
    fn imeisv_layout() {
        let v = imeisv_identity("1234567890123456").unwrap();
        assert_eq!(v, vec![0x15, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xf6]);
        assert_eq!(tlv_e(0x77, &v).len(), 12, "the 12 octets of Table 8.2.26.1.1");
        assert!(imeisv_identity("123").is_err());
    }

    #[test]
    fn imeisv_per_msin() {
        assert_eq!(imeisv_for("0000000042"), "0000000000004200");
        assert_eq!(imeisv_for("0000000043"), "0000000000004300");
        assert_eq!(imeisv_for("123"), "0000000000012300");
        assert_eq!(imeisv_for("98765432109"), "0000000043210900");
    }

    fn id() -> Identity {
        let k = h16("000102030405060708090a0b0c0d0e0f");
        Identity {
            mcc: "001".into(),
            mnc: "01".into(),
            msin: "0000000042".into(),
            k,
            opc: opc(&k, &h16("f0e0d0c0b0a090807060504030201000")),
        }
    }

    /// The network side of 5G-AKA, built from the same functions; `flip`
    /// spoils the AUTN MAC.
    fn auth_request(flip: u8) -> (Vec<u8>, [u8; 32]) {
        let i = id();
        let m = Milenage::new(&i.k, &i.opc);
        let rand = [0x55; 16];
        let (sqn, amf) = ([0, 0, 0, 0, 0, 0x21], [0x80, 0]);
        let v = m.f2345(&rand);
        let mut autn = [0u8; 16];
        (0..6).for_each(|j| autn[j] = sqn[j] ^ v.ak[j]);
        autn[6..8].copy_from_slice(&amf);
        autn[8..].copy_from_slice(&m.f1(&rand, &sqn, &amf).0);
        let kamf = kdf::aka(&m, &rand, &autn, &kdf::snn("001", "01"), &i.supi(), &[0, 0]).unwrap().kamf;
        autn[15] ^= flip;
        // ngKSI 1, ABBA 0x0000, RAND, AUTN
        let mut p = vec![0x7e, 0, 0x56, 0x01, 0x02, 0, 0, 0x21];
        p.extend_from_slice(&rand);
        p.extend_from_slice(&[0x20, 16]);
        p.extend_from_slice(&autn);
        (p, kamf)
    }

    /// An AMF's SMC: IA2, EA`enc`, the given replayed caps, IMEISV
    /// request, Additional 5G security information with RINMR.
    fn smc(kamf: &[u8; 32], enc: u8, caps: [u8; 2]) -> Vec<u8> {
        let mut net = Context::new(1, *kamf, enc, 2);
        let m = [0x7e, 0, 0x5d, (enc << 4) | 2, 0x01, 2, caps[0], caps[1], 0xe1, 0x36, 1, 0x02];
        // type 3 is integrity only: the network's protect at DL COUNT 0
        net.protect_dir(SHT_INT_NEW, &m, DOWNLINK)
    }

    #[test]
    fn registration_auth_smc_accept() {
        let (req, kamf) = auth_request(0);
        for enc in [0u8, 2] {
            let mut ue = Mm::new(id()).unwrap();
            let reg = ue.initial();
            let r = ue.on_dl(&req).unwrap();
            assert_eq!(&r[0][..5], &[0x7e, 0, 0x57, 0x2d, 0x10]);
            assert_eq!(ue.state, State::Authenticated);

            let out = ue.on_dl(&smc(&kamf, enc, UE_SEC_CAP)).unwrap();
            let c = &out[0];
            assert_eq!((c[0], c[1], c[6]), (0x7e, SHT_INT_ENC_NEW, 0), "header type 4, NAS COUNT 0");
            assert_eq!(ue.state, State::Secured);
            assert_eq!(ue.smc_ul_count, Some(0));
            // the AMF checks the uplink MAC and deciphers
            let net = Context::new(1, kamf, enc, 2);
            assert_eq!(net.mac(0, UPLINK, &c[6..]), c[2..6]);
            let mut inner = c[7..].to_vec();
            net.cipher(0, UPLINK, &mut inner);
            assert_eq!(&inner[..3], &[0x7e, 0, 0x5e]);
            let ies = optional_ies(&inner[3..], &[], &[0x77, 0x71]).unwrap();
            assert_eq!((ies[0].0, ies[0].1.len()), (0x77, 9));
            assert_eq!((ies[1].0, &ies[1].1), (0x71, &reg));
            assert_eq!(ue.kgnb(), Some(kdf::kgnb(&kamf, 0)));

            // a protected REGISTRATION ACCEPT (5GS registration result LV) at DL COUNT 1
            let mut down = Context::new(1, kamf, enc, 2);
            down.ul = 1;
            let acc = down.protect_dir(SHT_INT_ENC, &[0x7e, 0, 0x42, 0x01, 0x01], DOWNLINK);
            let out = ue.on_dl(&acc).unwrap();
            assert_eq!(ue.state, State::Registered);
            assert_eq!((out[0][1], out[0][6]), (SHT_INT_ENC, 1), "REGISTRATION COMPLETE at UL COUNT 1");
            let mut rc = out[0][7..].to_vec();
            net.cipher(1, UPLINK, &mut rc);
            assert_eq!(rc, vec![0x7e, 0, 0x43]);
            // the same COUNT again is a replay
            assert!(ue.on_dl(&acc).unwrap_err().contains("replay"));
            // CONFIGURATION UPDATE COMMAND asking for an ack (indication 0xD1),
            // then a network name TLV: CONFIGURATION UPDATE COMPLETE at UL COUNT 2
            let cu = down.protect_dir(SHT_INT_ENC, &[0x7e, 0, 0x54, 0xd1, 0x43, 2, 0x81, 0x41], DOWNLINK);
            let out = ue.on_dl(&cu).unwrap();
            let mut cc = out[0][7..].to_vec();
            net.cipher(2, UPLINK, &mut cc);
            assert_eq!((out[0][6], cc), (2, vec![0x7e, 0, 0x55]));
            // without the indication: nothing to send
            let cu = down.protect_dir(SHT_INT_ENC, &[0x7e, 0, 0x54, 0x43, 2, 0x81, 0x41], DOWNLINK);
            assert!(ue.on_dl(&cu).unwrap().is_empty());
            // with a PDU session to ask for: REGISTRATION COMPLETE, then the UL NAS TRANSPORT
            let mut ue2 = Mm::new(id()).unwrap();
            ue2.pdu_request = Some(sm::Request { psi: 1, pti: 1, dnn: "internet".into(), sst: 1 });
            ue2.ctx = Some(Context::new(1, kamf, enc, 2));
            let mut d2 = Context::new(1, kamf, enc, 2);
            let out = ue2.on_dl(&d2.protect_dir(SHT_INT_ENC, &[0x7e, 0, 0x42, 0x01, 0x01], DOWNLINK)).unwrap();
            assert_eq!(out.len(), 2);
            let mut t = out[1][7..].to_vec();
            net.cipher(1, UPLINK, &mut t);
            assert_eq!(t, sm::ul_nas_transport(ue2.pdu_request.as_ref().unwrap()));
            // the accept in a DL NAS TRANSPORT: rule QFI 1, PDU address 10.45.1.9
            let sa = [0x2e, 1, 1, 0xc2, 0x11, 0, 9, 1, 0, 6, 0x31, 0x31, 1, 1, 0xff, 1, 1, 0, 0x29, 5, 1, 10, 45, 1, 9];
            let mut dl = vec![0x7e, 0, 0x68, 0x01, 0, sa.len() as u8];
            dl.extend_from_slice(&sa);
            assert!(ue2.on_dl(&d2.protect_dir(SHT_INT_ENC, &dl, DOWNLINK)).unwrap().is_empty());
            assert_eq!(ue2.session.as_ref().map(|s| (s.ipv4, s.qfi)), Some((Some([10, 45, 1, 9]), Some(1))));
            assert_eq!(ue2.session.as_ref().unwrap().rules.classify(&crate::qos::tests::packet(17, 1, 2)), Some(1));
            // a command adds a rule: COMPLETE; the same one with a reserved
            // operation: REJECT, the rules stay; another session: STATUS
            let good = crate::qos::tests::udp_rule();
            let mut reserved = good.clone();
            reserved[3] |= 0xe0;
            for (n, (psi, rules, want)) in
                [(1, &good, &[0xcc][..]), (1, &reserved, &[0xcd, 84]), (2, &good, &[0xd6, 43])].into_iter().enumerate()
            {
                let mut dl = vec![0x7e, 0, 0x68, 0x01, 0, 7 + rules.len() as u8, 0x2e, psi, 0, 0xcb];
                dl.extend([0x7a, 0, rules.len() as u8]);
                dl.extend(rules);
                let out = ue2.on_dl(&d2.protect_dir(SHT_INT_ENC, &dl, DOWNLINK)).unwrap();
                assert_eq!(out.len(), 1);
                let mut t = out[0][7..].to_vec();
                net.cipher(2 + n as u32, UPLINK, &mut t);
                assert_eq!(t, sm::ul_answer(psi, 0, want[0], want.get(1).copied()));
                let rules = &ue2.session.as_ref().unwrap().rules;
                assert_eq!(rules.classify(&crate::qos::tests::packet(17, 4000, 7000)), Some(2));
            }
            // a flipped MAC bit is refused
            let mut bad = down.protect_dir(SHT_INT_ENC, &[0x7e, 0, 0x68], DOWNLINK);
            bad[3] ^= 0x10;
            assert!(ue.on_dl(&bad).unwrap_err().contains("MAC mismatch"));
        }
    }

    #[test]
    fn failures() {
        let mut mm = Mm::new(id()).unwrap();
        mm.initial();
        // a bad AUTN MAC: AUTHENTICATION FAILURE cause #20
        let (bad, _) = auth_request(1);
        assert_eq!(mm.on_dl(&bad).unwrap()[0], vec![0x7e, 0, 0x59, 20]);
        let (req, kamf) = auth_request(0);
        mm.on_dl(&req).unwrap();
        // the replayed capabilities differ: SECURITY MODE REJECT #23
        assert_eq!(mm.on_dl(&smc(&kamf, 0, [0x80, 0x80])).unwrap()[0], vec![0x7e, 0, 0x5f, 23]);
        // a flipped MAC bit: #24
        let mut s = smc(&kamf, 0, UE_SEC_CAP);
        s[2] ^= 1;
        assert_eq!(mm.on_dl(&s).unwrap()[0], vec![0x7e, 0, 0x5f, 24]);
        assert!(mm.ctx.is_none());
        // a plain REGISTRATION ACCEPT before security is refused
        assert!(mm.on_dl(&[0x7e, 0, 0x42, 1, 1]).is_err());
        // REGISTRATION REJECT is taken plain
        mm.on_dl(&[0x7e, 0, 0x44, 0x17]).unwrap();
        assert_eq!(mm.state, State::Rejected(0x17));
    }

    /// An invented 5G-GUTI in PLMN 001/01: region 2, set 5, pointer 1,
    /// 5G-TMSI 0xdeadbeef.
    const GUTI: [u8; GUTI_LEN] = [0xf2, 0x00, 0xf1, 0x10, 0x02, 0x01, 0x41, 0xde, 0xad, 0xbe, 0xef];

    fn accept(guti: Option<&[u8; GUTI_LEN]>, status: Option<[u8; 2]>) -> Vec<u8> {
        let mut a = vec![0x7e, 0, 0x42, 0x01, 0x01];
        if let Some(g) = guti {
            a.extend(tlv_e(0x77, g));
        }
        if let Some(st) = status {
            a.extend_from_slice(&[0x50, 2, st[0], st[1]]);
        }
        a
    }

    #[test]
    fn mobility_registration_keeps_context_and_session() {
        let kamf = [0x3c; 32];
        let mut ue = Mm::new(id()).unwrap();
        ue.pdu_request = Some(sm::Request { psi: 1, pti: 1, dnn: "internet".into(), sst: 1 });
        // no GUTI and no context yet: nothing to recover with
        assert!(ue.recover().is_none());
        ue.ctx = Some(Context::new(1, kamf, 2, 2));
        ue.ctx.as_mut().unwrap().ul = 3;
        let mut down = Context::new(1, kamf, 2, 2);
        // the initial registration's accept assigns the GUTI
        let out = ue.on_dl(&down.protect_dir(SHT_INT_ENC, &accept(Some(&GUTI), None), DOWNLINK)).unwrap();
        assert_eq!(out.len(), 2, "REGISTRATION COMPLETE, then the PDU session request");
        assert_eq!(ue.guti, Some(Guti(GUTI)));
        assert_eq!(ue.guti.unwrap().s_tmsi(), 0x0141_dead_beef);
        ue.session =
            Some(sm::Session { psi: 1, ipv4: Some([10, 45, 1, 9]), qfi: Some(1), ssc: 1, ..Default::default() });

        // the link is lost: the next connection's initial NAS message
        let pdu = ue.recover().unwrap();
        assert_eq!(ue.state, State::Initiated);
        assert_eq!((pdu[0], pdu[1], pdu[6]), (0x7e, SHT_INT, 5), "integrity only, at the next UL COUNT");
        let net = Context::new(1, kamf, 2, 2);
        assert_eq!(net.mac(5, UPLINK, &pdu[6..]), pdu[2..6]);
        let m = &pdu[7..];
        assert_eq!(&m[..4], &[0x7e, 0, 0x41, 0x1a], "ngKSI 1, FOR, mobility registration updating");
        assert_eq!(&m[4..6], &[0, 11]);
        assert_eq!(&m[6..17], &GUTI);
        assert_eq!(&m[17..21], &[0x2e, 2, 0xa0, 0x20]);
        // §4.4.6: the rest only in the ciphered container, the whole message there
        let ies = optional_ies(&m[21..], &[], &[0x71]).unwrap();
        assert_eq!(ies.len(), 1);
        let mut full = ies[0].1.clone();
        net.cipher(5, UPLINK, &mut full);
        assert_eq!(&full[..21], &m[..21]);
        assert_eq!(&full[21..], &[0x40, 2, 0x02, 0, 0x50, 2, 0x02, 0], "PSI 1 in uplink data and session status");
        // no SMC follows: KgNB from the request's COUNT (33.501 A.9)
        assert_eq!(ue.kgnb(), Some(kdf::kgnb(&kamf, 5)));

        // accepted, session active, no new GUTI: nothing to send
        let out = ue.on_dl(&down.protect_dir(SHT_INT_ENC, &accept(None, Some([0x02, 0])), DOWNLINK)).unwrap();
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(ue.state, State::Registered);
        assert!(ue.session.is_some());

        // lost again; this time a new GUTI and the session gone in the network
        ue.recover().unwrap();
        let mut g2 = GUTI;
        g2[10] = 0xf0;
        let out = ue.on_dl(&down.protect_dir(SHT_INT_ENC, &accept(Some(&g2), Some([0, 0])), DOWNLINK)).unwrap();
        assert_eq!(out.len(), 2, "REGISTRATION COMPLETE, then a new PDU session request");
        let mut t = out[1][7..].to_vec();
        net.cipher(out[1][6] as u32, UPLINK, &mut t);
        assert_eq!(t, sm::ul_nas_transport(ue.pdu_request.as_ref().unwrap()));
        assert_eq!((ue.guti, ue.session.is_none()), (Some(Guti(g2)), true));

        // the network cannot use the GUTI: a plain IDENTITY REQUEST for the SUCI
        // gets a plain answer
        let r = ue.on_dl(&[0x7e, 0, 0x5b, 0x01]).unwrap();
        let mut want = vec![0x7e, 0, 0x5c, 0, 13];
        want.extend(suci("001", "01", "0000000042").unwrap());
        assert_eq!(r, vec![want]);

        // rejected (#10 implicitly de-registered): start over
        ue.recover().unwrap();
        ue.on_dl(&[0x7e, 0, 0x44, 10]).unwrap();
        assert!(ue.recover().is_none());

        // a GUTI of the wrong identity type is refused
        assert!(Guti::parse(&[0xf1; GUTI_LEN]).is_err());
        assert!(Guti::parse(&GUTI[..10]).is_err());
    }

    #[test]
    fn dl_count_estimate_wraps() {
        let mut c = Context::new(0, [0; 32], 0, 2);
        c.dl = Some(0x01fe);
        assert_eq!(c.dl_estimate(0xff), 0x01ff);
        assert_eq!(c.dl_estimate(0x00), 0x0200);
    }
}
