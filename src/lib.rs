// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! rust-ue: a 5G NR SA UE written from the 3GPP specifications.
//!
//! The base is the sample transport: receive the downlink from the sample
//! broker over the ZMQ RF wire protocol, answer its uplink requests with
//! zeros, capture to a file with a manifest, and replay a capture.
//!
//! On top: the SS/PBCH block receiver (`phy`) and the MIB (`rrc`); PDCCH,
//! PDSCH and LDPC (`phy`); SIB1 through a PER decoder (`asn1`).

#![deny(unsafe_code)]

pub mod asn1;
pub mod attach;
pub mod capture;
pub mod cli;
#[cfg(test)]
mod closed_loop;
pub mod front;
pub mod ip;
pub mod iq;
pub mod mac;
pub mod nas;
pub mod pdcp;
pub mod phy;
pub mod qos;
pub mod ra;
pub mod rand;
pub mod replay;
pub mod rf;
pub mod rlc;
pub mod rlm;
pub mod rrc;
pub mod sec;
pub mod session;
pub mod signal;
pub mod sm;
pub mod tun;
pub mod zmq;
