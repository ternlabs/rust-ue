// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
// rue-bler: offline block error rate of the UE's DL receivers on an AWGN
// channel, against the finite-length bound. No network, no broker.
//
// Per case and Es/N0 (per data RE), two receivers see the same kind of
// signal:
//   genie  the coded bits as QPSK plus noise, LLRs straight from the
//          symbols (channel known): the decoder alone
//   full   the resource grid (DM-RS included) through OFDM modulation,
//          noise on the samples, then the live receive path (FFT, DM-RS
//          channel estimate, equaliser, LLRs, descrambling, decoder)
// The gap between them is the receiver front end; the gap between genie
// and the bound is the decoder. The genie is QPSK only: above QPSK only
// the full receiver runs (genie=na). dec_us is the full receiver's mean
// DL-SCH decode time per TB (HARQ-less, max 25 iterations; PDCCH: the
// CORESET load and candidate decode): what the
// decoder costs at that SNR.
//
//   rue-bler [case=pdsch|pdcch|all] [mcs=0,5,9] [al=2,4] [n_rb=52]
//            [snr=-8:8:1] [trials=500] [seed=1] [max_iter=25] [delay=0] [gate=0]
//
// Prints one `bler` line per point and one `bound` line per case.

use std::f64::consts::PI;

use rue::phy::cplx::C32;
use rue::phy::dci;
use rue::phy::ofdm::{modulate_slot, Demod, SYMBOLS_PER_SLOT};
use rue::phy::pdcch::{self, Coreset, CoresetGrid};
use rue::phy::pdsch::{self, Alloc, Dlsch};

/// xorshift64* (Vigna 2016) and Box-Muller: reproducible, std only.
struct Rng(u64);

impl Rng {
    fn u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn unit(&mut self) -> f64 {
        ((self.u64() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
    fn bits(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.u64() >> 63) as u8).collect()
    }
    /// Complex Gaussian of total variance `var` (var/2 per component).
    fn cn(&mut self, var: f64) -> C32 {
        let r = (-2.0 * self.unit().ln()).sqrt() * (var / 2.0).sqrt();
        let t = 2.0 * PI * self.unit();
        C32::new((r * t.cos()) as f32, (r * t.sin()) as f32)
    }
}

/// QPSK bits (38.211 §5.1.3) through AWGN, LLRs of the known-channel
/// receiver (positive = 0), scaled to mean magnitude 1 like `receive`.
fn genie_llr(rng: &mut Rng, bits: &[u8], var: f64) -> Vec<f32> {
    let a = std::f32::consts::FRAC_1_SQRT_2;
    let mut llr: Vec<f32> = bits
        .chunks(2)
        .flat_map(|b| {
            let n = rng.cn(var);
            [a * (1.0 - 2.0 * b[0] as f32) + n.re, a * (1.0 - 2.0 * b[1] as f32) + n.im]
        })
        .collect();
    let mean = llr.iter().map(|v| v.abs()).sum::<f32>() / llr.len() as f32;
    llr.iter_mut().for_each(|v| *v /= mean);
    llr
}

fn add_noise(rng: &mut Rng, x: &mut [C32], var: f64) {
    x.iter_mut().for_each(|v| *v += rng.cn(var));
}

/// Capacity and dispersion (bits) of BPSK on real AWGN at SNR `g` (linear,
/// per real dimension): i(y) = 1 - log2(1 + e^(-2y/s^2)), y ~ N(1, s^2).
/// QPSK at Es/N0 = g is two such channels per symbol.
fn bi_awgn(g: f64) -> (f64, f64) {
    let s = (1.0 / g).sqrt();
    let (mut m1, mut m2, mut w) = (0f64, 0f64, 0f64);
    let dt = 0.002;
    let mut t: f64 = -10.0;
    while t <= 10.0 {
        let p = (-t * t / 2.0).exp();
        let z = 2.0 * (1.0 + s * t) / (s * s);
        // log2(1 + e^-z), stable both ways
        let l = if z > 0.0 { (-z).exp().ln_1p() } else { -z + z.exp().ln_1p() } / std::f64::consts::LN_2;
        let i = 1.0 - l;
        m1 += p * i;
        m2 += p * i * i;
        w += p;
        t += dt;
    }
    let c = m1 / w;
    (c, m2 / w - c * c)
}

/// Es/N0 (dB) at which the normal approximation (Polyanskiy, Poor, Verdu,
/// IEEE Trans. IT 2010, eq. 296 with the log n / 2 term) allows k
/// information bits in n binary channel uses at block error `eps`;
/// eps = 0 gives the n -> infinity (capacity) threshold.
fn bound_db(n: usize, k: usize, eps: f64) -> f64 {
    // Q^-1 for the two error rates reported
    let q = if eps == 0.0 {
        0.0
    } else if (eps - 0.1).abs() < 1e-9 {
        1.281_551_6
    } else {
        2.326_347_9
    };
    let nf = n as f64;
    let f = |db: f64| {
        let (c, v) = bi_awgn(10f64.powf(db / 10.0));
        let log_n = if eps == 0.0 { 0.0 } else { 0.5 * nf.log2() };
        nf * c - (nf * v).sqrt() * q + log_n - k as f64
    };
    let (mut lo, mut hi) = (-25.0, 25.0);
    for _ in 0..60 {
        let m = (lo + hi) / 2.0;
        if f(m) > 0.0 {
            hi = m
        } else {
            lo = m
        }
    }
    (lo + hi) / 2.0
}

fn median(mut v: Vec<f32>) -> f32 {
    if v.is_empty() {
        return f32::NAN;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

struct Opts {
    case: String,
    mcs: Vec<u8>,
    al: Vec<usize>,
    n_rb: usize,
    snr: Vec<f64>,
    trials: usize,
    seed: u64,
    max_iter: usize,
    /// PDCCH case: the received slot arrives this many samples late, a
    /// timing offset inside the cyclic prefix
    delay: usize,
    /// PDCCH case: also run the live search with no list-decode gate, on
    /// the sent candidate, the candidate beside it and an empty CORESET,
    /// and print the DM-RS correlations and the BLER at each gate
    gate: bool,
}

fn parse() -> Result<Opts, String> {
    let mut o = Opts {
        case: "all".into(),
        mcs: vec![0, 5, 9],
        al: vec![2, 4],
        n_rb: 52,
        snr: vec![],
        trials: 500,
        seed: 1,
        max_iter: rue::phy::pdsch::MAX_ITER,
        delay: 0,
        gate: false,
    };
    let mut snr = "-8:8:1".to_string();
    for a in std::env::args().skip(1) {
        let (k, v) = a.split_once('=').ok_or(format!("expected key=value: {a}"))?;
        match k {
            "case" => o.case = v.into(),
            "mcs" => {
                o.mcs = v.split(',').map(|x| x.parse().map_err(|_| format!("mcs: {x}"))).collect::<Result<_, _>>()?
            }
            "al" => o.al = v.split(',').map(|x| x.parse().map_err(|_| format!("al: {x}"))).collect::<Result<_, _>>()?,
            "n_rb" => o.n_rb = v.parse().map_err(|_| "n_rb")?,
            "snr" => snr = v.into(),
            "trials" => o.trials = v.parse().map_err(|_| "trials")?,
            "seed" => o.seed = v.parse().map_err(|_| "seed")?,
            "max_iter" => o.max_iter = v.parse().ok().filter(|n| (1..=100).contains(n)).ok_or("max_iter: 1..=100")?,
            "delay" => o.delay = v.parse().map_err(|_| "delay")?,
            "gate" => o.gate = v == "1",
            _ => return Err(format!("unknown key {k}")),
        }
    }
    let p: Vec<f64> = snr.split(':').map(|x| x.parse().map_err(|_| format!("snr: {x}"))).collect::<Result<_, _>>()?;
    let [a, b, s] = p[..] else { return Err("snr=from:to:step".into()) };
    let mut x = a;
    while x <= b + 1e-9 {
        o.snr.push(x);
        x += s;
    }
    Ok(o)
}

/// The live C-RNTI PDSCH shape of the test cell (as rue-sniff sees it): TDRA
/// row S = 1, L = 13, DM-RS type A at l0 = 2 with dmrs-AdditionalPosition
/// pos2 (38.211 Table 7.4.1.1.2-3), both CDM groups without data.
fn pdsch_case(o: &Opts, rng: &mut Rng, mcs: u8) -> Result<(), String> {
    let (qm, r1024) = pdsch::mcs1(mcs).ok_or("mcs")?;
    let (s, l) = (1, 13);
    let dmrs = pdsch::dmrs_symbols_type_a(2, s + l, 2);
    let a = Alloc {
        k_ref: -(6 * o.n_rb as i32),
        rb_start: 0,
        n_rb: o.n_rb,
        s,
        l,
        dmrs: dmrs.clone(),
        slot: 3,
        n_id: 1,
        n_rnti: 0x4601,
        qm,
        f0_hz: 0,
        dmrs_rb0: 0,
        skip: vec![],
    };
    let tbs = pdsch::tbs(l, 12 * dmrs.len(), 0, o.n_rb, qm, r1024, 1);
    let d = Dlsch { tbs, r1024, qm, rv: 0, n_ref: None };
    let g = a.g();
    let name = format!("pdsch_mcs{mcs}");
    println!(
        "case {name} n_rb={} tbs={tbs} g={g} r={:.3} cbs={} dmrs={dmrs:?} max_iter={}",
        o.n_rb,
        r1024 as f64 / 1024.0,
        d.segments().c,
        o.max_iter
    );
    bounds(&name, g, tbs);
    let mut demod = Demod::new();
    pdsch::take_cb_stats();
    for &snr in &o.snr {
        let var = 10f64.powf(-snr / 10.0);
        let (mut eg, mut ef) = (0, 0);
        let mut est = Vec::with_capacity(o.trials);
        let mut dec = std::time::Duration::ZERO;
        for _ in 0..o.trials {
            let tb = rng.bits(tbs);
            let coded = d.encode(&tb, g);
            // genie: the codeword bits as they would be sent, unscrambled
            // (scrambling is a sign flip both sides; AWGN is symmetric)
            if qm == 2 {
                let llr = genie_llr(rng, &coded, var);
                if d.decode(&llr, o.max_iter).as_deref() != Some(&tb[..]) {
                    eg += 1;
                }
            }
            let grid = pdsch::synth(&a, &coded);
            let mut x = modulate_slot(&grid, a.k_ref);
            add_noise(rng, &mut x, var);
            match pdsch::receive(&mut demod, &x, &a) {
                Some((llr, st)) => {
                    est.push(st.snr_db);
                    let t = std::time::Instant::now();
                    let ok = d.decode(&llr, o.max_iter).as_deref() == Some(&tb[..]);
                    dec += t.elapsed();
                    if !ok {
                        ef += 1;
                    }
                }
                None => ef += 1,
            }
        }
        let genie = (qm == 2).then_some(eg);
        report(&name, snr, o.trials, genie, ef, median(est), dec.as_micros() as f64 / o.trials as f64);
        // code blocks of this point, genie and full decodes together
        let [cb, iters, tried8, failed8, wrong8, failed] = pdsch::take_cb_stats();
        println!("cb {name} esn0_db={snr:.2} cb={cb} iters={iters} tried8={tried8} failed8={failed8} wrong8={wrong8} failed={failed}");
    }
    Ok(())
}

/// DCI 1_0 of the CSS size for the test cell (CORESET#0 48 RBs, UL BWP 52)
/// on one candidate of aggregation level `al` in a 48-RB, one-symbol
/// non-interleaved CORESET (38.211 §7.3.2: REG bundles of 6, DM-RS on
/// subcarriers 1, 5, 9 of each RB).
fn pdcch_case(o: &Opts, rng: &mut Rng, al: usize) -> Result<(), String> {
    let n_bits = dci::css_size(48, 52).ok_or("dci size")?;
    // The candidate's CCEs must lie in the CORESET (TS 38.213 §10.1): 48 RBs
    // hold 8 CCEs per symbol, so AL16 takes two symbols (TS 38.211 §7.3.2.2).
    let n_sym = (1..=3).find(|&s| 48 * s / 6 >= al).ok_or(format!("al={al} does not fit 48 RBs x 3 symbols"))?;
    let cs = Coreset { k_rb0: -288, n_rb: 48, n_sym, first_sym: 0, shift: 1, n_id: 1, interleaved: false, dmrs_rb0: 0 };
    let (rnti, n_rnti, n_id, slot, cce0) = (0x4601u16, 0u16, 1u16, 3usize, 0usize);
    let code = pdcch::dci_code(n_bits, al);
    let e = 108 * al;
    let name = format!("pdcch_al{al}");
    println!("case {name} a={n_bits} crc=24 e={e} coreset_sym={n_sym} delay={} decoder=sc+scl{}", o.delay, pdcch::LIST);
    bounds(&name, e, n_bits);
    let mut demod = Demod::new();
    let mut search = pdcch::search::Search::new(4);
    search.list_min_corr = Some(0.0);
    for &snr in &o.snr {
        let var = 10f64.powf(-snr / 10.0);
        let (mut eg, mut ef) = (0, 0);
        let mut est = Vec::with_capacity(o.trials);
        let mut dec = std::time::Duration::ZERO;
        // gate=1: (corr, decoded, by the list decoder) of the sent
        // candidate; corr of the one beside it and of an empty CORESET
        let (mut sent, mut beside, mut empty) = (vec![], vec![], vec![]);
        for _ in 0..o.trials {
            let a = rng.bits(n_bits);
            let enc = code.encode(&pdcch::dci_attach_crc(&a, rnti));
            let llr = genie_llr(rng, &enc, var);
            let ok = |c: &[u8]| pdcch::dci_crc_ok(c, rnti);
            let mut c = code.decode(&llr);
            if !ok(&c) {
                c = code.decode_list(&llr, pdcch::LIST, ok).unwrap_or(c);
            }
            if !(ok(&c) && c[..n_bits] == a[..]) {
                eg += 1;
            }
            let rows = pdcch::synth(&cs, &a, rnti, n_rnti, n_id, slot, al, cce0);
            let mut grid = vec![Vec::new(); SYMBOLS_PER_SLOT];
            for (i, r) in rows.into_iter().enumerate() {
                grid[cs.first_sym + i] = r;
            }
            let mut x = modulate_slot(&grid, cs.k_rb0);
            x.rotate_right(o.delay);
            x[..o.delay].fill(C32::ZERO);
            add_noise(rng, &mut x, var);
            let t = std::time::Instant::now();
            let ok = CoresetGrid::load(&mut demod, &x, &cs).is_some_and(|cg| {
                let (f, _) = cg.try_candidate(&cs, &code, slot, al, cce0, rnti, n_rnti, n_id);
                if let Some(f) = &f {
                    est.push(f.snr_db);
                }
                f.is_some_and(|f| f.bits == a)
            });
            dec += t.elapsed();
            if !ok {
                ef += 1;
            }
            if o.gate {
                let acc = |c: &[u8]| pdcch::dci_crc_ok(c, rnti);
                let mut cands = vec![(0, al, cce0)];
                if cce0 + 2 * al <= cs.n_cce() {
                    cands.push((0, al, cce0 + al));
                }
                if let Some(cg) = CoresetGrid::load(&mut demod, &x, &cs) {
                    let l0 = search.counts.list_ok;
                    let h = search.run(std::slice::from_ref(&cg), &[&cs], slot, &cands, n_bits, &acc);
                    let h0 = h.first().map(|h| (h.corr, h.ok && h.bits[..n_bits] == a[..]));
                    let h1 = h.get(1).map(|h| h.corr);
                    let by_list = search.counts.list_ok > l0;
                    sent.extend(h0.map(|(c, ok)| (c, ok, by_list)));
                    beside.extend(h1);
                }
                let mut xn = vec![C32::ZERO; x.len()];
                add_noise(rng, &mut xn, var);
                if let Some(cg) = CoresetGrid::load(&mut demod, &xn, &cs) {
                    let h = search.run(std::slice::from_ref(&cg), &[&cs], slot, &cands[..1], n_bits, &acc);
                    empty.extend(h.first().map(|h| h.corr));
                }
            }
        }
        report(&name, snr, o.trials, Some(eg), ef, median(est), dec.as_micros() as f64 / o.trials as f64);
        if o.gate {
            gate_report(&name, snr, &sent, beside, empty, pdcch::list_gate(al, cs.n_sym));
        }
    }
    Ok(())
}

/// gate=1: the DM-RS correlation of empty and neighbouring candidates
/// (quantiles), and for each list-decode gate the sent candidate's BLER and
/// the share of empty candidates it would list-decode; `model` is
/// `pdcch::list_gate` for the shape, shown as tm.
fn gate_report(
    name: &str,
    snr: f64,
    sent: &[(f32, bool, bool)],
    mut beside: Vec<f32>,
    mut empty: Vec<f32>,
    model: f32,
) {
    let q = |v: &mut Vec<f32>| {
        v.sort_by(|a, b| a.total_cmp(b));
        let at =
            |p: f64| v.get(((v.len() as f64 * p) as usize).min(v.len().saturating_sub(1))).copied().unwrap_or(f32::NAN);
        format!("p50={:.3} p90={:.3} p99={:.3} p999={:.3} max={:.3}", at(0.5), at(0.9), at(0.99), at(0.999), at(1.0))
    };
    let mut sc: Vec<f32> = sent.iter().map(|x| x.0).collect();
    let n = sent.len().max(1) as f64;
    println!("corr {name} esn0_db={snr:.2} sent {} | beside {} | empty {}", q(&mut sc), q(&mut beside), q(&mut empty));
    let mut line = format!("gate {name} esn0_db={snr:.2}");
    for (i, t) in [0.0f32, 0.08, 0.1, 0.12, 0.14, 0.16, 0.18, 0.2, 0.25, model].into_iter().enumerate() {
        let fail = sent.iter().filter(|&&(c, ok, by_list)| !ok || (by_list && c < t)).count() as f64 / n;
        let pass = empty.iter().filter(|&&c| c >= t).count() as f64 / empty.len().max(1) as f64;
        let tag = if i == 9 { "m".to_string() } else { format!("{t:.2}") };
        line += &format!(" t{tag}:bler={fail:.4},empty={pass:.4}");
    }
    println!("{line}");
}

fn bounds(name: &str, n: usize, k: usize) {
    println!(
        "bound {name} n={n} k={k} capacity_db={:.2} na_bler0.1_db={:.2} na_bler0.01_db={:.2}",
        bound_db(n, k, 0.0),
        bound_db(n, k, 0.1),
        bound_db(n, k, 0.01)
    );
}

fn report(name: &str, snr: f64, n: usize, eg: Option<usize>, ef: usize, est: f32, dec_us: f64) {
    let genie = eg.map_or("na".into(), |e| format!("{:.4}", e as f64 / n as f64));
    println!(
        "bler {name} esn0_db={snr:.2} trials={n} genie={genie} full={:.4} full_snr_est_db={est:.2} dec_us={dec_us:.0}",
        ef as f64 / n as f64
    );
}

fn main() {
    let o = match parse() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rue-bler: {e}");
            std::process::exit(2);
        }
    };
    let mut rng = Rng(o.seed.max(1).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut rc = 0;
    if o.case == "pdsch" || o.case == "all" {
        for &m in &o.mcs {
            if let Err(e) = pdsch_case(&o, &mut rng, m) {
                eprintln!("rue-bler: {e}");
                rc = 1;
            }
        }
    }
    if o.case == "pdcch" || o.case == "all" {
        for &al in &o.al {
            if let Err(e) = pdcch_case(&o, &mut rng, al) {
                eprintln!("rue-bler: {e}");
                rc = 1;
            }
        }
    }
    std::process::exit(rc);
}
