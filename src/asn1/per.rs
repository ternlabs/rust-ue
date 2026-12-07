// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Unaligned PER decoder (ITU-T X.691, the BASIC-PER UNALIGNED variant
//! that TS 38.331 uses), driven by a [`Schema`]. Clause numbers are X.691's.
//!
//! - constrained whole number (11.6): ceil(log2 range) bits, 0 for range 1
//! - normally small non-negative whole number (11.6, 11.8): 0 + 6 bits, or 1 + length + octets
//! - length determinant (11.9): 0 + 7 bits, 10 + 14 bits; fragments (11) not read
//! - INTEGER (13): extension bit if extensible; ranged, semi-constrained or 2's complement
//! - ENUMERATED (14): extension bit, then root index or normally small extension index
//! - BIT / OCTET STRING, SEQUENCE OF (16, 17, 20): fixed size has no length;
//!   a size range below 64K is a constrained whole number
//! - SEQUENCE (19): extension bit, presence bitmap of OPTIONAL / DEFAULT roots, roots;
//!   then a normally small length, a bitmap, and each addition in an open type
//!   (an `[[ ]]` group is a SEQUENCE of its components there)
//! - CHOICE (23): extension bit, root index, or normally small index + open type
//! - open type (10.2): a length in octets, then the value
//!
//! [`encode`] is the inverse, clause for clause, for building UL messages.

use super::schema::{Add, Field, Range, Schema, Ty};
use std::collections::HashMap;

/// A decoded value.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Bool(bool),
    Null,
    Int(i64),
    Enum(String),
    /// bits packed MSB first, and the number of bits
    Bits(Vec<u8>, usize),
    Octets(Vec<u8>),
    List(Vec<Val>),
    Seq(Vec<(String, Val)>),
    Choice(String, Box<Val>),
    /// an extension this schema does not know: its index and octets
    Unknown(usize, Vec<u8>),
}

impl Val {
    /// The value at a dotted path: field names, list indices, and the
    /// chosen alternative's name.
    pub fn get(&self, path: &str) -> Option<&Val> {
        let mut v = self;
        for p in path.split('.').filter(|p| !p.is_empty()) {
            v = match v {
                Val::Seq(f) => &f.iter().find(|(n, _)| n == p)?.1,
                Val::List(l) => l.get(p.parse::<usize>().ok()?)?,
                Val::Choice(n, x) if n == p => x,
                _ => return None,
            };
        }
        Some(v)
    }
    pub fn int(&self) -> Option<i64> {
        match self {
            Val::Int(v) => Some(*v),
            Val::Bits(b, n) if *n <= 63 => Some(b.iter().fold(0i64, |a, &x| (a << 8) | x as i64) >> (b.len() * 8 - n)),
            _ => None,
        }
    }
    /// Every leaf as (dotted path, text), in encoding order. Bit strings
    /// print as hex, padded at the end to whole octets.
    pub fn leaves(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        self.walk(String::new(), &mut out);
        out
    }
    fn walk(&self, path: String, out: &mut Vec<(String, String)>) {
        let join = |p: &str| if path.is_empty() { p.to_string() } else { format!("{path}.{p}") };
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        match self {
            Val::Seq(f) if f.is_empty() => out.push((path, "{}".into())),
            Val::Seq(f) => f.iter().for_each(|(n, v)| v.walk(join(n), out)),
            Val::List(l) => l.iter().enumerate().for_each(|(i, v)| v.walk(join(&i.to_string()), out)),
            Val::Choice(n, v) => v.walk(join(n), out),
            Val::Bool(b) => out.push((path, b.to_string())),
            Val::Null => out.push((path, "null".into())),
            Val::Int(v) => out.push((path, v.to_string())),
            Val::Enum(e) => out.push((path, e.clone())),
            Val::Bits(b, _) | Val::Octets(b) => out.push((path, hex(b))),
            Val::Unknown(i, b) => out.push((join(&format!("ext{i}")), hex(b))),
        }
    }
}

struct Rd<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> Rd<'a> {
    fn bit(&mut self) -> Result<bool, String> {
        Ok(self.read(1)? == 1)
    }
    fn read(&mut self, n: usize) -> Result<u64, String> {
        if n > 64 {
            return Err(format!("{n} bits at once"));
        }
        if self.pos + n > self.d.len() * 8 {
            return Err(format!("out of data at bit {}", self.pos));
        }
        let mut v = 0u64;
        for _ in 0..n {
            v = (v << 1) | ((self.d[self.pos / 8] >> (7 - self.pos % 8)) & 1) as u64;
            self.pos += 1;
        }
        Ok(v)
    }
    fn octets(&mut self, n: usize) -> Result<Vec<u8>, String> {
        (0..n).map(|_| self.read(8).map(|v| v as u8)).collect()
    }
    fn bits(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; n.div_ceil(8)];
        for i in 0..n {
            if self.bit()? {
                out[i / 8] |= 0x80 >> (i % 8);
            }
        }
        Ok(out)
    }
    /// 11.6: a number in 0..range
    fn cwn(&mut self, range: u64) -> Result<u64, String> {
        if range <= 1 {
            return Ok(0);
        }
        self.read(64 - (range - 1).leading_zeros() as usize)
    }
    /// 11.9.3.6-8, unconstrained length
    fn length(&mut self) -> Result<usize, String> {
        if !self.bit()? {
            return Ok(self.read(7)? as usize);
        }
        if !self.bit()? {
            return Ok(self.read(14)? as usize);
        }
        Err("fragmented length".into())
    }
    /// 11.6 normally small non-negative whole number
    fn nsnn(&mut self) -> Result<usize, String> {
        if !self.bit()? {
            return Ok(self.read(6)? as usize);
        }
        let n = self.length()?;
        Ok(self.octets(n)?.iter().fold(0usize, |a, &x| (a << 8) | x as usize))
    }
    /// 10.2 open type: the octets of the inner encoding
    fn open(&mut self) -> Result<Vec<u8>, String> {
        let n = self.length()?;
        self.octets(n)
    }
    fn twos(&mut self) -> Result<i64, String> {
        let n = self.length()?;
        if n == 0 || n > 8 {
            return Err(format!("integer of {n} octets"));
        }
        let v = self.read(8 * n)?;
        Ok(((v << (64 - 8 * n)) as i64) >> (64 - 8 * n))
    }
}

/// Decode `data` as the type named `name`.
pub fn decode(s: &Schema, name: &str, data: &[u8]) -> Result<Val, String> {
    let mut d = Dec { s, env: Vec::new() };
    d.ty(&Ty::Ref(name.into(), Vec::new()), &mut Rd { d: data, pos: 0 }, name)
}

struct Dec<'s> {
    s: &'s Schema,
    /// formal parameter -> actual type, one frame per parameterised type
    env: Vec<HashMap<String, Ty>>,
}

impl Dec<'_> {
    fn bounds(&self, r: &Range) -> Result<(Option<i64>, Option<i64>), String> {
        Ok((self.s.eval(&r.lo)?, self.s.eval(&r.hi)?))
    }

    /// The count of a SIZE-constrained string or list.
    fn size(&self, c: &Option<Range>, r: &mut Rd) -> Result<usize, String> {
        let Some(c) = c else { return r.length() };
        if c.ext && r.bit()? {
            return r.length();
        }
        match self.bounds(c)? {
            (Some(lo), Some(hi)) if lo == hi => Ok(lo as usize),
            (Some(lo), Some(hi)) if hi < 65536 => Ok(lo as usize + r.cwn((hi - lo + 1) as u64)? as usize),
            _ => r.length(),
        }
    }

    fn ty(&mut self, t: &Ty, r: &mut Rd, at: &str) -> Result<Val, String> {
        self.ty_inner(t, r, at).map_err(|e| if e.contains(" in ") { e } else { format!("{e} in {at}") })
    }

    fn ty_inner(&mut self, t: &Ty, r: &mut Rd, at: &str) -> Result<Val, String> {
        Ok(match t {
            Ty::Bool => Val::Bool(r.bit()?),
            Ty::Null => Val::Null,
            Ty::Int(c) => Val::Int(self.int(c, r)?),
            Ty::Enum { root, ext } => {
                if ext.is_some() && r.bit()? {
                    let i = r.nsnn()?;
                    let e = ext.as_ref().and_then(|e| e.get(i));
                    Val::Enum(e.cloned().unwrap_or_else(|| format!("ext{i}")))
                } else {
                    let i = r.cwn(root.len() as u64)? as usize;
                    Val::Enum(root.get(i).ok_or("enumerated index")?.clone())
                }
            }
            Ty::Bits(c) => {
                let n = self.size(c, r)?;
                Val::Bits(r.bits(n)?, n)
            }
            Ty::Octets(c) => {
                let n = self.size(c, r)?;
                Val::Octets(r.octets(n)?)
            }
            Ty::SeqOf(c, e) => {
                let n = self.size(c, r)?;
                Val::List((0..n).map(|i| self.ty(e, r, &format!("{at}.{i}"))).collect::<Result<_, _>>()?)
            }
            Ty::Seq { root, ext } => self.seq(root, ext.as_deref(), r, at)?,
            Ty::Choice { root, ext } => {
                if ext.is_some() && r.bit()? {
                    let i = r.nsnn()?;
                    let o = r.open()?;
                    match ext.as_ref().and_then(|e| e.get(i)) {
                        Some((n, t)) => {
                            let v = self.ty(t, &mut Rd { d: &o, pos: 0 }, &format!("{at}.{n}"))?;
                            Val::Choice(n.clone(), Box::new(v))
                        }
                        None => Val::Unknown(i, o),
                    }
                } else {
                    let i = r.cwn(root.len() as u64)? as usize;
                    let (n, t) = root.get(i).ok_or("choice index")?;
                    Val::Choice(n.clone(), Box::new(self.ty(t, r, &format!("{at}.{n}"))?))
                }
            }
            Ty::Ref(n, args) => {
                if args.is_empty() {
                    if let Some(t) = self.env.last().and_then(|e| e.get(n)).cloned() {
                        return self.ty(&t, r, at);
                    }
                }
                let s = self.s;
                let (params, t) = s.get(n).ok_or_else(|| format!("unknown type {n}"))?;
                if params.len() != args.len() {
                    return Err(format!("{n}: {} parameters, {} given", params.len(), args.len()));
                }
                // actual parameters are resolved in the caller's frame
                let args: Vec<Ty> = args.iter().map(|a| self.resolve(a)).collect();
                self.env.push(params.iter().cloned().zip(args).collect());
                let v = self.ty(t, r, at);
                self.env.pop();
                v?
            }
        })
    }

    fn resolve(&self, t: &Ty) -> Ty {
        match t {
            Ty::Ref(n, a) if a.is_empty() => self.env.last().and_then(|e| e.get(n)).cloned().unwrap_or(t.clone()),
            _ => t.clone(),
        }
    }

    fn int(&self, c: &Option<Range>, r: &mut Rd) -> Result<i64, String> {
        let Some(c) = c else { return r.twos() };
        if c.ext && r.bit()? {
            return r.twos();
        }
        match self.bounds(c)? {
            (Some(lo), Some(hi)) => Ok(lo + r.cwn((hi - lo + 1) as u64)? as i64),
            (Some(lo), None) => {
                let n = r.length()?;
                Ok(lo + r.octets(n)?.iter().fold(0i64, |a, &x| (a << 8) | x as i64))
            }
            _ => r.twos(),
        }
    }

    fn seq(&mut self, root: &[Field], ext: Option<&[Add]>, r: &mut Rd, at: &str) -> Result<Val, String> {
        let has_ext = ext.is_some() && r.bit()?;
        let n_opt = root.iter().filter(|f| f.opt).count();
        let mut present = Vec::with_capacity(n_opt);
        for _ in 0..n_opt {
            present.push(r.bit()?);
        }
        let mut out = Vec::new();
        let mut k = 0;
        for f in root {
            let here = if f.opt {
                k += 1;
                present[k - 1]
            } else {
                true
            };
            if here {
                out.push((f.name.clone(), self.ty(&f.ty, r, &format!("{at}.{}", f.name))?));
            }
        }
        if has_ext {
            // 11.9.3.4 normally small length of the addition bitmap
            let n = if !r.bit()? { r.read(6)? as usize + 1 } else { r.length()? };
            let mut bitmap = Vec::with_capacity(n);
            for _ in 0..n {
                bitmap.push(r.bit()?);
            }
            for (i, &b) in bitmap.iter().enumerate() {
                if !b {
                    continue;
                }
                let o = r.open()?;
                let mut sub = Rd { d: &o, pos: 0 };
                match ext.and_then(|e| e.get(i)) {
                    Some(Add::One(f)) => {
                        out.push((f.name.clone(), self.ty(&f.ty, &mut sub, &format!("{at}.{}", f.name))?))
                    }
                    Some(Add::Group(g)) => match self.seq(g, None, &mut sub, at)? {
                        Val::Seq(f) => out.extend(f),
                        _ => unreachable!(),
                    },
                    None => out.push((format!("ext{i}"), Val::Unknown(i, o.clone()))),
                }
            }
        }
        Ok(Val::Seq(out))
    }
}

/// A big-endian bit writer.
#[derive(Default)]
struct Wr {
    out: Vec<u8>,
    n: usize,
}

impl Wr {
    fn put(&mut self, v: u64, width: usize) {
        for i in (0..width).rev() {
            if self.n.is_multiple_of(8) {
                self.out.push(0);
            }
            if (v >> i) & 1 == 1 {
                *self.out.last_mut().expect("pushed") |= 0x80 >> (self.n % 8);
            }
            self.n += 1;
        }
    }
    fn octets(&mut self, d: &[u8]) {
        d.iter().for_each(|&b| self.put(b as u64, 8));
    }
    /// 11.6: `v` in 0..range
    fn cwn(&mut self, range: u64, v: u64) -> Result<(), String> {
        if v >= range {
            return Err(format!("{v} outside 0..{range}"));
        }
        if range > 1 {
            self.put(v, 64 - (range - 1).leading_zeros() as usize);
        }
        Ok(())
    }
    /// 11.9.3.6-7, unconstrained length; fragments (11.9.3.8) not written
    fn length(&mut self, n: usize) -> Result<(), String> {
        match n {
            0..=127 => self.put(n as u64, 8),
            128..=16383 => self.put(0x8000 | n as u64, 16),
            _ => return Err(format!("length {n} needs fragments")),
        }
        Ok(())
    }
    /// 11.6 normally small non-negative whole number
    fn nsnn(&mut self, v: usize) -> Result<(), String> {
        if v < 64 {
            self.put(v as u64, 7);
            return Ok(());
        }
        self.put(1, 1);
        let b = unsigned(v as u64);
        self.length(b.len())?;
        self.octets(&b);
        Ok(())
    }
    /// 10.2 open type: the inner complete encoding as a length and octets
    fn open(&mut self, inner: Vec<u8>) -> Result<(), String> {
        self.length(inner.len())?;
        self.octets(&inner);
        Ok(())
    }
    fn twos(&mut self, v: i64) -> Result<(), String> {
        let n = (1..=8).find(|&n| n == 8 || (v >= -(1i64 << (8 * n - 1)) && v < (1i64 << (8 * n - 1)))).unwrap_or(8);
        self.length(n)?;
        self.octets(&v.to_be_bytes()[8 - n..]);
        Ok(())
    }
    /// 10.1.3: a complete encoding is at least one octet
    fn done(mut self) -> Vec<u8> {
        if self.out.is_empty() {
            self.out.push(0);
        }
        self.out
    }
}

/// The fewest octets of `v`, at least one.
fn unsigned(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let skip = b.iter().take(7).take_while(|&&x| x == 0).count();
    b[skip..].to_vec()
}

/// Encode `v` as the type named `name`: the inverse of [`decode`].
/// An extensible SEQUENCE writes its extension bitmap with one bit per
/// addition the schema has; a value outside an extensible INTEGER or size
/// constraint's root goes in the extension.
pub fn encode(s: &Schema, name: &str, v: &Val) -> Result<Vec<u8>, String> {
    let mut e = Enc { s, env: Vec::new() };
    let mut w = Wr::default();
    e.ty(&Ty::Ref(name.into(), Vec::new()), v, &mut w, name)?;
    Ok(w.done())
}

struct Enc<'s> {
    s: &'s Schema,
    env: Vec<HashMap<String, Ty>>,
}

impl Enc<'_> {
    fn bounds(&self, r: &Range) -> Result<(Option<i64>, Option<i64>), String> {
        Ok((self.s.eval(&r.lo)?, self.s.eval(&r.hi)?))
    }

    fn size(&self, c: &Option<Range>, n: usize, w: &mut Wr) -> Result<(), String> {
        let Some(c) = c else { return w.length(n) };
        let (lo, hi) = self.bounds(c)?;
        let inside = lo.is_none_or(|l| n as i64 >= l) && hi.is_none_or(|h| n as i64 <= h);
        if c.ext {
            w.put(!inside as u64, 1);
            if !inside {
                return w.length(n);
            }
        } else if !inside {
            return Err(format!("size {n} outside {lo:?}..{hi:?}"));
        }
        match (lo, hi) {
            (Some(lo), Some(hi)) if lo == hi => Ok(()),
            (Some(lo), Some(hi)) if hi < 65536 => w.cwn((hi - lo + 1) as u64, (n as i64 - lo) as u64),
            _ => w.length(n),
        }
    }

    fn ty(&mut self, t: &Ty, v: &Val, w: &mut Wr, at: &str) -> Result<(), String> {
        self.ty_inner(t, v, w, at).map_err(|e| if e.contains(" in ") { e } else { format!("{e} in {at}") })
    }

    fn ty_inner(&mut self, t: &Ty, v: &Val, w: &mut Wr, at: &str) -> Result<(), String> {
        match (t, v) {
            (Ty::Bool, Val::Bool(b)) => w.put(*b as u64, 1),
            (Ty::Null, Val::Null) => {}
            (Ty::Int(c), Val::Int(x)) => self.int(c, *x, w)?,
            (Ty::Enum { root, ext }, Val::Enum(n)) => {
                if let Some(i) = root.iter().position(|r| r == n) {
                    if ext.is_some() {
                        w.put(0, 1);
                    }
                    w.cwn(root.len() as u64, i as u64)?;
                } else {
                    let i = ext
                        .as_ref()
                        .and_then(|e| e.iter().position(|r| r == n))
                        .or_else(|| ext.as_ref().and(n.strip_prefix("ext")?.parse().ok()))
                        .ok_or_else(|| format!("no enumeration value {n}"))?;
                    w.put(1, 1);
                    w.nsnn(i)?;
                }
            }
            (Ty::Bits(c), Val::Bits(b, n)) => {
                self.size(c, *n, w)?;
                (0..*n).for_each(|i| w.put(((b[i / 8] >> (7 - i % 8)) & 1) as u64, 1));
            }
            (Ty::Octets(c), Val::Octets(o)) => {
                self.size(c, o.len(), w)?;
                w.octets(o);
            }
            (Ty::SeqOf(c, e), Val::List(l)) => {
                self.size(c, l.len(), w)?;
                for (i, x) in l.iter().enumerate() {
                    self.ty(e, x, w, &format!("{at}.{i}"))?;
                }
            }
            (Ty::Seq { root, ext }, Val::Seq(f)) => self.seq(root, ext.as_deref(), f, w, at)?,
            (Ty::Choice { root, ext }, Val::Choice(n, x)) => {
                if let Some(i) = root.iter().position(|(r, _)| r == n) {
                    if ext.is_some() {
                        w.put(0, 1);
                    }
                    w.cwn(root.len() as u64, i as u64)?;
                    self.ty(&root[i].1, x, w, &format!("{at}.{n}"))?;
                } else {
                    let e = ext.as_ref().ok_or_else(|| format!("no alternative {n}"))?;
                    let i = e.iter().position(|(r, _)| r == n).ok_or_else(|| format!("no alternative {n}"))?;
                    let mut sub = Wr::default();
                    self.ty(&e[i].1, x, &mut sub, &format!("{at}.{n}"))?;
                    w.put(1, 1);
                    w.nsnn(i)?;
                    w.open(sub.done())?;
                }
            }
            (Ty::Choice { ext: Some(_), .. }, Val::Unknown(i, o)) => {
                w.put(1, 1);
                w.nsnn(*i)?;
                w.open(o.clone())?;
            }
            (Ty::Ref(n, args), _) => {
                if args.is_empty() {
                    if let Some(t) = self.env.last().and_then(|e| e.get(n)).cloned() {
                        return self.ty(&t, v, w, at);
                    }
                }
                let s = self.s;
                let (params, t) = s.get(n).ok_or_else(|| format!("unknown type {n}"))?;
                if params.len() != args.len() {
                    return Err(format!("{n}: {} parameters, {} given", params.len(), args.len()));
                }
                let args: Vec<Ty> = args.iter().map(|a| self.resolve(a)).collect();
                self.env.push(params.iter().cloned().zip(args).collect());
                let r = self.ty(t, v, w, at);
                self.env.pop();
                r?
            }
            (t, v) => return Err(format!("value {v:?} for type {t:?}").chars().take(200).collect()),
        }
        Ok(())
    }

    fn resolve(&self, t: &Ty) -> Ty {
        match t {
            Ty::Ref(n, a) if a.is_empty() => self.env.last().and_then(|e| e.get(n)).cloned().unwrap_or(t.clone()),
            _ => t.clone(),
        }
    }

    fn int(&self, c: &Option<Range>, x: i64, w: &mut Wr) -> Result<(), String> {
        let Some(c) = c else { return w.twos(x) };
        let (lo, hi) = self.bounds(c)?;
        let inside = lo.is_none_or(|l| x >= l) && hi.is_none_or(|h| x <= h);
        if c.ext {
            w.put(!inside as u64, 1);
            if !inside {
                return w.twos(x);
            }
        } else if !inside {
            return Err(format!("{x} outside {lo:?}..{hi:?}"));
        }
        match (lo, hi) {
            (Some(lo), Some(hi)) => w.cwn((hi - lo + 1) as u64, (x - lo) as u64),
            (Some(lo), None) => {
                let b = unsigned((x - lo) as u64);
                w.length(b.len())?;
                w.octets(&b);
                Ok(())
            }
            _ => w.twos(x),
        }
    }

    fn seq(
        &mut self,
        root: &[Field],
        ext: Option<&[Add]>,
        f: &[(String, Val)],
        w: &mut Wr,
        at: &str,
    ) -> Result<(), String> {
        let get = |n: &str| f.iter().find(|(k, _)| k == n).map(|(_, v)| v);
        let mut known: Vec<&str> = root.iter().map(|x| x.name.as_str()).collect();
        for a in ext.unwrap_or(&[]) {
            match a {
                Add::One(x) => known.push(&x.name),
                Add::Group(g) => known.extend(g.iter().map(|x| x.name.as_str())),
            }
        }
        if let Some((k, _)) = f.iter().find(|(k, v)| !known.contains(&k.as_str()) && !matches!(v, Val::Unknown(..))) {
            return Err(format!("no field {k}"));
        }
        // each addition: its encoding, or None when absent
        let mut adds: Vec<Option<Vec<u8>>> = Vec::new();
        for (i, a) in ext.unwrap_or(&[]).iter().enumerate() {
            let mut sub = Wr::default();
            let here = match a {
                Add::One(x) => match get(&x.name) {
                    Some(v) => {
                        self.ty(&x.ty, v, &mut sub, &format!("{at}.{}", x.name))?;
                        true
                    }
                    None => false,
                },
                Add::Group(g) if g.iter().any(|x| get(&x.name).is_some()) => {
                    let gf: Vec<(String, Val)> =
                        f.iter().filter(|(k, _)| g.iter().any(|x| &x.name == k)).cloned().collect();
                    self.seq(g, None, &gf, &mut sub, at)?;
                    true
                }
                Add::Group(_) => false,
            };
            let raw = f.iter().find_map(|(_, v)| match v {
                Val::Unknown(j, o) if *j == i => Some(o.clone()),
                _ => None,
            });
            adds.push(if here { Some(sub.done()) } else { raw });
        }
        // additions past the schema's, kept as Unknown by the decoder
        let n_known = adds.len();
        for (_, v) in f {
            if let Val::Unknown(j, o) = v {
                if *j >= n_known {
                    adds.resize(j + 1, None);
                    adds[*j] = Some(o.clone());
                }
            }
        }
        let has_ext = adds.iter().any(Option::is_some);
        if ext.is_some() {
            w.put(has_ext as u64, 1);
        }
        for x in root.iter().filter(|x| x.opt) {
            w.put(get(&x.name).is_some() as u64, 1);
        }
        for x in root {
            match get(&x.name) {
                Some(v) => self.ty(&x.ty, v, w, &format!("{at}.{}", x.name))?,
                None if x.opt => {}
                None => return Err(format!("{at}: missing {}", x.name)),
            }
        }
        if has_ext {
            let n = adds.len();
            // 11.9.3.4 normally small length of the bitmap
            if n <= 64 {
                w.put((n - 1) as u64, 7);
            } else {
                w.put(1, 1);
                w.length(n)?;
            }
            adds.iter().for_each(|a| w.put(a.is_some() as u64, 1));
            for a in adds.into_iter().flatten() {
                w.open(a)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema() -> Schema {
        Schema::parse(
            "M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
             A ::= SEQUENCE {
                 a   INTEGER (0..maxX-1)     OPTIONAL,
                 b   ENUMERATED {x, y, z, ...},
                 l   SEQUENCE (SIZE (1..maxX)) OF INTEGER (-1..6),
                 c   SR { B }                OPTIONAL,
                 ...,
                 [[ d BIT STRING (SIZE (6))  OPTIONAL ]]
             }
             B ::= SEQUENCE { e BOOLEAN }
             SR { P } ::= CHOICE { release NULL, setup P }
             maxX INTEGER ::= 4
             END",
        )
        .unwrap()
    }

    /// Bits written by hand, packed MSB first and padded with zeros.
    fn pack(s: &str) -> Vec<u8> {
        let b: Vec<u8> = s.bytes().filter(|c| *c == b'0' || *c == b'1').map(|c| c - b'0').collect();
        b.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, &x)| a | (x << (7 - i)))).collect()
    }

    #[test]
    fn hand_encoded_sequence() {
        let s = schema();
        // ext=1, opt a=1 c=1 | a=2 (2 bits) | b=z (ext 0, 2 bits) | l: count 2 (2 bits, 1..4) values 7 levels: -1 -> 0, 6 -> 7 (3 bits)
        // | c: setup (1 bit), e true | ext: n-1=0 (0+6 bits), bitmap 1 | open type: 1 octet: d present + 6 bits
        let bits = "1 11 10 0 10 01 000 111 1 1 0 000000 1 00000001 1 101010 0";
        let v = decode(&s, "A", &pack(bits)).unwrap();
        assert_eq!(v.get("a"), Some(&Val::Int(2)));
        assert_eq!(v.get("b"), Some(&Val::Enum("z".into())));
        assert_eq!(v.get("l.0"), Some(&Val::Int(-1)));
        assert_eq!(v.get("l.1"), Some(&Val::Int(6)));
        assert_eq!(v.get("c.setup.e"), Some(&Val::Bool(true)));
        assert_eq!(v.get("d").and_then(|d| d.int()), Some(0b101010));
        let l = v.leaves();
        assert_eq!(l.last().unwrap(), &("d".to_string(), "a8".to_string()));
    }

    #[test]
    fn absent_optionals_and_release() {
        let s = schema();
        // ext=0, a absent, c present | b=x | l count 1, value 0 (-> -1) | c: release
        let v = decode(&s, "A", &pack("0 01 0 00 00 000 0")).unwrap();
        assert!(v.get("a").is_none());
        assert_eq!(v.get("c.release"), Some(&Val::Null));
        assert!(decode(&s, "A", &pack("0 01 0")).is_err());
    }

    #[test]
    fn encode_inverts_decode() {
        let s = schema();
        for bits in ["1 11 10 0 10 01 000 111 1 1 0 000000 1 00000001 1 101010 0", "0 01 0 00 00 000 0"] {
            let o = pack(bits);
            let v = decode(&s, "A", &o).unwrap();
            assert_eq!(encode(&s, "A", &v).unwrap(), o, "{bits}");
        }
        let bad = Val::Seq(vec![("b".into(), Val::Enum("x".into())), ("q".into(), Val::Null)]);
        assert!(encode(&s, "A", &bad).unwrap_err().contains("no field q"));
        let missing = Val::Seq(vec![("b".into(), Val::Enum("x".into()))]);
        assert!(encode(&s, "A", &missing).unwrap_err().contains("missing l"));
    }

    #[test]
    fn encode_number_forms() {
        let mut w = Wr::default();
        w.twos(-129).unwrap();
        w.nsnn(70).unwrap(); // 02 ff 7f, then 1, length 1, 0x46
        assert_eq!(w.done(), vec![2, 0xff, 0x7f, 0x80, 0xa3, 0x00]);
        assert_eq!(Wr::default().done(), vec![0]);
    }
}
