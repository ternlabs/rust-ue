// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Reader for the subset of ASN.1 (ITU-T X.680) that the TS 38.331 module
//! uses: SEQUENCE / CHOICE with extension markers and `[[ ]]` addition
//! groups, ENUMERATED, INTEGER, BOOLEAN, NULL, BIT / OCTET STRING,
//! SEQUENCE OF, SIZE and value-range constraints, integer value
//! assignments, and types with type parameters (`SetupRelease { T }`).
//! `CONTAINING` is read and dropped: the octets stay octets.
//! Comments run from `--` to the end of the line.

use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Id(String),
    Num(i64),
    P(&'static str),
}

const PUNCT: [&str; 14] = ["::=", "...", "..", "[[", "]]", "{", "}", "(", ")", ",", "|", ";", "[", "]"];

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let b = src.as_bytes();
    let (mut i, mut out) = (0, Vec::new());
    'next: while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b[i..].starts_with(b"--") {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c.is_ascii_alphabetic() {
            let s = i;
            i += 1;
            while i < b.len() {
                let d = b[i];
                if d.is_ascii_alphanumeric() || (d == b'-' && b.get(i + 1).is_some_and(|x| x.is_ascii_alphanumeric())) {
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(Tok::Id(src[s..i].to_string()));
            continue;
        }
        if c.is_ascii_digit() || (c == b'-' && b.get(i + 1).is_some_and(|x| x.is_ascii_digit())) {
            let s = i;
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            out.push(Tok::Num(src[s..i].parse().map_err(|_| format!("number {}", &src[s..i]))?));
            continue;
        }
        for p in PUNCT {
            if b[i..].starts_with(p.as_bytes()) {
                out.push(Tok::P(p));
                i += p.len();
                continue 'next;
            }
        }
        let line = src[..i].matches('\n').count() + 1;
        return Err(format!("line {line}: unexpected {:?}", c as char));
    }
    Ok(out)
}

/// A bound: a number or the name of an integer value (`maxPLMN`,
/// `maxNrofX-1`, `MAX`).
#[derive(Clone, Debug, PartialEq)]
pub enum Ex {
    N(i64),
    C(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Range {
    pub lo: Ex,
    pub hi: Ex,
    /// `, ...`: the constraint is extensible
    pub ext: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    pub name: String,
    pub ty: Ty,
    /// OPTIONAL or DEFAULT: has a presence bit
    pub opt: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Add {
    One(Field),
    Group(Vec<Field>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Ty {
    Bool,
    Null,
    Int(Option<Range>),
    Enum {
        root: Vec<String>,
        ext: Option<Vec<String>>,
    },
    Bits(Option<Range>),
    Octets(Option<Range>),
    SeqOf(Option<Range>, Box<Ty>),
    Seq {
        root: Vec<Field>,
        ext: Option<Vec<Add>>,
    },
    Choice {
        root: Vec<(String, Ty)>,
        ext: Option<Vec<(String, Ty)>>,
    },
    /// a type name and its actual parameters
    Ref(String, Vec<Ty>),
}

#[derive(Debug, Default)]
pub struct Schema {
    /// name -> (formal parameters, type)
    pub types: HashMap<String, (Vec<String>, Ty)>,
    pub consts: HashMap<String, i64>,
}

impl Schema {
    pub fn parse(src: &str) -> Result<Schema, String> {
        let toks = lex(src)?;
        let mut p = Parser { t: toks, i: 0 };
        while p.peek() != Some(&Tok::Id("BEGIN".into())) {
            p.next().ok_or("no BEGIN")?;
        }
        p.i += 1;
        let mut s = Schema::default();
        loop {
            let name = match p.next() {
                Some(Tok::Id(n)) if n == "END" => break,
                Some(Tok::Id(n)) => n,
                t => return Err(format!("{}: assignment expected, got {t:?}", p.at())),
            };
            if p.eat_id("INTEGER") {
                p.expect("::=")?;
                match p.next() {
                    Some(Tok::Num(v)) => s.consts.insert(name, v),
                    t => return Err(format!("{name}: value expected, got {t:?}")),
                };
                continue;
            }
            let mut params = Vec::new();
            if p.eat("{") {
                loop {
                    params.push(p.id()?);
                    if !p.eat(",") {
                        break;
                    }
                }
                p.expect("}")?;
            }
            p.expect("::=")?;
            let ty = p.ty().map_err(|e| format!("{name}: {e}"))?;
            if s.types.insert(name.clone(), (params, ty)).is_some() {
                return Err(format!("{name}: defined twice"));
            }
        }
        Ok(s)
    }

    /// Value of a bound; None for MIN / MAX.
    pub fn eval(&self, e: &Ex) -> Result<Option<i64>, String> {
        match e {
            Ex::N(v) => Ok(Some(*v)),
            Ex::C(n) if n == "MIN" || n == "MAX" => Ok(None),
            Ex::C(n) => {
                if let Some(v) = self.consts.get(n) {
                    return Ok(Some(*v));
                }
                // `maxNrofX-1` lexes as one name: split off the subtrahend
                if let Some((a, b)) = n.rsplit_once('-') {
                    if let (Some(v), Ok(d)) = (self.consts.get(a), b.parse::<i64>()) {
                        return Ok(Some(v - d));
                    }
                }
                Err(format!("unknown value {n}"))
            }
        }
    }

    /// The type a name refers to, with its formal parameters.
    pub fn get(&self, name: &str) -> Option<&(Vec<String>, Ty)> {
        self.types.get(name)
    }
}

struct Parser {
    t: Vec<Tok>,
    i: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.t.get(self.i).cloned();
        self.i += 1;
        t
    }
    fn at(&self) -> String {
        let s = self.i.saturating_sub(3);
        format!("near {:?}", &self.t[s..(self.i + 3).min(self.t.len())])
    }
    fn eat(&mut self, p: &str) -> bool {
        if matches!(self.peek(), Some(Tok::P(q)) if *q == p) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn eat_id(&mut self, w: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Id(q)) if q == w) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, p: &str) -> Result<(), String> {
        if self.eat(p) {
            Ok(())
        } else {
            Err(format!("{p:?} expected {}", self.at()))
        }
    }
    fn id(&mut self) -> Result<String, String> {
        match self.next() {
            Some(Tok::Id(n)) => Ok(n),
            t => Err(format!("name expected, got {t:?} {}", self.at())),
        }
    }
    fn bound(&mut self) -> Result<Ex, String> {
        match self.next() {
            Some(Tok::Num(v)) => Ok(Ex::N(v)),
            Some(Tok::Id(n)) => Ok(Ex::C(n)),
            t => Err(format!("bound expected, got {t:?} {}", self.at())),
        }
    }
    /// `lo [.. hi] [, ...]`, the inside of a constraint
    fn range(&mut self) -> Result<Range, String> {
        let lo = self.bound()?;
        let hi = if self.eat("..") { self.bound()? } else { lo.clone() };
        let ext = if self.eat(",") {
            self.expect("...")?;
            true
        } else {
            false
        };
        Ok(Range { lo, hi, ext })
    }
    /// `(SIZE (range))`, if there is one
    fn size(&mut self) -> Result<Option<Range>, String> {
        if !matches!(self.peek(), Some(Tok::P("(")))
            || !matches!(self.t.get(self.i + 1), Some(Tok::Id(s)) if s == "SIZE")
        {
            return Ok(None);
        }
        self.i += 2;
        self.expect("(")?;
        let r = self.range()?;
        self.expect(")")?;
        self.expect(")")?;
        Ok(Some(r))
    }
    fn skip_braces(&mut self) -> Result<(), String> {
        let mut depth = 0;
        loop {
            match self.next().ok_or("unbalanced braces")? {
                Tok::P("{") => depth += 1,
                Tok::P("}") => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
    }

    fn ty(&mut self) -> Result<Ty, String> {
        let w = self.id()?;
        Ok(match w.as_str() {
            "BOOLEAN" => Ty::Bool,
            "NULL" => Ty::Null,
            "INTEGER" => {
                if self.eat("(") {
                    let r = self.range()?;
                    self.expect(")")?;
                    Ty::Int(Some(r))
                } else {
                    Ty::Int(None)
                }
            }
            "ENUMERATED" => {
                self.expect("{")?;
                let (mut root, mut ext) = (Vec::new(), None::<Vec<String>>);
                loop {
                    if self.eat("...") {
                        ext = Some(Vec::new());
                    } else {
                        let n = self.id()?;
                        match ext.as_mut() {
                            Some(e) => e.push(n),
                            None => root.push(n),
                        }
                    }
                    if !self.eat(",") {
                        break;
                    }
                }
                self.expect("}")?;
                Ty::Enum { root, ext }
            }
            "BIT" | "OCTET" => {
                if !self.eat_id("STRING") {
                    return Err(format!("{w} STRING expected"));
                }
                if w == "BIT" && matches!(self.peek(), Some(Tok::P("{"))) {
                    self.skip_braces()?; // named bits change nothing in PER
                }
                let size = self.size()?;
                if self.eat("(") {
                    if !self.eat_id("CONTAINING") {
                        return Err(format!("CONTAINING expected {}", self.at()));
                    }
                    self.ty()?;
                    self.expect(")")?;
                }
                if w == "BIT" {
                    Ty::Bits(size)
                } else {
                    Ty::Octets(size)
                }
            }
            "SEQUENCE" => {
                if matches!(self.peek(), Some(Tok::P("{"))) {
                    self.seq()?
                } else {
                    let size = self.size()?;
                    if !self.eat_id("OF") {
                        return Err(format!("OF expected {}", self.at()));
                    }
                    Ty::SeqOf(size, Box::new(self.ty()?))
                }
            }
            "CHOICE" => self.choice()?,
            _ if w.starts_with(|c: char| c.is_ascii_uppercase()) => {
                let mut args = Vec::new();
                if self.eat("{") {
                    loop {
                        args.push(self.ty()?);
                        if !self.eat(",") {
                            break;
                        }
                    }
                    self.expect("}")?;
                }
                if matches!(self.peek(), Some(Tok::P("("))) {
                    return Err(format!("constraint on a referenced type {w} is not supported"));
                }
                Ty::Ref(w, args)
            }
            _ => return Err(format!("type expected, got {w} {}", self.at())),
        })
    }

    /// `name Type [OPTIONAL | DEFAULT v]`
    fn field(&mut self) -> Result<Field, String> {
        let name = self.id()?;
        let ty = self.ty().map_err(|e| format!("{name}: {e}"))?;
        let opt = if self.eat_id("OPTIONAL") {
            true
        } else if self.eat_id("DEFAULT") {
            if matches!(self.peek(), Some(Tok::P("{"))) {
                self.skip_braces()?;
            } else {
                self.next();
            }
            true
        } else {
            false
        };
        Ok(Field { name, ty, opt })
    }

    fn seq(&mut self) -> Result<Ty, String> {
        self.expect("{")?;
        let (mut root, mut ext) = (Vec::new(), None::<Vec<Add>>);
        if self.eat("}") {
            return Ok(Ty::Seq { root, ext });
        }
        loop {
            if self.eat("...") {
                if ext.is_some() {
                    return Err("a second extension marker is not supported".into());
                }
                ext = Some(Vec::new());
            } else if self.eat("[[") {
                let mut g = vec![self.field()?];
                while self.eat(",") {
                    g.push(self.field()?);
                }
                self.expect("]]")?;
                ext.as_mut().ok_or("[[ outside the extension")?.push(Add::Group(g));
            } else {
                let f = self.field()?;
                match ext.as_mut() {
                    Some(e) => e.push(Add::One(f)),
                    None => root.push(f),
                }
            }
            if !self.eat(",") {
                break;
            }
        }
        self.expect("}")?;
        Ok(Ty::Seq { root, ext })
    }

    fn choice(&mut self) -> Result<Ty, String> {
        self.expect("{")?;
        let (mut root, mut ext) = (Vec::new(), None::<Vec<(String, Ty)>>);
        loop {
            if self.eat("...") {
                ext = Some(Vec::new());
            } else {
                let group = self.eat("[[");
                loop {
                    let n = self.id()?;
                    let t = self.ty().map_err(|e| format!("{n}: {e}"))?;
                    match ext.as_mut() {
                        Some(e) => e.push((n, t)),
                        None => root.push((n, t)),
                    }
                    if !group || !self.eat(",") {
                        break;
                    }
                }
                if group {
                    self.expect("]]")?;
                }
            }
            if !self.eat(",") {
                break;
            }
        }
        self.expect("}")?;
        Ok(Ty::Choice { root, ext })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_module() {
        let s = Schema::parse(
            "M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
             A ::= SEQUENCE {
                 a   INTEGER (0..maxX-1)     OPTIONAL,  -- Need R
                 b   ENUMERATED {x, y, ...},
                 ...,
                 [[ c BIT STRING (SIZE (6))  OPTIONAL ]]
             }
             SR { P } ::= CHOICE { release NULL, setup P }
             B ::= SEQUENCE (SIZE (1..maxX)) OF SR { A }
             maxX INTEGER ::= 4
             END",
        )
        .unwrap();
        assert_eq!(s.eval(&Ex::C("maxX-1".into())).unwrap(), Some(3));
        let Ty::Seq { root, ext } = &s.get("A").unwrap().1 else { panic!() };
        assert_eq!(root.len(), 2);
        assert!(root[0].opt && !root[1].opt);
        assert!(matches!(&ext.as_ref().unwrap()[0], Add::Group(g) if g[0].name == "c"));
        assert_eq!(s.get("SR").unwrap().0, vec!["P".to_string()]);
    }

    #[test]
    fn nr_rrc_module_parses() {
        let s = Schema::parse(include_str!("../rrc/nr-rrc.asn")).unwrap();
        // every `Name ::=` and `Name { P } ::=` in the module
        assert_eq!(s.types.len(), 736);
        assert!(s.get("SIB1").is_some() && s.get("BCCH-DL-SCH-Message").is_some());
        assert_eq!(s.consts.get("maxPLMN"), Some(&12));
    }
}
