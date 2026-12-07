// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! A small `--key value` / `--flag` parser for the tools (no crates).

use std::collections::HashMap;

pub struct Args {
    values: HashMap<String, Vec<String>>,
    flags: Vec<String>,
}

impl Args {
    /// Parse `args`; names in `flags` take no value. Unknown names are an
    /// error once `finish` runs, so a typo never passes silently.
    pub fn parse(args: impl IntoIterator<Item = String>, flags: &[&str]) -> Result<Self, String> {
        let (mut values, mut seen_flags) = (HashMap::<String, Vec<String>>::new(), Vec::new());
        let mut it = args.into_iter();
        while let Some(a) = it.next() {
            let name = a.strip_prefix("--").ok_or_else(|| format!("unexpected argument {a:?}"))?;
            if flags.contains(&name) {
                seen_flags.push(name.to_string());
            } else {
                let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
                values.entry(name.to_string()).or_default().push(v);
            }
        }
        Ok(Args { values, flags: seen_flags })
    }

    pub fn flag(&mut self, name: &str) -> bool {
        let had = self.flags.iter().any(|f| f == name);
        self.flags.retain(|f| f != name);
        had
    }

    pub fn opt(&mut self, name: &str) -> Result<Option<String>, String> {
        match self.values.remove(name) {
            None => Ok(None),
            Some(mut v) if v.len() == 1 => Ok(v.pop()),
            Some(_) => Err(format!("--{name} given more than once")),
        }
    }

    pub fn req(&mut self, name: &str) -> Result<String, String> {
        self.opt(name)?.ok_or_else(|| format!("--{name} is required"))
    }

    pub fn all(&mut self, name: &str) -> Vec<String> {
        self.values.remove(name).unwrap_or_default()
    }

    pub fn num<T: std::str::FromStr>(&mut self, name: &str, default: T) -> Result<T, String> {
        match self.opt(name)? {
            None => Ok(default),
            Some(v) => parse_num(&v).ok_or_else(|| format!("--{name} {v:?} is not a number")),
        }
    }

    /// Error on anything not consumed.
    pub fn finish(self) -> Result<(), String> {
        let mut left: Vec<_> = self.values.keys().chain(self.flags.iter()).map(|k| format!("--{k}")).collect();
        left.sort();
        if left.is_empty() {
            Ok(())
        } else {
            Err(format!("unknown argument(s): {}", left.join(" ")))
        }
    }
}

/// Integers and floats; floats such as `11.52e6` are accepted for integer
/// targets when they are whole.
pub fn parse_num<T: std::str::FromStr>(v: &str) -> Option<T> {
    v.parse().ok().or_else(|| {
        let f: f64 = v.parse().ok()?;
        (f.fract() == 0.0 && f >= 0.0).then(|| format!("{f:.0}").parse().ok()).flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn values_flags_and_leftovers() {
        let mut p = Args::parse(a("--dl x --idle --meta a=1 --meta b=2 --ms 2000"), &["idle"]).unwrap();
        assert_eq!(p.req("dl").unwrap(), "x");
        assert!(p.flag("idle"));
        assert_eq!(p.all("meta"), vec!["a=1", "b=2"]);
        assert_eq!(p.num::<u64>("ms", 0).unwrap(), 2000);
        assert_eq!(p.num::<u64>("skip", 7).unwrap(), 7);
        p.finish().unwrap();
        let p = Args::parse(a("--oops 1"), &[]).unwrap();
        assert!(p.finish().unwrap_err().contains("--oops"));
        assert!(Args::parse(a("--dl"), &[]).is_err());
        assert!(Args::parse(a("stray"), &[]).is_err());
    }

    #[test]
    fn numbers() {
        assert_eq!(parse_num::<u64>("11.52e6"), Some(11_520_000));
        assert_eq!(parse_num::<u64>("1.5"), None);
        assert_eq!(parse_num::<f64>("1.5"), Some(1.5));
    }
}
