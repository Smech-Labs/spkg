// SPDX-License-Identifier: MIT
//! The `control` file (SPKG.md §4): fixed keys in a fixed order.

use crate::{Error, Result};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Lt,
    Le,
    Eq,
    Ge,
    Gt,
}

impl Op {
    fn as_str(self) -> &'static str {
        match self {
            Op::Lt => "<",
            Op::Le => "<=",
            Op::Eq => "=",
            Op::Ge => ">=",
            Op::Gt => ">",
        }
    }
}

/// `name[:subpackage] [(op version[-release])]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dep {
    pub name: String,
    pub subpackage: Option<String>,
    pub constraint: Option<(Op, String)>,
}

impl fmt::Display for Dep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        if let Some(s) = &self.subpackage {
            write!(f, ":{s}")?;
        }
        if let Some((op, v)) = &self.constraint {
            write!(f, " ({} {v})", op.as_str())?;
        }
        Ok(())
    }
}

pub fn valid_name(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"+._-".contains(&c))
        && s.len() <= 128
}

pub fn valid_version(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b".+~_-".contains(&c))
}

impl std::str::FromStr for Dep {
    type Err = Error;
    fn from_str(s: &str) -> Result<Dep> {
        let bad = || Error::Metadata(format!("bad dependency '{s}'"));
        let (head, constraint) = match s.split_once(" (") {
            Some((h, rest)) => {
                let inner = rest.strip_suffix(')').ok_or_else(bad)?;
                let (op, v) = inner.split_once(' ').ok_or_else(bad)?;
                let op = match op {
                    "<" => Op::Lt,
                    "<=" => Op::Le,
                    "=" => Op::Eq,
                    ">=" => Op::Ge,
                    ">" => Op::Gt,
                    _ => return Err(bad()),
                };
                if !valid_version(v) {
                    return Err(bad());
                }
                (h, Some((op, v.to_string())))
            }
            None => (s, None),
        };
        let (name, sub) = match head.split_once(':') {
            Some((n, sp)) => (n, Some(sp)),
            None => (head, None),
        };
        if !valid_name(name) || sub.is_some_and(|sp| !valid_name(sp)) {
            return Err(bad());
        }
        let d = Dep { name: name.into(), subpackage: sub.map(Into::into), constraint };
        if d.to_string() != s {
            return Err(bad());
        }
        Ok(d)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum StateMigration {
    #[default]
    TwoWay,
    OneWay,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Control {
    pub name: String,
    pub subpackage: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub target: String,
    pub requires: Vec<Dep>,
    pub provides: Vec<Dep>,
    pub conflicts: Vec<Dep>,
    pub drops: Vec<Dep>,
    pub multi_install: bool,
    pub state_migration: StateMigration,
    pub license: String,
    pub source_sospkg: String,
    pub built_by: String,
    pub description: String,
    pub homepage: String,
    pub summary: String,
}

const KEYS: [&str; 18] = [
    "name", "subpackage", "version", "release", "arch", "target", "requires", "provides", "conflicts", "drops",
    "multi-install", "state-migration", "license", "source-sospkg", "built-by", "description", "homepage", "summary",
];

fn list(v: &[Dep]) -> String {
    v.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ")
}

fn parse_list(s: &str) -> Result<Vec<Dep>> {
    if s.is_empty() {
        return Ok(vec![]);
    }
    s.split(", ").map(str::parse).collect()
}

impl Control {
    /// Canonical file name of the archive this control describes.
    pub fn file_name(&self) -> String {
        format!("{}-{}-{}-{}.{}.spkg", self.name, self.subpackage, self.version, self.release, self.arch)
    }

    pub fn validate(&self) -> Result<()> {
        let bad = |k: &str| Err(Error::Metadata(format!("invalid '{k}'")));
        if !valid_name(&self.name) {
            return bad("name");
        }
        if !valid_name(&self.subpackage) {
            return bad("subpackage");
        }
        if !valid_version(&self.version) || self.version.contains('-') {
            return bad("version");
        }
        if !valid_name(&self.arch) {
            return bad("arch");
        }
        if self.target.is_empty() || !self.target.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
            return bad("target");
        }
        for (k, v) in [("license", &self.license), ("source-sospkg", &self.source_sospkg), ("built-by", &self.built_by),
            ("description", &self.description), ("homepage", &self.homepage), ("summary", &self.summary)] {
            if v.contains('\n') || v.trim() != v.as_str() {
                return bad(k);
            }
        }
        if self.license.is_empty() {
            return bad("license");
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<String> {
        self.validate()?;
        let vals = [
            self.name.clone(),
            self.subpackage.clone(),
            self.version.clone(),
            self.release.to_string(),
            self.arch.clone(),
            self.target.clone(),
            list(&self.requires),
            list(&self.provides),
            list(&self.conflicts),
            list(&self.drops),
            if self.multi_install { "yes" } else { "no" }.into(),
            match self.state_migration {
                StateMigration::TwoWay => "two-way",
                StateMigration::OneWay => "one-way",
            }
            .into(),
            self.license.clone(),
            self.source_sospkg.clone(),
            self.built_by.clone(),
            self.description.clone(),
            self.homepage.clone(),
            self.summary.clone(),
        ];
        let mut s = String::new();
        for (k, v) in KEYS.iter().zip(vals) {
            if v.is_empty() {
                s.push_str(&format!("{k}:\n"));
            } else {
                s.push_str(&format!("{k}: {v}\n"));
            }
        }
        Ok(s)
    }

    pub fn parse(text: &str) -> Result<Control> {
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() != KEYS.len() {
            return Err(Error::Metadata("control must have exactly the v1 keys".into()));
        }
        let mut v: Vec<String> = Vec::new();
        for (line, key) in lines.iter().zip(KEYS) {
            let rest = line.strip_prefix(key).and_then(|r| r.strip_prefix(':')).ok_or_else(|| Error::Metadata(format!("expected key '{key}'")))?;
            v.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
        }
        let c = Control {
            name: v[0].clone(),
            subpackage: v[1].clone(),
            version: v[2].clone(),
            release: v[3].parse().map_err(|_| Error::Metadata("bad release".into()))?,
            arch: v[4].clone(),
            target: v[5].clone(),
            requires: parse_list(&v[6])?,
            provides: parse_list(&v[7])?,
            conflicts: parse_list(&v[8])?,
            drops: parse_list(&v[9])?,
            multi_install: match v[10].as_str() {
                "yes" => true,
                "no" => false,
                _ => return Err(Error::Metadata("bad multi-install".into())),
            },
            state_migration: match v[11].as_str() {
                "two-way" => StateMigration::TwoWay,
                "one-way" => StateMigration::OneWay,
                _ => return Err(Error::Metadata("bad state-migration".into())),
            },
            license: v[12].clone(),
            source_sospkg: v[13].clone(),
            built_by: v[14].clone(),
            description: v[15].clone(),
            homepage: v[16].clone(),
            summary: v[17].clone(),
        };
        if c.encode()? != text {
            return Err(Error::Metadata("control is not canonical".into()));
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deps_and_round_trip() {
        for s in ["glibc", "gcc:libs", "zlib:dev (>= 1.3.1-2)", "a (< 2)"] {
            assert_eq!(s.parse::<Dep>().unwrap().to_string(), s);
        }
        for s in ["Glibc", "a (=> 1)", "a  (= 1)", "a:"] {
            assert!(s.parse::<Dep>().is_err(), "{s}");
        }
        let c = Control {
            name: "zlib".into(),
            subpackage: "main".into(),
            version: "1.3.1".into(),
            release: 1,
            arch: "x86_64".into(),
            target: "x86_64-ssincl-linux-gnu".into(),
            requires: vec!["glibc (>= 2.42)".parse().unwrap()],
            license: "Zlib".into(),
            ..Default::default()
        };
        let t = c.encode().unwrap();
        assert_eq!(Control::parse(&t).unwrap(), c);
    }
}
