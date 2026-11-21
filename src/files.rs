// SPDX-License-Identifier: MIT
//! The typed files manifest (SPKG.md §5) and path rules.

use crate::{Error, Result};
use std::collections::HashSet;
use unicode_normalization::is_nfc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Hardlink,
    Symlink,
    Dir,
}

impl Kind {
    pub fn typeflag(self) -> u8 {
        match self {
            Kind::File => b'0',
            Kind::Hardlink => b'1',
            Kind::Symlink => b'2',
            Kind::Dir => b'5',
        }
    }
    pub fn from_typeflag(t: u8) -> Option<Kind> {
        Some(match t {
            b'0' => Kind::File,
            b'1' => Kind::Hardlink,
            b'2' => Kind::Symlink,
            b'5' => Kind::Dir,
            _ => return None,
        })
    }
    fn code(self) -> char {
        match self {
            Kind::File => 'f',
            Kind::Hardlink => 'h',
            Kind::Symlink => 'l',
            Kind::Dir => 'd',
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// Relative to the install root, no leading or trailing '/'.
    pub path: String,
    pub kind: Kind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Content size; 0 for everything but regular files.
    pub size: u64,
    /// Regular files only.
    pub sha256: Option<[u8; 32]>,
    /// Symlink target, or the hardlink's target path.
    pub link: Option<String>,
}

pub fn validate_path(p: &str, max_len: usize) -> Result<()> {
    let bad = |why: &str| Err(Error::UnsafePath(format!("'{p}': {why}")));
    if p.is_empty() || p.len() > max_len {
        return bad("empty or too long");
    }
    if p.starts_with('/') || p.ends_with('/') {
        return bad("leading or trailing '/'");
    }
    if p.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return bad("control character");
    }
    if !is_nfc(p) {
        return bad("not NFC");
    }
    for c in p.split('/') {
        if c.is_empty() || c == "." || c == ".." {
            return bad("empty, '.' or '..' component");
        }
    }
    Ok(())
}

/// Statelessness gate: packages never ship /etc or /var.
pub fn check_stateless(p: &str) -> Result<()> {
    let first = p.split('/').next().unwrap_or("");
    if first == "etc" || first == "var" {
        return Err(Error::Stateless(format!("'{p}' is under /{first}")));
    }
    Ok(())
}

/// Whole-manifest rules: sorted strictly, valid paths, statelessness, no
/// entry beneath one of the package's own symlinks, hardlinks point at an
/// earlier regular file, per-kind field rules.
pub fn check_manifest(files: &[FileEntry], max_path: usize) -> Result<()> {
    let mut symlinks: HashSet<&str> = HashSet::new();
    let mut regular: HashSet<&str> = HashSet::new();
    let mut prev: Option<&str> = None;
    for f in files {
        validate_path(&f.path, max_path)?;
        check_stateless(&f.path)?;
        if let Some(p) = prev {
            if p.as_bytes() >= f.path.as_bytes() {
                return Err(Error::Metadata(format!("files not strictly sorted at '{}'", f.path)));
            }
        }
        prev = Some(&f.path);
        let mut anc = f.path.as_str();
        while let Some(i) = anc.rfind('/') {
            anc = &anc[..i];
            if symlinks.contains(anc) {
                return Err(Error::Stateless(format!("'{}' is beneath the package symlink '{anc}'", f.path)));
            }
        }
        if f.mode & !0o7777 != 0 {
            return Err(Error::Metadata(format!("'{}': mode {:o} has non-permission bits", f.path, f.mode)));
        }
        let ok = match f.kind {
            Kind::File => f.sha256.is_some() && f.link.is_none(),
            Kind::Dir => f.size == 0 && f.sha256.is_none() && f.link.is_none(),
            Kind::Symlink => f.size == 0 && f.sha256.is_none() && f.link.as_deref().is_some_and(|l| !l.is_empty() && l != "-"),
            Kind::Hardlink => f.size == 0 && f.sha256.is_none() && f.link.is_some(),
        };
        if !ok {
            return Err(Error::Metadata(format!("'{}': fields do not fit its type", f.path)));
        }
        if let Some(l) = &f.link {
            if l.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(Error::Metadata(format!("'{}': control character in link", f.path)));
            }
        }
        match f.kind {
            Kind::Symlink => {
                symlinks.insert(&f.path);
            }
            Kind::File => {
                regular.insert(&f.path);
            }
            Kind::Hardlink => {
                let t = f.link.as_deref().unwrap();
                validate_path(t, max_path)?;
                check_stateless(t)?;
                if !regular.contains(t) {
                    return Err(Error::Metadata(format!("hardlink '{}' -> '{t}' must name an earlier regular file", f.path)));
                }
            }
            Kind::Dir => {}
        }
    }
    Ok(())
}

pub fn encode_manifest(files: &[FileEntry]) -> String {
    let mut s = String::new();
    for f in files {
        let sha = f.sha256.map(hex::encode).unwrap_or_else(|| "-".into());
        let link = f.link.clone().unwrap_or_else(|| "-".into());
        s.push_str(&format!(
            "{}\t{}\t{:04o}\t{}\t{}\t{}\t{}\t{}\n",
            f.path,
            f.kind.code(),
            f.mode,
            f.uid,
            f.gid,
            f.size,
            sha,
            link
        ));
    }
    s
}

pub fn parse_manifest(text: &str) -> Result<Vec<FileEntry>> {
    let bad = |l: &str| Error::Metadata(format!("bad files line: {l:?}"));
    let mut out = Vec::new();
    for line in text.lines() {
        let c: Vec<&str> = line.split('\t').collect();
        if c.len() != 8 {
            return Err(bad(line));
        }
        let kind = match c[1] {
            "f" => Kind::File,
            "h" => Kind::Hardlink,
            "l" => Kind::Symlink,
            "d" => Kind::Dir,
            _ => return Err(bad(line)),
        };
        let sha256 = if c[6] == "-" {
            None
        } else {
            let v = hex::decode(c[6]).map_err(|_| bad(line))?;
            Some(<[u8; 32]>::try_from(v.as_slice()).map_err(|_| bad(line))?)
        };
        out.push(FileEntry {
            path: c[0].into(),
            kind,
            mode: u32::from_str_radix(c[2], 8).map_err(|_| bad(line))?,
            uid: c[3].parse().map_err(|_| bad(line))?,
            gid: c[4].parse().map_err(|_| bad(line))?,
            size: c[5].parse().map_err(|_| bad(line))?,
            sha256,
            link: if c[7] == "-" { None } else { Some(c[7].into()) },
        });
    }
    if encode_manifest(&out) != text {
        return Err(Error::Metadata("files manifest is not canonical".into()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(path: &str, kind: Kind, link: Option<&str>) -> FileEntry {
        FileEntry {
            path: path.into(),
            kind,
            mode: 0o644,
            uid: 0,
            gid: 0,
            size: 0,
            sha256: if kind == Kind::File { Some([0; 32]) } else { None },
            link: link.map(Into::into),
        }
    }

    #[test]
    fn gate_rejects_etc_var_and_symlink_escape() {
        assert!(check_manifest(&[f("etc/passwd", Kind::File, None)], 4096).is_err());
        assert!(check_manifest(&[f("var/lib/x", Kind::File, None)], 4096).is_err());
        let esc = [f("usr/x", Kind::Symlink, Some("/etc")), f("usr/x/passwd", Kind::File, None)];
        assert!(matches!(check_manifest(&esc, 4096), Err(Error::Stateless(_))));
        let hl = [f("usr/a", Kind::File, None), f("usr/b", Kind::Hardlink, Some("etc/shadow"))];
        assert!(check_manifest(&hl, 4096).is_err());
        let ok = [f("usr/a", Kind::File, None), f("usr/b", Kind::Hardlink, Some("usr/a")), f("usr/c", Kind::Symlink, Some("/etc/foo"))];
        check_manifest(&ok, 4096).unwrap();
    }

    #[test]
    fn manifest_round_trip_and_paths() {
        let m = [f("usr", Kind::Dir, None), f("usr/a", Kind::File, None)];
        let t = encode_manifest(&m);
        assert_eq!(parse_manifest(&t).unwrap(), m);
        for p in ["/abs", "a/../b", "a//b", "a/./b", "trail/", ""] {
            assert!(validate_path(p, 4096).is_err(), "{p}");
        }
        assert!(validate_path("cafe\u{301}", 4096).is_err());
    }
}
