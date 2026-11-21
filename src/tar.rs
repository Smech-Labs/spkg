// SPDX-License-Identifier: MIT
//! Canonical ustar (SPKG.md §3). One encoder; the reader re-encodes every
//! header it parses and requires identical bytes, so only canonical
//! archives are accepted.

use crate::files::Kind;
use crate::{fmt_err, Error, Result};
use std::io::{self, Read, Write};

pub const BLOCK: usize = 512;
const PAX_NAME: &str = "././@PaxHeader";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub path: String,
    pub kind: Kind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub link: Option<String>,
}

impl Header {
    pub fn member(name: &str, size: u64) -> Header {
        Header { path: name.into(), kind: Kind::File, mode: 0o644, uid: 0, gid: 0, size, link: None }
    }
}

pub fn padded(n: u64) -> u64 {
    n.div_ceil(BLOCK as u64) * BLOCK as u64
}

/// Smallest ustar prefix that lets the name fit; None when PAX is needed.
fn split_path(p: &str) -> Option<(&str, &str)> {
    if p.len() <= 100 {
        return Some(("", p));
    }
    for (i, b) in p.bytes().enumerate() {
        if b == b'/' {
            let (pre, name) = (&p[..i], &p[i + 1..]);
            if pre.len() > 155 {
                break;
            }
            if !pre.is_empty() && !name.is_empty() && name.len() <= 100 {
                return Some((pre, name));
            }
        }
    }
    None
}

fn octal(field: &mut [u8], v: u64) -> Result<()> {
    let digits = field.len() - 1;
    let s = format!("{:0width$o}", v, width = digits);
    if s.len() > digits {
        return fmt_err(format!("value {v} does not fit a {digits}-digit octal field"));
    }
    field[..digits].copy_from_slice(s.as_bytes());
    field[digits] = 0;
    Ok(())
}

fn put(field: &mut [u8], s: &str) -> Result<()> {
    if s.len() > field.len() {
        return fmt_err(format!("'{s}' is too long for a {}-byte field", field.len()));
    }
    field[..s.len()].copy_from_slice(s.as_bytes());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn raw_header(name: &str, prefix: &str, mode: u32, uid: u32, gid: u32, size: u64, tf: u8, link: &str) -> Result<[u8; BLOCK]> {
    let mut h = [0u8; BLOCK];
    put(&mut h[0..100], name)?;
    octal(&mut h[100..108], mode as u64)?;
    octal(&mut h[108..116], uid as u64)?;
    octal(&mut h[116..124], gid as u64)?;
    octal(&mut h[124..136], size)?;
    octal(&mut h[136..148], 0)?;
    h[156] = tf;
    put(&mut h[157..257], link)?;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    octal(&mut h[329..337], 0)?;
    octal(&mut h[337..345], 0)?;
    put(&mut h[345..500], prefix)?;
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    let s = format!("{:06o}", sum);
    h[148..154].copy_from_slice(s.as_bytes());
    h[154] = 0;
    h[155] = b' ';
    Ok(h)
}

fn pax_record(key: &str, val: &str) -> Vec<u8> {
    let body = format!(" {key}={val}\n");
    let n = body.len();
    let mut total = n + 1;
    while total.to_string().len() + n != total {
        total = n + total.to_string().len();
    }
    format!("{total}{body}").into_bytes()
}

/// Header bytes for one entry (a PAX block first when needed). Content and
/// its padding are written by the caller.
pub fn encode_header(h: &Header) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(BLOCK);
    let link = h.link.as_deref().unwrap_or("");
    let split = split_path(&h.path);
    let pax_link = link.len() > 100;
    let (prefix, name) = split.unwrap_or(("", ""));
    if split.is_none() || pax_link {
        let mut rec = Vec::new();
        if split.is_none() {
            rec.extend(pax_record("path", &h.path));
        }
        if pax_link {
            rec.extend(pax_record("linkpath", link));
        }
        out.extend_from_slice(&raw_header(PAX_NAME, "", 0o644, 0, 0, rec.len() as u64, b'x', "")?);
        let len = rec.len() as u64;
        out.extend(rec);
        out.resize(out.len() + (padded(len) - len) as usize, 0);
    }
    let tlink = if pax_link { "" } else { link };
    out.extend_from_slice(&raw_header(name, prefix, h.mode, h.uid, h.gid, h.size, h.kind.typeflag(), tlink)?);
    Ok(out)
}

pub fn write_entry<W: Write>(w: &mut W, h: &Header, content: Option<&[u8]>) -> Result<()> {
    w.write_all(&encode_header(h)?)?;
    if let Some(c) = content {
        w.write_all(c)?;
        let pad = (padded(c.len() as u64) - c.len() as u64) as usize;
        w.write_all(&vec![0u8; pad])?;
    }
    Ok(())
}

pub fn write_end<W: Write>(w: &mut W) -> Result<()> {
    w.write_all(&[0u8; BLOCK * 2])?;
    Ok(())
}

fn parse_octal(f: &[u8]) -> Result<u64> {
    let digits = &f[..f.len() - 1];
    if f[f.len() - 1] != 0 || !digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
        return fmt_err("malformed octal field");
    }
    Ok(u64::from_str_radix(std::str::from_utf8(digits).unwrap(), 8).unwrap())
}

fn cstr(f: &[u8]) -> Result<String> {
    let end = f.iter().position(|&b| b == 0).unwrap_or(f.len());
    if f[end..].iter().any(|&b| b != 0) {
        return fmt_err("garbage after NUL in a string field");
    }
    String::from_utf8(f[..end].to_vec()).map_err(|_| Error::Format("non-UTF-8 name".into()))
}

/// Strict, streaming reader of canonical ustar.
pub struct TarReader<R: Read> {
    r: R,
    remaining: u64,
    pad: u64,
    pub consumed: u64,
    finished: bool,
}

impl<R: Read> TarReader<R> {
    pub fn new(r: R) -> Self {
        TarReader { r, remaining: 0, pad: 0, consumed: 0, finished: false }
    }

    fn block(&mut self) -> Result<[u8; BLOCK]> {
        let mut b = [0u8; BLOCK];
        self.r.read_exact(&mut b).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => Error::Format("truncated archive".into()),
            _ => Error::Io(e),
        })?;
        self.consumed += BLOCK as u64;
        Ok(b)
    }

    /// Next header, or None at the (verified) end of the archive.
    pub fn next(&mut self) -> Result<Option<Header>> {
        if self.finished {
            return Ok(None);
        }
        if self.remaining != 0 {
            return fmt_err("previous entry content not fully read");
        }
        if self.pad != 0 {
            let mut p = vec![0u8; self.pad as usize];
            self.r.read_exact(&mut p)?;
            self.consumed += self.pad;
            if p.iter().any(|&b| b != 0) {
                return fmt_err("non-zero padding");
            }
            self.pad = 0;
        }
        let mut raw = Vec::with_capacity(BLOCK);
        let mut b = self.block()?;
        if b.iter().all(|&x| x == 0) {
            let b2 = self.block()?;
            if b2.iter().any(|&x| x != 0) {
                return fmt_err("lone zero block");
            }
            let mut extra = [0u8; 1];
            if self.r.read(&mut extra)? != 0 {
                return fmt_err("data after the end-of-archive blocks");
            }
            self.finished = true;
            return Ok(None);
        }
        let (mut pax_path, mut pax_link) = (None, None);
        if b[156] == b'x' {
            raw.extend_from_slice(&b);
            let size = parse_octal(&b[124..136])?;
            if size > 64 * 1024 {
                return fmt_err("oversized PAX header");
            }
            let mut rec = vec![0u8; padded(size) as usize];
            self.r.read_exact(&mut rec)?;
            self.consumed += rec.len() as u64;
            raw.extend_from_slice(&rec);
            let text = std::str::from_utf8(&rec[..size as usize]).map_err(|_| Error::Format("PAX not UTF-8".into()))?;
            let mut rest = text;
            while !rest.is_empty() {
                let sp = rest.find(' ').ok_or_else(|| Error::Format("bad PAX record".into()))?;
                let len: usize = rest[..sp].parse().map_err(|_| Error::Format("bad PAX length".into()))?;
                if len > rest.len() || len <= sp + 1 {
                    return fmt_err("bad PAX length");
                }
                let kv = &rest[sp + 1..len - 1];
                let (k, v) = kv.split_once('=').ok_or_else(|| Error::Format("bad PAX record".into()))?;
                match k {
                    "path" if pax_path.is_none() && pax_link.is_none() => pax_path = Some(v.to_string()),
                    "linkpath" if pax_link.is_none() => pax_link = Some(v.to_string()),
                    _ => return fmt_err(format!("PAX key '{k}' not allowed")),
                }
                rest = &rest[len..];
            }
            b = self.block()?;
        }
        raw.extend_from_slice(&b);
        if &b[257..263] != b"ustar\0" || &b[263..265] != b"00" {
            return fmt_err("not a ustar header");
        }
        let kind = Kind::from_typeflag(b[156]).ok_or_else(|| Error::Format(format!("typeflag {:?} not allowed", b[156] as char)))?;
        let name = cstr(&b[0..100])?;
        let prefix = cstr(&b[345..500])?;
        let path = match pax_path {
            Some(p) => p,
            None if prefix.is_empty() => name,
            None => format!("{prefix}/{name}"),
        };
        let link = match pax_link {
            Some(l) => Some(l),
            None => {
                let l = cstr(&b[157..257])?;
                if l.is_empty() { None } else { Some(l) }
            }
        };
        let h = Header {
            path,
            kind,
            mode: parse_octal(&b[100..108])? as u32,
            uid: parse_octal(&b[108..116])? as u32,
            gid: parse_octal(&b[116..124])? as u32,
            size: parse_octal(&b[124..136])?,
            link,
        };
        if encode_header(&h)? != raw {
            return fmt_err(format!("non-canonical header for '{}'", h.path));
        }
        self.remaining = h.size;
        self.pad = padded(h.size) - h.size;
        Ok(Some(h))
    }

    pub fn into_inner(self) -> R {
        self.r
    }

    /// Reader over the current entry's content.
    pub fn content(&mut self) -> Content<'_, R> {
        Content { t: self }
    }
}

pub struct Content<'a, R: Read> {
    t: &'a mut TarReader<R>,
}

impl<R: Read> Read for Content<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.t.remaining == 0 {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.t.remaining) as usize;
        let got = self.t.r.read(&mut buf[..n])?;
        if got == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated entry"));
        }
        self.t.remaining -= got as u64;
        self.t.consumed += got as u64;
        Ok(got)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_paths_round_trip() {
        let long = format!("{}/{}", "d".repeat(150), "f".repeat(90));
        let huge = "x/".repeat(200) + "end";
        let link = "l".repeat(150);
        for (p, l) in [("usr/bin/a", None), (long.as_str(), None), (huge.as_str(), None), ("usr/lib/s", Some(link.clone()))] {
            let kind = if l.is_some() { Kind::Symlink } else { Kind::File };
            let h = Header { path: p.into(), kind, mode: 0o755, uid: 0, gid: 0, size: 0, link: l };
            let mut buf = Vec::new();
            write_entry(&mut buf, &h, Some(&[])).unwrap();
            write_end(&mut buf).unwrap();
            let mut r = TarReader::new(&buf[..]);
            assert_eq!(r.next().unwrap().unwrap(), h);
            assert!(r.next().unwrap().is_none());
        }
    }

    #[test]
    fn rejects_nonzero_mtime() {
        let h = Header::member("a", 0);
        let mut buf = encode_header(&h).unwrap();
        buf[136] = b'1';
        buf.extend([0u8; 1024]);
        assert!(TarReader::new(&buf[..]).next().is_err());
    }
}
