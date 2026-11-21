// SPDX-License-Identifier: MIT
//! Read-only support for legacy v0 packages (as written by smechdeploy's
//! `_emit_spkg`): outer tar of `control.tar.xz` + `data.tar.xz`. Only for
//! the explicit legacy path; v1 channels never accept v0.

use crate::{Error, Result};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct LegacyPackage {
    pub control: BTreeMap<String, String>,
    /// path -> hex sha256, regular files only
    pub sha256sums: BTreeMap<String, String>,
    pub entries: usize,
}

fn norm(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.trim_start_matches("./").trim_end_matches('/').to_string()
}

/// Read a v0 package and check every regular payload file against
/// `sha256sums`.
pub fn read_v0(path: &Path) -> Result<LegacyPackage> {
    let mut outer = tar::Archive::new(File::open(path)?);
    let (mut control, mut sums, mut data) = (None, None, None);
    let mut ctl_raw = Vec::new();
    for e in outer.entries()? {
        let mut e = e?;
        let name = norm(&e.path()?);
        let mut buf = Vec::new();
        e.read_to_end(&mut buf)?;
        match name.as_str() {
            "control.tar.xz" => ctl_raw = buf,
            "data.tar.xz" => data = Some(buf),
            _ => return Err(Error::Format(format!("unexpected v0 member '{name}'"))),
        }
    }
    let mut ct = tar::Archive::new(xz2::read::XzDecoder::new(&ctl_raw[..]));
    for e in ct.entries()? {
        let mut e = e?;
        let name = norm(&e.path()?);
        let mut s = String::new();
        match name.as_str() {
            "control" => {
                e.read_to_string(&mut s)?;
                control = Some(s);
            }
            "sha256sums" => {
                e.read_to_string(&mut s)?;
                sums = Some(s);
            }
            _ => {}
        }
    }
    let control_text = control.ok_or_else(|| Error::Format("v0 control missing".into()))?;
    let mut cmap = BTreeMap::new();
    for line in control_text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            cmap.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let mut smap = BTreeMap::new();
    for line in sums.unwrap_or_default().lines() {
        if let Some((h, p)) = line.split_once("  ") {
            smap.insert(p.trim_start_matches("./").to_string(), h.to_string());
        }
    }
    let data = data.ok_or_else(|| Error::Format("v0 data.tar.xz missing".into()))?;
    let mut dt = tar::Archive::new(xz2::read::XzDecoder::new(&data[..]));
    let mut entries = 0;
    let mut checked = 0;
    for e in dt.entries()? {
        let mut e = e?;
        entries += 1;
        if e.header().entry_type().is_file() {
            let name = norm(&e.path()?);
            let mut h = crate::HashW::default();
            io::copy(&mut e, &mut h)?;
            if let Some(want) = smap.get(&name) {
                if hex::encode(h.finish()) != *want {
                    return Err(Error::Mismatch(format!("v0 '{name}': hash differs from sha256sums")));
                }
                checked += 1;
            }
        }
    }
    if checked != smap.len() {
        return Err(Error::Mismatch(format!("v0: {} of {} sha256sums entries found in data", checked, smap.len())));
    }
    Ok(LegacyPackage { control: cmap, sha256sums: smap, entries })
}
