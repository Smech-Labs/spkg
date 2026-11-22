// SPDX-License-Identifier: MIT
//! License texts (SPKG.md §10). Every source package ships its upstream
//! license and notice texts in a `license` subpackage under
//! `usr/share/package-licenses/<name>/`, and every other subpackage of that
//! source package requires `<name>:license`.

use crate::files::{FileEntry, Kind};
use crate::{Control, Error, Result};

/// Name of the subpackage that carries a source package's license texts.
pub const SUBPACKAGE: &str = "license";

/// Where the texts of source package `name` live in the install root.
pub fn texts_dir(name: &str) -> String {
    format!("usr/share/package-licenses/{name}")
}

/// Enforce §10 for one package: what writers must refuse to build and
/// readers must refuse to accept.
pub fn check(control: &Control, files: &[FileEntry]) -> Result<()> {
    let name = &control.name;
    if control.subpackage != SUBPACKAGE {
        let requires_texts = control
            .requires
            .iter()
            .any(|d| d.name == *name && d.subpackage.as_deref() == Some(SUBPACKAGE));
        if !requires_texts {
            return Err(Error::License(format!(
                "{name}:{} does not require {name}:{SUBPACKAGE}",
                control.subpackage
            )));
        }
        return Ok(());
    }
    let dir = texts_dir(name);
    let prefix = format!("{dir}/");
    let parents = ["usr", "usr/share", "usr/share/package-licenses"];
    let mut texts = 0usize;
    for f in files {
        let p = f.path.as_str();
        let allowed = if p == dir || parents.contains(&p) {
            f.kind == Kind::Dir
        } else if p.starts_with(&prefix) {
            matches!(f.kind, Kind::File | Kind::Dir)
        } else {
            false
        };
        if !allowed {
            return Err(Error::License(format!(
                "'{p}': {name}:{SUBPACKAGE} may hold only regular files and directories under {dir}/"
            )));
        }
        if f.kind == Kind::File && f.size > 0 {
            texts += 1;
        }
    }
    if texts == 0 {
        return Err(Error::License(format!("{name}:{SUBPACKAGE} ships no license text under {dir}/")));
    }
    Ok(())
}
