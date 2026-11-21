// SPDX-License-Identifier: MIT
//! Safe extraction (SPKG.md §8.5). All writes go through a `cap_std` Dir,
//! so they resolve beneath the destination root; additionally no parent of
//! an entry may be a symlink or a non-directory. No hooks exist.

use crate::files::{FileEntry, Kind};
use crate::reader::{process_data, Commit, Verified};
use crate::{Error, Result};
use cap_std::fs::{Dir, OpenOptions, Permissions, PermissionsExt};
use rustix::fs::{chownat, AtFlags, Gid, Uid};
use std::io::{self, Read};
use std::rc::Rc;

#[derive(Clone, Debug, Default)]
pub struct ExtractOptions {
    /// Apply manifest uid/gid (needs privileges).
    pub chown: bool,
    /// Replace existing non-directory entries.
    pub overwrite: bool,
}

fn ensure_parents(root: &Dir, path: &str) -> Result<()> {
    let mut idx = 0;
    while let Some(off) = path[idx..].find('/') {
        let anc = &path[..idx + off];
        match root.symlink_metadata(anc) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(Error::UnsafePath(format!("'{anc}' exists and is not a directory"))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                root.create_dir(anc)?;
                root.set_permissions(anc, Permissions::from_mode(0o755))?;
            }
            Err(e) => return Err(e.into()),
        }
        idx += off + 1;
    }
    Ok(())
}

fn owner(root: &Dir, f: &FileEntry, opts: &ExtractOptions) -> Result<()> {
    if opts.chown {
        chownat(root, f.path.as_str(), Some(Uid::from_raw(f.uid)), Some(Gid::from_raw(f.gid)), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(io::Error::from)?;
    }
    Ok(())
}

fn clear_existing(root: &Dir, path: &str, opts: &ExtractOptions) -> Result<()> {
    match root.symlink_metadata(path) {
        Ok(m) if m.is_dir() => Err(Error::UnsafePath(format!("'{path}' exists as a directory"))),
        Ok(_) if opts.overwrite => Ok(root.remove_file(path)?),
        Ok(_) => Err(Error::UnsafePath(format!("'{path}' already exists"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Extract a verified package into `root`. The payload is re-read and every
/// file is written to a temporary name, checked against the manifest hash,
/// and only then renamed into place.
pub fn extract(v: &Verified, root: &Dir, opts: &ExtractOptions) -> Result<()> {
    let root = Rc::new(root.try_clone()?);
    let opts = Rc::new(opts.clone());
    let mut sink = |fe: &FileEntry, r: &mut dyn Read| -> Result<Option<Commit>> {
        ensure_parents(&root, &fe.path)?;
        match fe.kind {
            Kind::Dir => {
                match root.symlink_metadata(&fe.path) {
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => return Err(Error::UnsafePath(format!("'{}' exists and is not a directory", fe.path))),
                    Err(_) => root.create_dir(&fe.path)?,
                }
                owner(&root, fe, &opts)?;
                root.set_permissions(&fe.path, Permissions::from_mode(fe.mode))?;
                Ok(None)
            }
            Kind::File => {
                let (dir, base) = fe.path.rsplit_once('/').map(|(d, b)| (format!("{d}/"), b)).unwrap_or((String::new(), fe.path.as_str()));
                let tmp = format!("{dir}.spkg-tmp-{base}");
                let _ = root.remove_file(&tmp);
                let mut out = root.open_with(&tmp, OpenOptions::new().write(true).create_new(true))?;
                io::copy(r, &mut out)?;
                out.sync_all()?;
                drop(out);
                let (root, opts, fe) = (root.clone(), opts.clone(), fe.clone());
                Ok(Some(Box::new(move || {
                    let tfe = FileEntry { path: tmp.clone(), ..fe.clone() };
                    owner(&root, &tfe, &opts)?;
                    root.set_permissions(&tmp, Permissions::from_mode(fe.mode))?;
                    clear_existing(&root, &fe.path, &opts)?;
                    root.rename(&tmp, &root, &fe.path)?;
                    Ok(())
                })))
            }
            Kind::Symlink => {
                clear_existing(&root, &fe.path, &opts)?;
                root.symlink(fe.link.as_deref().unwrap(), &fe.path)?;
                owner(&root, fe, &opts)?;
                Ok(None)
            }
            Kind::Hardlink => {
                clear_existing(&root, &fe.path, &opts)?;
                root.hard_link(fe.link.as_deref().unwrap(), &root, &fe.path)?;
                Ok(None)
            }
        }
    };
    process_data(&v.path, v.data_offset, v.data_len, &v.files, &v.limits, &mut sink)
}
