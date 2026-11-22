// SPDX-License-Identifier: MIT
//! Deterministic `.spkg` v1 writer (SPKG.md §3, §6).

use crate::control::Control;
use crate::files::{check_manifest, encode_manifest, FileEntry, Kind};
use crate::tar::{encode_header, padded, write_end, write_entry, Header, BLOCK};
use crate::{sha256, Error, Result, SPKG_VERSION, ZSTD_LEVEL};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The 3-member outer tar (no SIGNATURE yet) and its member digests:
/// sha256 of `spkg-version`, `control.tar.zst`, `data.tar.zst`.
#[derive(Debug, Clone)]
pub struct UnsignedArchive {
    pub path: PathBuf,
    pub hashes: [[u8; 32]; 3],
}

type OwnerFn = Box<dyn Fn(&str) -> (u32, u32)>;

pub struct Writer {
    owner: OwnerFn,
    max_path: usize,
}

impl Default for Writer {
    fn default() -> Self {
        Writer { owner: Box::new(|_| (0, 0)), max_path: 4096 }
    }
}

pub(crate) fn zstd_encoder<W: Write>(w: W, size: u64) -> io::Result<zstd::stream::write::Encoder<'static, W>> {
    let mut e = zstd::stream::write::Encoder::new(w, ZSTD_LEVEL)?;
    e.include_checksum(true)?;
    e.include_contentsize(true)?;
    e.include_dictid(false)?;
    e.set_pledged_src_size(Some(size))?;
    Ok(e)
}

fn hash_file(p: &Path) -> Result<([u8; 32], u64)> {
    let mut f = File::open(p)?;
    let mut h = crate::HashW::default();
    let n = io::copy(&mut f, &mut h)?;
    Ok((h.finish(), n))
}

fn walk(base: &Path, rel: &str, out: &mut Vec<String>) -> Result<()> {
    let dir = if rel.is_empty() { base.to_path_buf() } else { base.join(rel) };
    for e in fs::read_dir(&dir)? {
        let e = e?;
        let name = e.file_name().into_string().map_err(|n| Error::UnsafePath(format!("non-UTF-8 name {n:?}")))?;
        let p = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        let m = fs::symlink_metadata(base.join(&p))?;
        out.push(p.clone());
        if m.is_dir() {
            walk(base, &p, out)?;
        }
    }
    Ok(())
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Map a path to (uid, gid). Default: everything 0:0.
    pub fn with_owner(mut self, f: impl Fn(&str) -> (u32, u32) + 'static) -> Self {
        self.owner = Box::new(f);
        self
    }

    /// Walk `root` and build the files manifest (sorted, hashed).
    pub fn scan(&self, root: &Path) -> Result<Vec<FileEntry>> {
        let mut paths = Vec::new();
        walk(root, "", &mut paths)?;
        paths.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let mut seen: HashMap<(u64, u64), String> = HashMap::new();
        let mut files = Vec::with_capacity(paths.len());
        for p in paths {
            let full = root.join(&p);
            let m = fs::symlink_metadata(&full)?;
            let (uid, gid) = (self.owner)(&p);
            let mode = m.mode() & 0o7777;
            let ft = m.file_type();
            let mut e = FileEntry { path: p.clone(), kind: Kind::Dir, mode, uid, gid, size: 0, sha256: None, link: None };
            if ft.is_dir() {
            } else if ft.is_symlink() {
                let t = fs::read_link(&full)?;
                let t = t.into_os_string().into_string().map_err(|t| Error::UnsafePath(format!("non-UTF-8 symlink target {t:?}")))?;
                e.kind = Kind::Symlink;
                e.mode = 0o777;
                e.link = Some(t);
            } else if ft.is_file() {
                if m.nlink() > 1 {
                    if let Some(first) = seen.get(&(m.dev(), m.ino())) {
                        e.kind = Kind::Hardlink;
                        e.link = Some(first.clone());
                        files.push(e);
                        continue;
                    }
                    seen.insert((m.dev(), m.ino()), p.clone());
                }
                let (h, n) = hash_file(&full)?;
                e.kind = Kind::File;
                e.size = n;
                e.sha256 = Some(h);
            } else {
                return Err(Error::UnsafePath(format!("'{p}': special files are not packaged")));
            }
            files.push(e);
        }
        check_manifest(&files, self.max_path)?;
        Ok(files)
    }

    /// Build the unsigned archive for the tree at `root` into `out`.
    pub fn build(&self, control: &Control, root: &Path, out: &Path) -> Result<UnsignedArchive> {
        let files = self.scan(root)?;
        self.build_from(control, &files, root, out)
    }

    pub fn build_from(&self, control: &Control, files: &[FileEntry], root: &Path, out: &Path) -> Result<UnsignedArchive> {
        check_manifest(files, self.max_path)?;
        crate::license::check(control, files)?;
        let ctext = control.encode()?;
        let mtext = encode_manifest(files);

        // control.tar.zst
        let mut ctar = Vec::new();
        write_entry(&mut ctar, &Header::member("control", ctext.len() as u64), Some(ctext.as_bytes()))?;
        write_entry(&mut ctar, &Header::member("files", mtext.len() as u64), Some(mtext.as_bytes()))?;
        write_end(&mut ctar)?;
        let mut cz = zstd_encoder(Vec::new(), ctar.len() as u64)?;
        cz.write_all(&ctar)?;
        let cz = cz.finish()?;

        // data.tar.zst (size known up front so the frame carries it)
        let headers: Vec<(Header, Vec<u8>)> = files
            .iter()
            .map(|f| {
                let h = Header { path: f.path.clone(), kind: f.kind, mode: f.mode, uid: f.uid, gid: f.gid, size: f.size, link: f.link.clone() };
                let b = encode_header(&h)?;
                Ok((h, b))
            })
            .collect::<Result<_>>()?;
        let tar_size: u64 = headers.iter().map(|(h, b)| b.len() as u64 + padded(h.size)).sum::<u64>() + 2 * BLOCK as u64;
        let tmp_data = out.with_extension("data.tmp");
        {
            let f = BufWriter::new(File::create(&tmp_data)?);
            let mut z = zstd_encoder(f, tar_size)?;
            for ((h, b), fe) in headers.iter().zip(files) {
                z.write_all(b)?;
                if fe.kind == Kind::File {
                    let mut src = File::open(root.join(&fe.path))?;
                    let mut hasher = Sha256::new();
                    let mut buf = vec![0u8; 1 << 20];
                    let mut n = 0u64;
                    loop {
                        let k = src.read(&mut buf)?;
                        if k == 0 {
                            break;
                        }
                        n += k as u64;
                        if n > h.size {
                            break;
                        }
                        hasher.update(&buf[..k]);
                        z.write_all(&buf[..k])?;
                    }
                    if n != h.size || hasher.finalize().as_slice() != fe.sha256.unwrap().as_slice() {
                        return Err(Error::Mismatch(format!("'{}' changed while packaging", fe.path)));
                    }
                    z.write_all(&vec![0u8; (padded(h.size) - h.size) as usize])?;
                }
            }
            write_end(&mut z)?;
            z.finish()?.flush()?;
        }

        // outer tar, written next to `out` and renamed into place
        let tmp_out = out.with_extension("spkg.tmp");
        let vhash = sha256(SPKG_VERSION);
        let chash = sha256(&cz);
        let dhash;
        {
            let mut o = BufWriter::new(File::create(&tmp_out)?);
            write_entry(&mut o, &Header::member("spkg-version", SPKG_VERSION.len() as u64), Some(SPKG_VERSION))?;
            write_entry(&mut o, &Header::member("control.tar.zst", cz.len() as u64), Some(&cz))?;
            let mut d = File::open(&tmp_data)?;
            let dlen = d.seek(io::SeekFrom::End(0))?;
            d.rewind()?;
            o.write_all(&encode_header(&Header::member("data.tar.zst", dlen))?)?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let k = d.read(&mut buf)?;
                if k == 0 {
                    break;
                }
                hasher.update(&buf[..k]);
                o.write_all(&buf[..k])?;
            }
            o.write_all(&vec![0u8; (padded(dlen) - dlen) as usize])?;
            write_end(&mut o)?;
            o.flush()?;
            o.get_ref().sync_all()?;
            let mut a = [0u8; 32];
            a.copy_from_slice(&hasher.finalize());
            dhash = a;
        }
        fs::remove_file(&tmp_data)?;
        fs::rename(&tmp_out, out)?;
        Ok(UnsignedArchive { path: out.to_path_buf(), hashes: [vhash, chash, dhash] })
    }
}
