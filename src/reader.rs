// SPDX-License-Identifier: MIT
//! Verifying reader (SPKG.md §8). Nothing is extracted from an archive
//! until `Reader::open` has returned `Verified`.

use crate::control::Control;
use crate::files::{check_manifest, parse_manifest, FileEntry, Kind};
use crate::sign::Keyset;
use crate::tar::{Header, TarReader};
use crate::{fmt_err, Error, Result, MEMBERS, SPKG_VERSION, ZSTD_WINDOW_LOG_MAX};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_outer: u64,
    pub max_control: u64,
    pub max_decompressed: u64,
    /// decompressed <= max_ratio * compressed + 1 MiB
    pub max_ratio: u64,
    pub max_entries: usize,
    pub max_path: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_outer: 8 << 30,
            max_control: 64 << 20,
            max_decompressed: 32 << 30,
            max_ratio: 250,
            max_entries: 2_000_000,
            max_path: 4096,
        }
    }
}

#[derive(Clone, Default)]
pub struct Policy {
    pub keys: Keyset,
}

#[derive(Clone, Debug)]
pub struct Verified {
    pub path: PathBuf,
    pub control: Control,
    pub files: Vec<FileEntry>,
    /// Key id of the authorized signer.
    pub signer: String,
    /// sha256 of the complete archive file (what TUF and indexes bind).
    pub archive_sha256: [u8; 32],
    pub archive_len: u64,
    pub(crate) data_offset: u64,
    pub(crate) data_len: u64,
    pub(crate) limits: Limits,
}

pub struct Reader;

struct Counting<R> {
    r: R,
    n: u64,
    max: u64,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.r.read(buf)?;
        self.n += k as u64;
        if self.n > self.max {
            return Err(io::Error::other("decompressed size limit exceeded"));
        }
        Ok(k)
    }
}

pub(crate) struct Hashing<'a, R: Read> {
    pub r: &'a mut R,
    pub h: Sha256,
}

impl<R: Read> Read for Hashing<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.r.read(buf)?;
        self.h.update(&buf[..k]);
        Ok(k)
    }
}

fn limit_err(e: Error) -> Error {
    match e {
        Error::Io(ref io) if io.to_string().contains("limit exceeded") => Error::Limit(io.to_string()),
        e => e,
    }
}

pub(crate) type Commit = Box<dyn FnOnce() -> Result<()>>;

/// Walk the data member in lockstep with the manifest. For every entry the
/// sink gets a reader over its content; a file's commit only runs after its
/// content matched the manifest hash.
pub(crate) fn process_data(
    path: &Path,
    offset: u64,
    len: u64,
    files: &[FileEntry],
    limits: &Limits,
    sink: &mut dyn FnMut(&FileEntry, &mut dyn Read) -> Result<Option<Commit>>,
) -> Result<()> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let take = BufReader::new(f.take(len));
    let mut dec = zstd::stream::read::Decoder::with_buffer(take)?.single_frame();
    dec.window_log_max(ZSTD_WINDOW_LOG_MAX)?;
    let max = limits.max_decompressed.min(limits.max_ratio.saturating_mul(len).saturating_add(1 << 20));
    let mut t = TarReader::new(Counting { r: dec, n: 0, max });
    let mut run = |t: &mut TarReader<_>| -> Result<()> {
        for fe in files {
            let h = t.next()?.ok_or_else(|| Error::Mismatch(format!("payload ends before '{}'", fe.path)))?;
            let want = Header { path: fe.path.clone(), kind: fe.kind, mode: fe.mode, uid: fe.uid, gid: fe.gid, size: fe.size, link: fe.link.clone() };
            if h != want {
                return Err(Error::Mismatch(format!("payload entry '{}' differs from the manifest entry '{}'", h.path, fe.path)));
            }
            let mut content = t.content();
            let mut hr = Hashing { r: &mut content, h: Sha256::new() };
            let commit = sink(fe, &mut hr)?;
            io::copy(&mut hr, &mut io::sink())?;
            if fe.kind == Kind::File && hr.h.finalize().as_slice() != fe.sha256.unwrap().as_slice() {
                return Err(Error::Mismatch(format!("'{}': content hash differs", fe.path)));
            }
            if let Some(c) = commit {
                c()?;
            }
        }
        if t.next()?.is_some() {
            return Err(Error::Mismatch("payload has entries the manifest does not list".into()));
        }
        Ok(())
    };
    run(&mut t).map_err(limit_err)?;
    let take = t.into_inner().r.finish();
    if !take.buffer().is_empty() || take.into_inner().limit() != 0 {
        return fmt_err("bytes after the zstd frame in data.tar.zst");
    }
    Ok(())
}

impl Reader {
    pub fn open(path: &Path, limits: &Limits, policy: &Policy) -> Result<Verified> {
        let archive_len = std::fs::metadata(path)?.len();
        if archive_len > limits.max_outer {
            return Err(Error::Limit(format!("archive is {archive_len} bytes")));
        }

        // Pass 1: outer structure, member hashes, signature. No decompression.
        let mut t = TarReader::new(BufReader::new(File::open(path)?));
        let mut hashes = [[0u8; 32]; 3];
        let mut control_z = Vec::new();
        let mut sig = Vec::new();
        let (mut data_offset, mut data_len) = (0, 0);
        for (i, want) in MEMBERS.iter().enumerate() {
            let h = t.next()?.ok_or_else(|| Error::Format(format!("missing member '{want}'")))?;
            if i == 0 && h.path == "control.tar.xz" {
                return Err(Error::LegacyV0);
            }
            if h.path != *want || h != Header::member(want, h.size) {
                return fmt_err(format!("member {} must be '{want}' (mode 0644, 0:0), found '{}'", i + 1, h.path));
            }
            match i {
                0 => {
                    let mut v = Vec::new();
                    t.content().read_to_end(&mut v)?;
                    if v != SPKG_VERSION {
                        return fmt_err("unsupported spkg-version");
                    }
                    hashes[0] = crate::sha256(&v);
                }
                1 => {
                    if h.size > limits.max_control {
                        return Err(Error::Limit("control.tar.zst too large".into()));
                    }
                    t.content().read_to_end(&mut control_z)?;
                    hashes[1] = crate::sha256(&control_z);
                }
                2 => {
                    data_offset = t.consumed;
                    data_len = h.size;
                    let mut hs = crate::HashW::default();
                    io::copy(&mut t.content(), &mut hs)?;
                    hashes[2] = hs.finish();
                }
                _ => {
                    if h.size > 4096 {
                        return Err(Error::Limit("SIGNATURE too large".into()));
                    }
                    t.content().read_to_end(&mut sig)?;
                }
            }
        }
        if t.next()?.is_some() {
            return fmt_err("more than four outer members");
        }
        let signer = policy.keys.verify(&sig, &hashes)?;

        let mut hs = crate::HashW::default();
        io::copy(&mut File::open(path)?, &mut hs)?;
        let archive_sha256 = hs.finish();

        // Pass 2: control member.
        let mut dec = zstd::stream::read::Decoder::new(&control_z[..])?.single_frame();
        dec.window_log_max(ZSTD_WINDOW_LOG_MAX)?;
        let mut ctar = Vec::new();
        Counting { r: dec, n: 0, max: limits.max_control }.read_to_end(&mut ctar).map_err(|e| limit_err(e.into()))?;
        let mut ct = TarReader::new(&ctar[..]);
        let mut texts = Vec::new();
        for want in ["control", "files"] {
            let h = ct.next()?.ok_or_else(|| Error::Format(format!("control.tar lacks '{want}'")))?;
            if h != Header::member(want, h.size) {
                return fmt_err(format!("control.tar entry must be '{want}'"));
            }
            let mut s = String::new();
            ct.content().read_to_string(&mut s).map_err(|_| Error::Metadata(format!("'{want}' is not UTF-8")))?;
            texts.push(s);
        }
        if ct.next()?.is_some() {
            return fmt_err("control.tar has extra entries");
        }
        let control = Control::parse(&texts[0])?;
        let files = parse_manifest(&texts[1])?;
        if files.len() > limits.max_entries {
            return Err(Error::Limit(format!("{} entries", files.len())));
        }
        check_manifest(&files, limits.max_path)?;
        crate::license::check(&control, &files)?;

        // Pass 3: payload agrees with the manifest.
        process_data(path, data_offset, data_len, &files, limits, &mut |_, _| Ok(None))?;

        Ok(Verified {
            path: path.to_path_buf(),
            control,
            files,
            signer,
            archive_sha256,
            archive_len,
            data_offset,
            data_len,
            limits: limits.clone(),
        })
    }
}
