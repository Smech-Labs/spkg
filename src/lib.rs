// SPDX-License-Identifier: MIT
//! `.spkg` v1 codec: canonical archive bytes, typed metadata, Ed25519
//! signatures, verification and safe extraction. See `SPKG.md`.
//!
//! Out of scope on purpose: version comparison, dependency resolution,
//! repository layout, TUF, and any install policy beyond safe extraction.

pub mod control;
pub mod extract;
pub mod files;
pub mod legacy;
pub mod license;
pub mod reader;
pub mod sign;
pub mod tar;
pub mod writer;

pub use control::{Control, Dep, Op, StateMigration};
pub use extract::{extract, ExtractOptions};
pub use files::{FileEntry, Kind};
pub use reader::{Limits, Policy, Reader, Verified};
pub use sign::{sign_archive, KeyPair, Keyset};
pub use writer::{UnsignedArchive, Writer};

/// Content of the `spkg-version` member for this format version.
pub const SPKG_VERSION: &[u8] = b"1\n";
/// Outer members, in their required order.
pub const MEMBERS: [&str; 4] = ["spkg-version", "control.tar.zst", "data.tar.zst", "SIGNATURE"];
/// zstd settings frozen by the spec.
pub const ZSTD_LEVEL: i32 = 19;
pub const ZSTD_WINDOW_LOG_MAX: u32 = 27;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("not a canonical .spkg: {0}")]
    Format(String),
    #[error("this is a legacy v0 .spkg (control.tar.xz); v0 is only read through spkg::legacy")]
    LegacyV0,
    #[error("limit exceeded: {0}")]
    Limit(String),
    #[error("invalid metadata: {0}")]
    Metadata(String),
    #[error("statelessness gate: {0}")]
    Stateless(String),
    #[error("payload does not match the files manifest: {0}")]
    Mismatch(String),
    #[error("license texts (SPKG.md §10): {0}")]
    License(String),
    #[error("signature: {0}")]
    Signature(String),
    #[error("unsafe path: {0}")]
    UnsafePath(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn fmt_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Format(msg.into()))
}

/// `io::Write` sink that feeds a SHA-256 (sha2 0.11 no longer implements Write).
#[derive(Default)]
pub(crate) struct HashW(pub sha2::Sha256);

impl std::io::Write for HashW {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        sha2::Digest::update(&mut self.0, b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl HashW {
    pub fn finish(self) -> [u8; 32] {
        let mut a = [0u8; 32];
        a.copy_from_slice(&sha2::Digest::finalize(self.0));
        a
    }
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let out = Sha256::digest(data);
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}
