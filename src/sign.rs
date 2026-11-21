// SPDX-License-Identifier: MIT
//! Ed25519 package signatures (SPKG.md §7).
//!
//! Message: "spkg-v1\0" || sha256(spkg-version) || sha256(control.tar.zst)
//! || sha256(data.tar.zst). SIGNATURE content: "ed25519 <key-id> <sig>\n",
//! key-id = hex(sha256(public key)), sig = hex of the 64-byte signature.

use crate::tar::{encode_header, padded, write_end, Header, TarReader, BLOCK};
use crate::{fmt_err, sha256, Error, Result, MEMBERS};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

pub fn message(h: &[[u8; 32]; 3]) -> Vec<u8> {
    let mut m = b"spkg-v1\0".to_vec();
    for x in h {
        m.extend_from_slice(x);
    }
    m
}

pub fn key_id(vk: &VerifyingKey) -> String {
    hex::encode(sha256(&vk.to_bytes()))
}

pub struct KeyPair {
    sk: SigningKey,
}

impl KeyPair {
    pub fn generate() -> Result<KeyPair> {
        let mut s = [0u8; 32];
        getrandom::fill(&mut s).map_err(|e| Error::Signature(format!("no randomness: {e}")))?;
        Ok(KeyPair { sk: SigningKey::from_bytes(&s) })
    }
    pub fn from_secret_file(p: &Path) -> Result<KeyPair> {
        let t = fs::read_to_string(p)?;
        let hexs = t.trim().strip_prefix("spkg-ed25519-secret ").ok_or_else(|| Error::Signature("bad secret key file".into()))?;
        let b = hex::decode(hexs).map_err(|_| Error::Signature("bad secret key hex".into()))?;
        let s: [u8; 32] = b.try_into().map_err(|_| Error::Signature("secret key must be 32 bytes".into()))?;
        Ok(KeyPair { sk: SigningKey::from_bytes(&s) })
    }
    pub fn secret_line(&self) -> String {
        format!("spkg-ed25519-secret {}\n", hex::encode(self.sk.to_bytes()))
    }
    pub fn public_line(&self) -> String {
        format!("spkg-ed25519-public {}\n", hex::encode(self.sk.verifying_key().to_bytes()))
    }
    pub fn key_id(&self) -> String {
        key_id(&self.sk.verifying_key())
    }
    /// Detached signature over arbitrary bytes (repo indexes, records), in
    /// the SIGNATURE line format, domain-separated from package signatures.
    pub fn sign_detached(&self, data: &[u8]) -> String {
        let mut m = b"spkg-detached-v1\0".to_vec();
        m.extend_from_slice(&sha256(data));
        let sig = self.sk.sign(&m);
        format!("ed25519 {} {}\n", self.key_id(), hex::encode(sig.to_bytes()))
    }

    pub fn signature_line(&self, hashes: &[[u8; 32]; 3]) -> String {
        let sig = self.sk.sign(&message(hashes));
        format!("ed25519 {} {}\n", self.key_id(), hex::encode(sig.to_bytes()))
    }
}

#[derive(Default, Clone)]
pub struct Keyset {
    keys: HashMap<String, VerifyingKey>,
}

impl Keyset {
    pub fn new() -> Self {
        Self::default()
    }
    /// Accepts a `spkg-ed25519-public <hex>` line or bare hex.
    pub fn add_public(&mut self, line: &str) -> Result<String> {
        let h = line.trim().strip_prefix("spkg-ed25519-public ").unwrap_or(line.trim());
        let b = hex::decode(h).map_err(|_| Error::Signature("bad public key hex".into()))?;
        let a: [u8; 32] = b.try_into().map_err(|_| Error::Signature("public key must be 32 bytes".into()))?;
        let vk = VerifyingKey::from_bytes(&a).map_err(|_| Error::Signature("invalid public key".into()))?;
        let id = key_id(&vk);
        self.keys.insert(id.clone(), vk);
        Ok(id)
    }
    pub fn add_public_file(&mut self, p: &Path) -> Result<String> {
        self.add_public(&fs::read_to_string(p)?)
    }
    pub fn remove(&mut self, id: &str) {
        self.keys.remove(id);
    }
    /// Verify a detached signature made by `KeyPair::sign_detached`.
    pub fn verify_detached(&self, sig_line: &[u8], data: &[u8]) -> Result<String> {
        let mut m = b"spkg-detached-v1\0".to_vec();
        m.extend_from_slice(&sha256(data));
        self.verify_msg(sig_line, &m)
    }

    /// Verify a SIGNATURE member; returns the signer's key id.
    pub fn verify(&self, sig_member: &[u8], hashes: &[[u8; 32]; 3]) -> Result<String> {
        self.verify_msg(sig_member, &message(hashes))
    }

    fn verify_msg(&self, sig_member: &[u8], msg: &[u8]) -> Result<String> {
        let t = std::str::from_utf8(sig_member).map_err(|_| Error::Signature("SIGNATURE is not UTF-8".into()))?;
        let line = t.strip_suffix('\n').filter(|l| !l.contains('\n')).ok_or_else(|| Error::Signature("SIGNATURE must be one line".into()))?;
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() != 3 || parts[0] != "ed25519" {
            return Err(Error::Signature("unknown SIGNATURE format".into()));
        }
        let vk = self.keys.get(parts[1]).ok_or_else(|| Error::Signature(format!("key {} is not authorized", parts[1])))?;
        let sb = hex::decode(parts[2]).map_err(|_| Error::Signature("bad signature hex".into()))?;
        let sb: [u8; 64] = sb.try_into().map_err(|_| Error::Signature("signature must be 64 bytes".into()))?;
        vk.verify_strict(msg, &Signature::from_bytes(&sb)).map_err(|_| Error::Signature("signature does not verify".into()))?;
        Ok(parts[1].to_string())
    }
}

/// Append a SIGNATURE member to an unsigned (3-member) archive.
pub fn sign_archive(unsigned: &Path, out: &Path, kp: &KeyPair) -> Result<()> {
    let mut t = TarReader::new(BufReader::new(File::open(unsigned)?));
    let mut hashes = [[0u8; 32]; 3];
    for (i, want) in MEMBERS[..3].iter().enumerate() {
        let h = t.next()?.ok_or_else(|| Error::Format("missing member".into()))?;
        if h.path != *want || h != Header::member(want, h.size) {
            return fmt_err(format!("member {} must be '{want}'", i + 1));
        }
        let mut hs = crate::HashW::default();
        io::copy(&mut t.content(), &mut hs)?;
        hashes[i] = hs.finish();
    }
    if t.next()?.is_some() {
        return fmt_err("input is not an unsigned 3-member archive");
    }
    let body_len = t.consumed - 2 * BLOCK as u64;
    let line = kp.signature_line(&hashes);
    let tmp = out.with_extension("sig.tmp");
    {
        let mut o = BufWriter::new(File::create(&tmp)?);
        io::copy(&mut File::open(unsigned)?.take(body_len), &mut o)?;
        o.write_all(&encode_header(&Header::member("SIGNATURE", line.len() as u64))?)?;
        o.write_all(line.as_bytes())?;
        o.write_all(&vec![0u8; (padded(line.len() as u64) - line.len() as u64) as usize])?;
        write_end(&mut o)?;
        o.flush()?;
        o.get_ref().sync_all()?;
    }
    fs::rename(&tmp, out)?;
    Ok(())
}
