// SPDX-License-Identifier: MIT
use spkg::tar::{write_end, write_entry, Header};
use spkg::*;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn control() -> Control {
    Control {
        name: "fixture".into(),
        subpackage: "main".into(),
        version: "1.0".into(),
        release: 1,
        arch: "x86_64".into(),
        target: "x86_64-ssincl-linux-gnu".into(),
        requires: vec!["glibc (>= 2.42)".parse().unwrap(), "fixture:license".parse().unwrap()],
        license: "MIT".into(),
        built_by: "inputs:0000".into(),
        ..Default::default()
    }
}

fn tree(root: &Path) {
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    fs::create_dir_all(root.join("usr/share/defaults")).unwrap();
    fs::write(root.join("usr/bin/hello"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(root.join("usr/bin/hello"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::hard_link(root.join("usr/bin/hello"), root.join("usr/bin/hello2")).unwrap();
    symlink("hello", root.join("usr/bin/hi")).unwrap();
    let deep = format!("usr/share/{}/{}", "d".repeat(120), "f".repeat(80));
    fs::create_dir_all(root.join(&deep).parent().unwrap()).unwrap();
    fs::write(root.join(&deep), vec![7u8; 100_000]).unwrap();
    fs::write(root.join("usr/share/defaults/x.conf"), b"a=1\n").unwrap();
}

fn keys() -> (KeyPair, Policy) {
    let kp = KeyPair::generate().unwrap();
    let mut p = Policy::default();
    p.keys.add_public(&kp.public_line()).unwrap();
    (kp, p)
}

#[test]
fn build_sign_verify_extract_deterministic() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    tree(&src);
    let a = Writer::new().build(&control(), &src, &d.path().join("a.spkg")).unwrap();
    let b = Writer::new().build(&control(), &src, &d.path().join("b.spkg")).unwrap();
    assert_eq!(fs::read(&a.path).unwrap(), fs::read(&b.path).unwrap(), "unsigned archives must be byte-identical");

    let (kp, policy) = keys();
    let signed = d.path().join("s.spkg");
    sign_archive(&a.path, &signed, &kp).unwrap();
    let v = Reader::open(&signed, &Limits::default(), &policy).unwrap();
    assert_eq!(v.control, control());
    assert_eq!(v.signer, kp.key_id());

    let out = d.path().join("out");
    fs::create_dir(&out).unwrap();
    let dir = cap_std::fs::Dir::open_ambient_dir(&out, cap_std::ambient_authority()).unwrap();
    extract(&v, &dir, &ExtractOptions::default()).unwrap();
    assert_eq!(fs::read(out.join("usr/bin/hello2")).unwrap(), b"#!/bin/sh\necho hi\n");
    assert_eq!(fs::read_link(out.join("usr/bin/hi")).unwrap(), Path::new("hello"));
    assert_eq!(fs::metadata(out.join("usr/bin/hello")).unwrap().permissions().mode() & 0o7777, 0o755);

    // the extracted tree re-packs to the same bytes
    let c = Writer::new().build(&control(), &out, &d.path().join("c.spkg")).unwrap();
    assert_eq!(fs::read(&a.path).unwrap(), fs::read(&c.path).unwrap());
}

#[test]
fn rejects_unauthorized_tampered_and_unsigned() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    tree(&src);
    let a = Writer::new().build(&control(), &src, &d.path().join("a.spkg")).unwrap();
    let (kp, policy) = keys();
    let signed = d.path().join("s.spkg");
    sign_archive(&a.path, &signed, &kp).unwrap();

    let (_, other) = keys();
    assert!(matches!(Reader::open(&signed, &Limits::default(), &other), Err(Error::Signature(_))));
    assert!(Reader::open(&a.path, &Limits::default(), &policy).is_err(), "unsigned must not verify");

    let mut bytes = fs::read(&signed).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    let t = d.path().join("t.spkg");
    fs::write(&t, &bytes).unwrap();
    assert!(Reader::open(&t, &Limits::default(), &policy).is_err());

    let mut revoked = policy.clone();
    revoked.keys.remove(&kp.key_id());
    assert!(Reader::open(&signed, &Limits::default(), &revoked).is_err());
}

#[test]
fn writer_refuses_etc_and_var() {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir_all(d.path().join("src/etc")).unwrap();
    fs::write(d.path().join("src/etc/passwd"), b"x").unwrap();
    assert!(matches!(Writer::new().build(&control(), &d.path().join("src"), &d.path().join("x.spkg")), Err(Error::Stateless(_))));
}

/// Hand-craft a signed archive whose manifest smuggles an /etc path, to
/// prove the reader (not just the writer) enforces the gate.
#[test]
fn reader_enforces_gate_and_member_rules() {
    let d = tempfile::tempdir().unwrap();
    let (kp, policy) = keys();
    let craft = |manifest: &str, members: &[&str]| -> std::path::PathBuf {
        let ctext = control().encode().unwrap();
        let mut ctar = Vec::new();
        write_entry(&mut ctar, &Header::member("control", ctext.len() as u64), Some(ctext.as_bytes())).unwrap();
        write_entry(&mut ctar, &Header::member("files", manifest.len() as u64), Some(manifest.as_bytes())).unwrap();
        write_end(&mut ctar).unwrap();
        let cz = zstd::encode_all(&ctar[..], 19).unwrap();
        let mut dtar = Vec::new();
        write_end(&mut dtar).unwrap();
        let dz = zstd::encode_all(&dtar[..], 19).unwrap();
        let p = d.path().join(format!("craft-{}.spkg", members.join("_")));
        let mut o = fs::File::create(&p).unwrap();
        for m in members {
            let body: &[u8] = match *m {
                "spkg-version" => b"1\n",
                "control.tar.zst" => &cz,
                "data.tar.zst" => &dz,
                _ => b"x",
            };
            let mut buf = Vec::new();
            write_entry(&mut buf, &Header::member(m, body.len() as u64), Some(body)).unwrap();
            o.write_all(&buf).unwrap();
        }
        let mut end = Vec::new();
        write_end(&mut end).unwrap();
        o.write_all(&end).unwrap();
        p
    };
    let etc = craft("etc/shadow\tf\t0600\t0\t0\t0\te3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\t-\n", &["spkg-version", "control.tar.zst", "data.tar.zst"]);
    let signed = d.path().join("etc-signed.spkg");
    sign_archive(&etc, &signed, &kp).unwrap();
    assert!(matches!(Reader::open(&signed, &Limits::default(), &policy), Err(Error::Stateless(_))));

    let order = craft("", &["control.tar.zst", "spkg-version", "data.tar.zst", "SIGNATURE"]);
    assert!(matches!(Reader::open(&order, &Limits::default(), &policy), Err(Error::Format(_))));
    let five = craft("", &["spkg-version", "control.tar.zst", "data.tar.zst", "SIGNATURE", "extra"]);
    assert!(Reader::open(&five, &Limits::default(), &policy).is_err());
}

#[test]
fn limits_apply() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    tree(&src);
    let a = Writer::new().build(&control(), &src, &d.path().join("a.spkg")).unwrap();
    let (kp, policy) = keys();
    let signed = d.path().join("s.spkg");
    sign_archive(&a.path, &signed, &kp).unwrap();
    let tight = Limits { max_decompressed: 10_000, ..Default::default() };
    assert!(matches!(Reader::open(&signed, &tight, &policy), Err(Error::Limit(_))));
    let tiny = Limits { max_outer: 100, ..Default::default() };
    assert!(matches!(Reader::open(&signed, &tiny, &policy), Err(Error::Limit(_))));
}
