// SPDX-License-Identifier: MIT
//! SPKG.md §10: license texts are mandatory, in writer and reader.
use spkg::tar::{write_end, write_entry, Header};
use spkg::*;
use std::fs;
use std::io::Write;
use std::path::Path;

fn control(sub: &str, requires: &[&str]) -> Control {
    Control {
        name: "fixture".into(),
        subpackage: sub.into(),
        version: "1.0".into(),
        release: 1,
        arch: "x86_64".into(),
        target: "x86_64-ssincl-linux-gnu".into(),
        requires: requires.iter().map(|r| r.parse().unwrap()).collect(),
        license: "MIT".into(),
        built_by: "inputs:0000".into(),
        ..Default::default()
    }
}

fn keys() -> (KeyPair, Policy) {
    let kp = KeyPair::generate().unwrap();
    let mut p = Policy::default();
    p.keys.add_public(&kp.public_line()).unwrap();
    (kp, p)
}

fn texts(root: &Path, body: &[u8]) {
    let dir = root.join(license::texts_dir("fixture"));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("COPYING"), body).unwrap();
}

#[test]
fn license_subpackage_round_trips() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    texts(&src, b"MIT License\n");
    let a = Writer::new().build(&control("license", &[]), &src, &d.path().join("l.spkg")).unwrap();
    let (kp, policy) = keys();
    let signed = d.path().join("l-signed.spkg");
    sign_archive(&a.path, &signed, &kp).unwrap();
    let v = Reader::open(&signed, &Limits::default(), &policy).unwrap();
    assert!(v.files.iter().any(|f| f.path == "usr/share/package-licenses/fixture/COPYING"));
}

#[test]
fn writer_refuses_missing_or_misplaced_texts() {
    let d = tempfile::tempdir().unwrap();
    let w = Writer::new();

    // main subpackage without the requirement
    let main = d.path().join("main");
    fs::create_dir_all(main.join("usr/bin")).unwrap();
    fs::write(main.join("usr/bin/hello"), b"x").unwrap();
    assert!(matches!(w.build(&control("main", &[]), &main, &d.path().join("m.spkg")), Err(Error::License(_))));
    assert!(w.build(&control("main", &["fixture:license"]), &main, &d.path().join("m2.spkg")).is_ok());
    // requiring another package's texts does not count
    assert!(matches!(w.build(&control("main", &["other:license"]), &main, &d.path().join("m3.spkg")), Err(Error::License(_))));

    // license subpackage with only an empty text
    let empty = d.path().join("empty");
    texts(&empty, b"");
    assert!(matches!(w.build(&control("license", &[]), &empty, &d.path().join("e.spkg")), Err(Error::License(_))));

    // license subpackage that also ships something else
    let extra = d.path().join("extra");
    texts(&extra, b"MIT License\n");
    fs::create_dir_all(extra.join("usr/bin")).unwrap();
    fs::write(extra.join("usr/bin/hello"), b"x").unwrap();
    assert!(matches!(w.build(&control("license", &[]), &extra, &d.path().join("x.spkg")), Err(Error::License(_))));

    // texts filed under another package's directory
    let wrong = d.path().join("wrong");
    fs::create_dir_all(wrong.join("usr/share/package-licenses/other")).unwrap();
    fs::write(wrong.join("usr/share/package-licenses/other/COPYING"), b"MIT\n").unwrap();
    assert!(matches!(w.build(&control("license", &[]), &wrong, &d.path().join("w.spkg")), Err(Error::License(_))));
}

/// Hand-craft a signed archive the writer would refuse, to prove the reader
/// enforces §10 on its own.
#[test]
fn reader_refuses_package_without_license_requirement() {
    let d = tempfile::tempdir().unwrap();
    let (kp, policy) = keys();
    let ctext = control("main", &[]).encode().unwrap();
    let mut ctar = Vec::new();
    write_entry(&mut ctar, &Header::member("control", ctext.len() as u64), Some(ctext.as_bytes())).unwrap();
    write_entry(&mut ctar, &Header::member("files", 0), Some(b"")).unwrap();
    write_end(&mut ctar).unwrap();
    let cz = zstd::encode_all(&ctar[..], 19).unwrap();
    let mut dtar = Vec::new();
    write_end(&mut dtar).unwrap();
    let dz = zstd::encode_all(&dtar[..], 19).unwrap();
    let p = d.path().join("craft.spkg");
    let mut o = fs::File::create(&p).unwrap();
    for (m, body) in [("spkg-version", &b"1\n"[..]), ("control.tar.zst", &cz[..]), ("data.tar.zst", &dz[..])] {
        let mut buf = Vec::new();
        write_entry(&mut buf, &Header::member(m, body.len() as u64), Some(body)).unwrap();
        o.write_all(&buf).unwrap();
    }
    let mut end = Vec::new();
    write_end(&mut end).unwrap();
    o.write_all(&end).unwrap();
    drop(o);
    let signed = d.path().join("craft-signed.spkg");
    sign_archive(&p, &signed, &kp).unwrap();
    assert!(matches!(Reader::open(&signed, &Limits::default(), &policy), Err(Error::License(_))));
}
