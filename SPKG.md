# `.spkg` v1 format (frozen, SSINCL plan v0.3 §8)

Reference implementation: the `spkg` crate (MIT). Anything this document
and the crate disagree on is a bug in one of them.

## 1. File name

`<name>-<subpackage>-<version>-<release>.<arch>.spkg`

## 2. Outer archive

An uncompressed canonical tar (§3) with **exactly these four members, in this order**:

| # | Member | Content |
|---|---|---|
| 1 | `spkg-version` | the 2 bytes `1\n` (the format marker; v0 has no such member) |
| 2 | `control.tar.zst` | canonical tar holding `control`, then `files`, zstd-compressed (§6) |
| 3 | `data.tar.zst` | canonical tar of the payload, zstd-compressed (§6) |
| 4 | `SIGNATURE` | one line (§7) |

- Outer members have mode `0644`, uid/gid 0.
- The **unsigned archive** is members 1–3 plus the end blocks. That is the
  unit reproducibility compares; `SIGNATURE` is inserted before the end
  blocks afterwards.

## 3. Canonical tar

- **Headers:** POSIX ustar (`ustar\0`, version `00`).
- **Allowed typeflags:** `0` (file), `1` (hardlink), `2` (symlink), `5` (directory).
- **Fixed fields:**
  - mtime 0;
  - uname and gname empty;
  - devmajor/devminor `0000000\0`;
  - every unused byte is 0.
- **Numeric fields:** zero-padded octal, then one NUL (mode, uid, gid: 7
  digits; size, mtime: 11 digits).
- **Checksum:** 6 octal digits, NUL, space.
- **Paths:**
  - no leading `/`, no trailing `/`, no `./`, no empty, `.` or `..` components;
  - UTF-8 and NFC; no control characters;
  - longer than 100 bytes: split at the `/` giving the **smallest** prefix
    (≤155 bytes) that makes the name fit (≤100 bytes);
  - if no split works: one PAX header (`typeflag x`, name `././@PaxHeader`,
    mode 0644) carrying only a `path` record, with the ustar name and prefix
    left empty.
- **Link targets** over 100 bytes go in a PAX `linkpath` record. When both
  records are present, `path` comes first. No other PAX keys are allowed.
- **Sizes:** directories, symlinks and hardlinks have size 0.
- **Padding:** content is zero-padded to 512 bytes.
- **End:** exactly two zero blocks, then end of file.
- **Order:** entries are sorted bytewise by path, so parents precede children.
- **Readers re-encode every parsed header and require identical bytes.**

## 4. `control`

Exactly these keys, in this order, as `key: value` lines. An empty value is
written as `key:`.

`name, subpackage, version, release, arch, target, requires, provides, conflicts, drops, multi-install, state-migration, license, source-sospkg, built-by, description, homepage, summary`

- `name`, `subpackage`, `arch`: `[a-z0-9][a-z0-9+._-]*`.
- `version`: `[A-Za-z0-9.+~_]`, no `-`.
- `release`: an integer.
- `target`: triple characters only (letters, digits, `_`, `-`).
- **Dependency lists** (`requires`, `provides`, `conflicts`, `drops`):
  - joined by `, `;
  - each item is `name[:subpackage] [(op version[-release])]`, with op one of
    `<`, `<=`, `=`, `>=`, `>`.
- `multi-install`: `yes` or `no`.
- `state-migration`: `two-way` or `one-way`.
- `license`: an SPDX expression for the **payload** (the packaged software,
  not the recipe); required. Its texts must ship as §10 describes.
- `built-by`: the hash of the build **inputs** only, never the output.
- Values have no newlines and no leading or trailing whitespace.
- Readers re-encode `control` and require identical bytes.

## 5. `files`

One line per entry, sorted like the payload, with 8 tab-separated fields:

`path  type(f|h|l|d)  mode(4-digit octal)  uid  gid  size  sha256|-  link|-`

- **Mode:** permission bits only (`07777`).
- **Regular files:** size and sha256 required; no link.
- **Symlinks:** a non-empty target other than `-`. A symlink entry's own mode is `0777`.
- **Hardlinks:** the target must be an **earlier regular file** in the same
  package.
- **Directories:** size 0, no sha256, no link.

## 6. zstd

- One frame per member.
- Level 19, checksum on, content size on, no dictionary id, no dictionary,
  single-threaded.
- libzstd 1.5.7 (`zstd-sys 2.1.3+zstd.1.5.7`).
- Readers refuse windows larger than 2^27 and any bytes after the frame.

## 7. Signature

- **Message:** `"spkg-v1\0" || sha256(spkg-version) || sha256(control.tar.zst) || sha256(data.tar.zst)`.
- **`SIGNATURE` member:** `ed25519 <key-id> <sig>\n`, where:
  - key-id = hex(sha256(public key));
  - sig = hex of the 64-byte Ed25519 signature, checked with `verify_strict`.
- **Authorization:** a signature counts only if its key is in the reader's
  key set. Revoking a key means removing it from that set.
- **Detached signatures** (repo indexes, build records) use the same line
  format over `"spkg-detached-v1\0" || sha256(data)`.

## 8. Reader policy

1. Only v1 is accepted. A first member named `control.tar.xz` is a v0
   package, which is refused here; it is read only through the explicit
   legacy path (`spkg::legacy`).
2. **Pass 1:** outer structure and limits, member hashes, signature. Nothing
   is decompressed before the signature verifies.
3. **Pass 2:** `control.tar` (size-limited), canonical `control` and `files`.
4. **Pass 3:** the payload is walked in lockstep with `files`. Every header
   must equal its manifest entry, and every file's content must hash to the
   manifest value.
5. **Limits:**
   - outer size;
   - control size;
   - decompressed size;
   - ratio (decompressed ≤ ratio × compressed + 1 MiB);
   - entry count;
   - path length.
6. **Statelessness gate:**
   - No path, and no hardlink target, may be under `etc/` or `var/`.
   - No entry may sit beneath one of the package's own symlinks.
   - A symlink entry may point anywhere: it does not write through.
7. **No hooks.** System state comes from declarative files under `/usr`
   (`sysusers.d`, `tmpfiles.d`, `/usr/share/defaults`).
8. **License texts (§10).** A `license` subpackage with no regular file under
   its texts directory, or any other subpackage that does not require its
   `license` subpackage, is refused.

## 9. Extraction

- **Write boundary:** all writes go through a `cap_std::fs::Dir` rooted at
  the destination, so they resolve beneath the root at the actual write.
- **Parents:** no parent of an entry may be a symlink or a non-directory.
  Missing parents are created `0755`.
- **Files:** each file is written to a temporary name, checked against its
  manifest hash, and only then renamed into place.
- **Ownership:** applied only on request (`ExtractOptions::chown`), before
  the mode is set, so setuid and setgid bits survive.

## 10. License texts and attribution

Licenses such as MIT, BSD, Apache-2.0 and the GPL family require their notices
to travel with the binaries. Following Clear Linux's `-license` convention:

- **The `license` subpackage.** Every source package `<name>` produces a
  subpackage named `license` that ships the upstream license and notice texts
  (`COPYING`, `LICENSE`, `NOTICE`, ...) as regular files under
  `usr/share/package-licenses/<name>/`. It holds at least one non-empty
  regular file and nothing outside that directory.
- **Everything else requires it.** Every other subpackage of `<name>` lists
  `<name>:license` in `requires`. Installing any part of a package therefore
  installs its license texts exactly once.
- **Texts match the expression.** The texts cover every license identifier in
  the payload's `license` expression. A file is named after the upstream file
  it was copied from; when two upstream files share a name, the copy is
  prefixed with its source directory (`src-COPYING`).
- **Enforcement.**
  - The writer refuses to build a package that breaks the two rules above.
  - Readers refuse it (§8.8).
  - The rule-5 gate checks the composed root: every installed package's
    texts directory exists and is non-empty.
- **Recipe licensing is separate.** The recipe that builds a package is not
  part of the payload and is not described by `license`. SSINCL recipes are
  GPL-3.0-or-later, including recipes taken or adapted from The Ur Project
  (GPL-3.0-or-later); their per-file grants and copyright notices are
  recorded in the fork's `LICENSES.tsv` (plan §10) and in the build record,
  not inside the `.spkg`.
