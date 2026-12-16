# fwsift

**Offline quick-check scanner for extracted embedded / IoT firmware.**

`fwsift` takes a firmware root filesystem that has already been extracted with
[binwalk](https://github.com/ReFirmLabs/binwalk) or [unblob](https://github.com/onekey-sec/unblob)
and, in a few seconds, points you at the things a hardware security assessment
usually starts with: default and empty passwords, baked-in private keys,
telnet/adb/UART shells left enabled, unsigned update scripts, outdated
components, weak ELF hardening, risky file permissions and on-device AI models.

It is a *triage* tool: fast, dependency-free at runtime, offline by default, and
honest about being heuristic. It does not replace manual review or emulation.

- Single self-contained binary: no Python, no vulnerability database download
- Never touches the network unless you pass `--osv`
- Never follows symlinks out of the firmware root
- Secrets are redacted in every output format
- Output as a human report, JSON, SARIF 2.1.0 (GitHub code scanning) and CycloneDX 1.5 SBOM
- `--fail-on <severity>` for CI gates

## Install

Prebuilt binaries are published on PyPI for Linux (x86_64 and aarch64, glibc and
musl), macOS (Apple Silicon and Intel) and Windows (x86_64), so no Rust toolchain is
needed:

```sh
pipx install fwsift        # or: uv tool install fwsift, or pip install fwsift
```

[hwntools](https://github.com/reflex-hs/hwntools) installs it together with the other
Reflex tools: `pip install hwntools`. The source lives in the hwntools repository under
[`crates/fwsift`](https://github.com/reflex-hs/hwntools/tree/main/crates/fwsift); report issues
at <https://github.com/reflex-hs/hwntools/issues>.

To build from source with Cargo:

```sh
# latest version from GitHub (works today)
cargo install --locked --git https://github.com/reflex-hs/hwntools fwsift

# from crates.io (once published)
cargo install --locked fwsift

# from a checkout
cargo install --locked --path .

# build without any network code at all (drops the --osv feature)
cargo install --locked --git https://github.com/reflex-hs/hwntools fwsift --no-default-features
```

Building from source requires Rust 1.88 or newer.

## Usage

```sh
# 1. extract the image with your usual tool
unblob -e out/ firmware.bin          # or: binwalk -eM firmware.bin

# 2. scan the root filesystem
fwsift out/firmware.bin_extract/.../squashfs-root

# also triage the raw image (container offsets, bootargs, U-Boot/kernel versions)
fwsift squashfs-root --image firmware.bin

# raw image only: signature triage without extraction
fwsift firmware.bin
```

| Option | Description |
|---|---|
| `-f, --format <human\|json\|sarif\|cyclonedx>` | Output format (default `human`) |
| `--json`, `--sarif` | Shorthands for `--format json` / `--format sarif` |
| `-o, --output <FILE>` | Write the report to a file instead of stdout |
| `--sbom <FILE>` | Additionally write a CycloneDX 1.5 SBOM |
| `--image <FILE>` | Raw image to triage alongside the rootfs |
| `--osv` | Query api.osv.dev for known vulnerabilities (online, opt-in) |
| `--fail-on <SEVERITY>` | Exit with status 1 if any finding is at or above the severity |
| `--min-severity <SEVERITY>` | Hide lower findings (default `low` for human output, `info` otherwise) |
| `--all` | Show every occurrence in the human report (default: first 10 per rule) |
| `--max-file-size <MIB>` | Skip content checks for larger files (default 64) |
| `--absolute-paths` | Report the absolute path of the scan root (JSON `rootfs`, SARIF `originalUriBaseIds`); by default the path is reported as given |
| `--list-rules` | Print the rule table |
| `--no-color` | Disable ANSI colours (`NO_COLOR` is honoured too) |

Severities: `info`, `low`, `medium`, `high`, `critical`.

Exit codes: `0` success, `1` `--fail-on` threshold reached, `2` error (bad
path, unreadable image, ...).

### Examples

```sh
# CI gate: fail the job on high or critical findings, keep a SARIF report
fwsift rootfs/ --sarif -o fwsift.sarif --fail-on high

# SBOM + CVE lookup for the report appendix
fwsift rootfs/ --sbom sbom.cdx.json --osv

# Everything, including info-level findings such as unstripped binaries
fwsift rootfs/ --min-severity info --all
```

## Sample output

Run against a small synthetic camera rootfs (see `tests/cli.rs` for how such
fixtures are generated):

```text
fwsift 0.1.0 - firmware quick-check
rootfs: /work/squashfs-root (9 files, 12 dirs, 0 symlinks, 0.3 MiB)

Findings: 2 critical, 3 high, 8 medium, 1 low, 0 info

CRITICAL CRED-001  Account without password (1)
  /etc/shadow:1  account 'root' has an empty password field
      > root::...

CRITICAL CRED-004  Known default password (1)
  /etc/shadow:2  password for 'admin' is a known default (recovered: '***[5 chars]')
      > admin:$1$a***[34 chars]

HIGH     KEY-002  SSH host key baked into image (1)
  /etc/ssh/ssh_host_ed25519_key  SSH host private key is pre-generated in the image; all units share it
      > sha256(file)=a1c782de6bd7849d301a4ce2bcaf5b98

HIGH     SVC-001  Telnet daemon started at boot (1)
  /etc/init.d/rcS:3  telnet daemon started from boot configuration
      > /usr/sbin/telnetd &

HIGH     SVC-006  Serial console shell without authentication (1)
  /etc/inittab:2  inittab spawns a shell without authentication on ttyS0 (respawn)
      > ttyS0::respawn:-/bin/sh

MEDIUM   AI-001  Plaintext AI model file (1)
  /oem/models/face_detect.tflite  TensorFlow Lite model stored in plaintext (TFL3 flatbuffer)
      > 292 KiB, entropy 5.93 bits/byte

MEDIUM   COMP-001  Component older than baseline (2)
  /bin/busybox  busybox 1.24.1 is older than the 2026-12 baseline (1.36.0 (2023-01)); run with --osv for CVE data
      > busybox 1.24.1
  /lib/modules/4.4.60  linux 4.4.60 is older than the 2026-12 baseline (oldest maintained LTS series 5.10); run with --osv for CVE data
      > linux 4.4.60

MEDIUM   CRED-003  Weak password hash algorithm (1)
  /etc/shadow:2  account 'admin' uses weak hash algorithm MD5 crypt ($1$)
      > admin:$1$a***[34 chars]

MEDIUM   CRED-006  Hardcoded password in script or config (1)
  /etc/app/cloud.json:1  literal value assigned to 'mqtt_password'
      > mqtt_password=C***[11 chars]

MEDIUM   PERM-002  Setuid/setgid binary (1)
  /bin/busybox  setuid bit set
      > mode 4755

MEDIUM   UPD-001  Download over cleartext protocol (1)
  /usr/sbin/fw_upgrade.sh:2  download over cleartext protocol (http://update.example.com/cam/latest.bin)
      > wget -O /tmp/fw.bin http://update.example.com/cam/latest.bin

MEDIUM   UPD-003  Firmware flashed without apparent signature check (1)
  /usr/sbin/fw_upgrade.sh:4  script writes to flash but contains no recognisable signature verification (checksums such as md5sum do not count)
      > mtd -r write /tmp/fw.bin firmware

LOW      SVC-002  SSH daemon started at boot (1)
  /etc/init.d/rcS:4  SSH daemon started from boot configuration
      > dropbear -R -p 22

Components (SBOM)
  busybox    1.24.1       /bin/busybox  [older than baseline]
  linux      4.4.60       /lib/modules/4.4.60  [older than baseline]
```

## Rules

| ID | Default severity | Title | What it means |
|---|---|---|---|
| `CRED-001` | critical | Account without password | An account in /etc/shadow or /etc/passwd has an empty password field, so anyone can log in as that user. |
| `CRED-002` | high | Password hash stored in /etc/passwd | /etc/passwd is world-readable; a hash stored there instead of /etc/shadow can be cracked offline by any local user. |
| `CRED-003` | medium | Weak password hash algorithm | The hash uses DES crypt or MD5 crypt, both of which are fast to brute-force. |
| `CRED-004` | critical | Known default password | The password hash matches an entry from fwsift's built-in list of vendor/IoT default passwords (e.g. Mirai's list). |
| `CRED-005` | high | Non-root account with UID 0 | An account other than root has UID 0 and therefore full root privileges. |
| `CRED-006` | medium | Hardcoded password in script or config | A script or configuration file assigns a literal password value (heuristic, may include false positives). |
| `KEY-001` | high | Private key embedded in firmware | A PEM or DER private key is shipped in the image; every unit running this firmware shares it. |
| `KEY-002` | high | SSH host key baked into image | SSH host keys are pre-generated in the image instead of on first boot, so all units share one identity (enables MITM). Compare the fingerprint across images/units. |
| `KEY-003` | high | API token or cloud credential | A string matches a well-known token format (AWS, GitHub, Slack, Google, Stripe, ...). |
| `KEY-004` | info | Certificate embedded | An X.509 certificate is present. Usually benign (CA bundles), listed for review of pinned or self-signed certificates. |
| `SVC-001` | high | Telnet daemon started at boot | telnetd/utelnetd is launched from an init script, inittab, inetd or systemd unit; telnet is unauthenticated or cleartext. |
| `SVC-002` | low | SSH daemon started at boot | dropbear or sshd is launched at boot. Often intentional; verify it is needed and that credentials/keys are per-unit. |
| `SVC-003` | high | Android debug bridge (adbd) started | adbd is launched at boot, typically giving a root shell over USB or TCP. |
| `SVC-004` | high | gdbserver started | gdbserver is launched at boot, allowing remote debugging and code execution. |
| `SVC-005` | critical | Network shell listener (bind shell) | A netcat/socat listener executes a shell, i.e. an unauthenticated backdoor. |
| `SVC-006` | high | Serial console shell without authentication | A getty/shell on a UART console is configured with autologin or spawns /bin/sh directly, giving a root shell to anyone with physical access. |
| `SVC-007` | low | Kernel console on serial port | Boot arguments contain console=ttyS*/ttyAMA*/..., so the UART exposes kernel logs and often a login prompt. Raised to high when init=/bin/sh or single-user mode is set. |
| `UPD-001` | medium | Download over cleartext protocol | A script downloads data with wget/curl/tftp over http://, ftp:// or tftp, allowing tampering on the network path. |
| `UPD-002` | high | TLS certificate verification disabled | curl -k/--insecure or wget --no-check-certificate disables server authentication. |
| `UPD-003` | medium | Firmware flashed without apparent signature check | A script writes to flash (mtd, flashcp, nandwrite, sysupgrade, dd to /dev/mtd*) and contains no recognisable signature verification (heuristic). |
| `COMP-001` | medium | Component older than baseline | A detected component version is older than fwsift's offline baseline of maintained releases (see README for the table and its date). |
| `COMP-002` | high | Known vulnerabilities (OSV) | api.osv.dev reports published vulnerabilities for this component version (only with --osv). |
| `ELF-001` | medium | Executable stack (no NX) | The ELF has no PT_GNU_STACK header or marks the stack executable. |
| `ELF-002` | low | Executable not position independent (no PIE) | The executable is ET_EXEC, so ASLR cannot randomise its base address. |
| `ELF-003` | low | No RELRO | No PT_GNU_RELRO segment: the GOT stays writable for the whole process lifetime. |
| `ELF-004` | low | No stack canary | No __stack_chk_fail/__stack_chk_guard import; the binary was likely built without -fstack-protector. Unknown for static binaries. |
| `ELF-005` | info | Binary not stripped | The ELF still has a .symtab section, which eases reverse engineering. |
| `ELF-006` | low | RPATH/RUNPATH set | The binary embeds a library search path. Raised to medium if it points at a writable or relative location. |
| `PERM-001` | medium | World-writable file | A regular file or non-sticky directory is writable by every user. Depends on the extractor preserving modes. |
| `PERM-002` | medium | Setuid/setgid binary | The file has the setuid (medium) or setgid (low) bit. Review whether elevated privileges are required. |
| `AI-001` | medium | Plaintext AI model file | An on-device ML model (.tflite, .onnx, .rknn, .kmodel, .engine, .pt, ...) is stored unencrypted and can be extracted and reused. |
| `AI-002` | info | AI model appears encrypted or compressed | A model file has near-maximal entropy and no known header, suggesting encryption (heuristic). |

Run `fwsift --list-rules` for the same table in the terminal.

### What each check actually does

- **Credentials** - parses `shadow`/`passwd` (including `-`, `.bak`, `.orig`
  copies). Hashes are classified (empty, locked, DES, MD5, SHA-256/512,
  bcrypt, yescrypt) and DES/MD5/SHA-crypt/cheap bcrypt hashes are tried against
  a built-in list of ~70 vendor/IoT default passwords (Mirai's list and
  friends) plus the user name. Expensive hashes (yescrypt, high round counts)
  are skipped rather than slowing the scan. Hardcoded passwords are found with a
  `key = value` regex over scripts and configs, skipping obvious placeholders
  and variable references.
- **Keys and secrets** - PEM private keys anywhere (including inside binaries,
  reported with the byte offset), DER private keys by ASN.1 structure, SSH host
  keys for OpenSSH and dropbear (with a SHA-256 fingerprint so you can compare
  two units or two firmware versions), and well-known token formats (AWS,
  GitHub, GitLab, Slack, Google, Stripe, OpenAI, Azure storage, JWT).
- **Services** - init scripts, `inittab`, `inetd.conf`, `rc.d`/`init.d`, vendor
  `/etc` startup scripts and systemd units are read line by line. Lines that
  only *mention* a daemon (`killall telnetd`, `[ -x /usr/sbin/telnetd ]`,
  `echo`, ...) are ignored. Serial consoles are flagged when inittab spawns a
  shell directly or getty is configured with autologin; kernel `console=ttyS*`
  arguments are found in boot configs, DTBs and raw images.
- **Updates** - `wget`/`curl`/`tftp` over cleartext, `curl -k` and
  `--no-check-certificate`, and scripts that write to flash (`mtd write`,
  `flashcp`, `nandwrite`, `dd of=/dev/mtd*`, `sysupgrade`, ...) without any
  recognisable signature verification (`openssl dgst -verify`, `usign`,
  `gpgv`, `signify`, ...). Checksums are deliberately not counted as
  verification.
- **Components** - version strings in ELF files (`BusyBox v1.24.1`,
  `OpenSSL 1.0.2k  26 Jan 2017`, `dropbear_2019.78`, `OpenSSH_7.4p1`, glibc,
  musl, `vermagic=` in kernel modules, lighttpd, dnsmasq, curl, libupnp,
  U-Boot) and file names (`libuClibc-0.9.33.2.so`, `libc-2.27.so`,
  `/lib/modules/<version>`). Each component gets a `pkg:generic` purl and a CPE
  in the SBOM.
- **ELF hardening** - parsed with [goblin](https://crates.io/crates/goblin)
  for every ELF executable and shared library (32/64-bit, both endiannesses):
  NX (`PT_GNU_STACK`), PIE, RELRO (partial/full), stack canary imports,
  stripped `.symtab`, RPATH/RUNPATH. A summary table is printed at the end of
  the human report.
- **Filesystem** - world-writable files and non-sticky directories, setuid and
  setgid files.
- **AI models** - `.tflite`, `.onnx`, `.rknn`, `.kmodel`, `.engine`, `.pt`,
  `.mnn`, `.om`, `.bmodel`, `.cvimodel`, `.hef`, `.xmodel`, `.dlc`, `.gguf` and
  more. A known header (TFL3, RKNN, GGUF, zip, pickle, HDF5, protobuf) means
  plaintext; otherwise Shannon entropy above 7.95 bits/byte is taken as a sign
  of encryption.
- **Raw image** - SquashFS (v2-4, both endiannesses, with compression and
  size), UBI (erase blocks collapsed into one region), JFFS2 (runs of valid
  nodes), CramFS, uImage (header CRC verified), FIT vs plain DTB, gzip, xz and
  LZMA. Compression signatures inside an already identified filesystem are
  suppressed. Nothing is extracted: use the offsets with unblob, binwalk or `dd`.

## Offline component baseline

`COMP-001` compares detected versions with a small table of the oldest release
considered maintained, last reviewed **2026-12**. It is intentionally
conservative and is not a substitute for CVE data; use `--osv` for that.

| Component | Baseline | Note |
|---|---|---|
| busybox | 1.36.0 | 2023-01 |
| openssl | 3.5.0 | 3.5 LTS; 1.x and 3.0-3.4 are end-of-life |
| dropbear | 2022.83 | |
| openssh | 9.0 | 2022-04 |
| glibc | 2.35 | 2022-02 |
| uClibc | 1.0.0 | original uClibc unmaintained since 2012 |
| uClibc-ng | 1.0.45 | 2024-01 |
| musl | 1.2.0 | time64 |
| linux | 5.10 | oldest maintained LTS series |
| lighttpd | 1.4.65 | 2022-06 |
| dnsmasq | 2.90 | 2024-02 (KeyTrap) |
| curl | 8.0.0 | 2023-03 |
| libupnp (pupnp) | 1.14.0 | 2020-08 |
| U-Boot | 2022.07 | NFS/squashfs CVE fixes |

## OSV lookups (`--osv`)

With `--osv`, component names, versions and upstream repository URLs (no file
contents, no paths) are sent to `https://api.osv.dev/v1/querybatch` using OSV's
`GIT` ecosystem (repository URL + version). Matching advisories become
`COMP-002` findings and are added to the SBOM's `vulnerabilities` array.
Coverage for C projects depends on how OSV maps upstream tags to versions, so
an empty answer does **not** mean a component is free of vulnerabilities.
Vendor backports are invisible to any version-based lookup.

## Untrusted input

The scanned tree is treated as hostile, so that a firmware image cannot attack the
analyst's machine, the CI log or the tools that read the report:

- Symlinks are never followed, only regular files are read, and a file that changed
  between the directory walk and the read (other size, other inode, not a regular file
  any more) is counted as unreadable. The `open` call itself still follows a link swapped
  in at that instant; do not scan a tree that somebody else can modify concurrently.
- Default passwords are only tried against hash schemes with a bounded cost: DES crypt,
  MD5 crypt, SHA-256/512 crypt up to 20000 rounds, bcrypt up to cost 8, BSDi extended DES
  up to 20000 iterations and NetBSD `$sha1$` up to 30000 rounds; at most 32 hashes and
  5 s per account file, 1024 hashes and 30 s per run. Skipped accounts are listed under
  `notes`.
- At most 100 findings are kept per rule and file (one extra finding says how many were
  suppressed) and 50000 per scan (`stats.suppressed_findings` and a note say how many
  were dropped).
- In the human report, control characters from file names and file contents (ESC,
  newlines, C1 controls) are printed as `\xNN`. JSON and SARIF keep the original strings,
  escaped by the serializer; SARIF URIs are percent-encoded per path segment.
- Evidence never contains a full credential: URL userinfo, `-u user:pass`,
  `--password ...` and `*pass*/psk/key/token/secret = value` assignments are replaced
  with `***`, and recovered or matched secrets shorter than 8 characters show only their
  length.

## Limitations and honesty notes

- Every check is a heuristic over static files. Expect some false positives
  (e.g. a password-looking assignment that is never used) and false negatives
  (obfuscated scripts, custom binary configuration formats, credentials stored
  in NVRAM or a separate config partition).
- Services are reported when a boot file appears to start them; fwsift does not
  emulate the init system or resolve which scripts are actually enabled.
- `UPD-003` only sees shell-level logic. Signature checks implemented inside a
  vendor binary will be missed and produce a false positive.
- Version detection relies on version strings; stripped or patched builds may
  be missed or misreported, and backported fixes are not detected.
- Permission checks depend on the extractor preserving mode bits (run unblob or
  binwalk as a user that can restore them). Ownership is not checked because
  extractors rarely preserve it.
- Encryption detection for AI models is entropy-based; compressed formats with
  unknown headers can look encrypted.
- Raw image triage does not extract or decompress anything. Encrypted or
  vendor-proprietary containers are not recognised.

## Library use

The scanner is also a library crate:

```rust
let res = fwsift::scan_rootfs(std::path::Path::new("squashfs-root"), &fwsift::Options::default())?;
for f in &res.findings {
    println!("{} {} {}", f.severity, f.rule_id, f.path);
}
# Ok::<(), anyhow::Error>(())
```

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

All test fixtures are small synthetic files generated inside the tests. Please
never commit real vendor firmware to this repository.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Copyright (c) 2026 Reflex Hardware Security.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
