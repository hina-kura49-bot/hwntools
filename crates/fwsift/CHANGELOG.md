# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Prebuilt binaries on PyPI: `pip install fwsift` (or `pipx install fwsift`)
  installs the `fwsift` command without a Rust toolchain. Wheels are built with maturin
  for Linux x86_64/aarch64 (manylinux and musllinux), macOS arm64/x86_64 and Windows
  x86_64 by the new `release` workflow, which publishes them to PyPI with Trusted
  Publishing when a `v*` tag is pushed.

## [0.1.0] - 2026-12-03

### Added

- Scanner for extracted firmware root filesystems (never follows symlinks,
  parallel file processing, configurable size limit).
- Credential checks: empty passwords, hashes in `/etc/passwd`, DES/MD5 crypt,
  built-in default-password cracking, UID 0 aliases, hardcoded passwords in
  scripts and configs (`CRED-001`..`CRED-006`).
- Secret checks: PEM/DER private keys, pre-generated SSH host keys with
  fingerprints, certificates, API token patterns (`KEY-001`..`KEY-004`).
- Service checks: telnetd, dropbear/sshd, adbd, gdbserver, bind shells,
  unauthenticated serial console shells, `console=` boot arguments
  (`SVC-001`..`SVC-007`).
- Insecure update checks: cleartext downloads, disabled TLS verification,
  flashing without signature verification (`UPD-001`..`UPD-003`).
- Component detection for busybox, OpenSSL, dropbear, OpenSSH, glibc, uClibc,
  uClibc-ng, musl, Linux, lighttpd, dnsmasq, curl, libupnp and U-Boot with an
  offline baseline (`COMP-001`) and opt-in OSV lookups (`COMP-002`, `--osv`).
- ELF hardening checks via goblin: NX, PIE, RELRO, stack canary, stripped,
  RPATH/RUNPATH (`ELF-001`..`ELF-006`).
- World-writable and setuid/setgid files (`PERM-001`, `PERM-002`).
- On-device AI model detection with entropy-based encryption heuristic
  (`AI-001`, `AI-002`).
- Raw image triage: SquashFS, UBI, JFFS2, CramFS, uImage, FIT/DTB, gzip, xz,
  LZMA signatures with offsets.
- Output formats: human report, JSON, SARIF 2.1.0, CycloneDX 1.5 SBOM;
  `--fail-on` exit codes.

[Unreleased]: https://github.com/reflex-hs/fwsift/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/reflex-hs/fwsift/releases/tag/v0.1.0
