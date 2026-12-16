# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Prebuilt binaries on PyPI: `pip install bootlint` (or `pipx install bootlint`)
  installs the `bootlint` command without a Rust toolchain. Wheels are built with maturin
  for Linux x86_64/aarch64 (manylinux and musllinux), macOS arm64/x86_64 and Windows
  x86_64 by the new `release` workflow, which publishes them to PyPI with Trusted
  Publishing when a `v*` tag is pushed.

### Security

Hardening against hostile inputs (files from an untrusted device):

- Variable expansion is bounded (64 KiB and 4096 substitutions per value, 16 MiB per
  environment). A 1.7 KiB environment with nested references used more than 6 GB of
  memory. Truncation is reported in the details.
- A directory scan no longer opens FIFOs, sockets or device nodes (a FIFO blocked the
  audit forever), and files are checked on the opened handle before they are read.
- The DTS parser, the hush command splitter, reachability analysis and FIT reference
  checks are linear; inputs of 1-3 MiB took up to a minute. Device trees are limited to
  200000 nodes, 1000000 properties and 4096 top-level source blocks.
- The human report prints control characters from the input as `\xNN` (terminal escape
  injection, forged report lines).
- Evidence and details no longer contain full credentials (URL userinfo,
  `-u user:pass`, `--password`, `*pass*/psk/key/token/secret=` values).
- `--env-size` / `--env-offset` values that overflow are rejected, and BL-FIT-010
  evidence shows at most the first 64 bytes of a stored hash value.

### Changed

- A FIFO or device named on the command line is rejected with "not a regular file".

## [0.1.0] - 2026-12-03

### Added

- U-Boot environment auditing for text (`fw_printenv`, `uEnv.txt`, `setenv`
  scripts) and binary blobs (CRC32, redundant flag byte, endianness and size
  auto-detection, `--env-size` / `--env-offset`).
- Boot path reachability analysis through `run` and `${var}` references.
- Kernel command line checks shared by bootargs, `/chosen/bootargs` and
  `CONFIG_CMDLINE`.
- FIT image auditing: hash/signature inventory, algorithm strength,
  configuration vs. image signing, `sign-images` / `hashed-nodes` coverage,
  embedded hash verification, unit-address node names, nested DTB and
  IKCONFIG audits; `.its` source support.
- Device tree auditing: control DTB `/signature` keys and `required` mode,
  debug peripherals, UARTs, USB OTG, `/chosen`; `.dts` source support.
- Kernel config hardening checks (31 rules) with a weighted score; `.config`,
  gzip (`/proc/config.gz`) and IKCONFIG-in-kernel inputs.
- Human, JSON and SARIF 2.1.0 output; `--fail-on`, `--min-severity`,
  directory scanning and `--list-rules`.
