# Security policy

## Supported versions

hwntools is pre-1.0. Security fixes go into the latest minor release only.

| Version | Supported |
|---|---|
| 0.3.x | yes |
| < 0.3 | no, please upgrade |

## Reporting a vulnerability

**Please do not report security problems through public issues, discussions or pull
requests.**

Report privately through GitHub's
[private vulnerability reporting](https://github.com/reflex-hs/hwntools/security/advisories/new)
(Security tab, "Report a vulnerability"). If you cannot use GitHub, email
**contact@reflex-hs.jp** with "hwntools security" in the subject.

Please include:

- the affected version (`hwn --version`) and your OS / Python version,
- what an attacker can do and under which conditions,
- steps or a proof of concept to reproduce it (a crafted firmware image, a malicious device
  output, ...),
- whether you would like to be credited, and under which name.

We aim to acknowledge reports within 3 business days and to agree on a fix and disclosure
timeline with you. Fixes are published as a new release together with a GitHub Security
Advisory (and a CVE where appropriate). We follow coordinated disclosure and ask that you do
the same.

## Scope

hwntools processes **untrusted input by design**: firmware images, serial console output from
devices under test, and output from external tools. Examples of issues we treat as
vulnerabilities:

- path traversal, symlink or decompression-bomb issues in `firmware.unpack()` and the built-in
  extractor (writing outside the output directory, unbounded memory or disk use),
- code or command injection from device output, firmware contents or file names into the
  host (for example through the external tools hwntools runs, or the Docker invocation),
- a destructive operation (flash write/erase, `saveenv`) running without `force=True`,
- `mcpwarden.scan()` reading the workstation's own configuration without `discover=True`.

Out of scope: vulnerabilities in the devices you test with hwntools (report those to the
device vendor), in third-party tools such as unblob, binwalk, flashrom or OpenOCD (report
upstream), and findings that need an attacker who already controls your workstation.

The Reflex Rust tools (fwsift, bootlint, baudhound, mcpwarden) live in this repository under
`crates/`: report vulnerabilities in them here, the same way.
