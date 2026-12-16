# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
Fixes from an audit that treated firmware images, extracted trees, capture files, MCP configs and
connected devices as hostile input.

- Firmware extraction: the post-scan after unblob/binwalk no longer follows a symlink named
  `<chunk>.hwn` out of the output directory, `uimage-name.txt` goes through the path guard, and a
  name collision in one chunk is a warning instead of a failed unpack.
- Built-in extractor: limits on total inflated bytes (4 GiB), wall-clock time (10 min), failed
  decompression attempts, U-Boot env candidates and signature matches, shared by the whole unpack
  including the post-scan. `find_signatures()` returns at most 250,000 matches and sets
  `.truncated`.
- External tools get paths after `--` and option values as `--opt=value`, so a file named
  `--output=/x` can no longer be taken as an option. Tool lookup checks pip `--user` and
  `~/.cargo/bin` before `PATH` and never finds a bare command through the working directory.
- Docker backend mounts only the image (from a private temp dir), not its whole directory.
- Devices: `Tube.max_buffer` (256 MiB), `OpenOCD.max_reply` (64 MiB) and
  `LinuxShell.read_file(max_size=1 GiB)` bound what a device can make the host buffer;
  `recvregex()` no longer rescans the whole buffer on every read.
- Control characters from images, devices and scanned files are shown as `\xNN` in hwntools'
  terminal and log output and in the text reports of all four Rust tools.
- Credentials are redacted from evidence in every output format of fwsift, bootlint and
  mcpwarden (URL userinfo and query values, `-u user:pass`, `--password`, `*psk/token/key=`
  values, known token formats); short secrets show only their length.
- fwsift: default-password trials are limited to bounded-cost hash schemes and per-file/per-run
  budgets; findings are capped (100 per rule and file, 50,000 per scan); SARIF URIs are
  percent-encoded; the absolute scan path is only reported with `--absolute-paths`.
- bootlint: U-Boot variable expansion is bounded, directory scans no longer open FIFOs or device
  nodes, and the device tree, FIT and env parsers no longer take quadratic time.
- mcpwarden: a source file containing `exec(')` no longer aborts the scan; symlinked configs
  inside a scanned directory are skipped with a warning; `command` is split without touching the
  filesystem; inputs have size limits and no quadratic paths.
- baudhound: `.sr` archives are read with limits on decompressed size and edge count; captures
  are limited to 256 channels with names of at most 64 characters.
- Release builds of the Rust tools enable integer overflow checks. Release workflows refuse tags
  that are not on `main` and pin maturin, the Rust toolchain, `build` and `twine`.

### Changed
- **The data processing moves to Rust.** A Rust core, `hwntools._native` (built from
  `crates/hwntools-core` with PyO3 bindings in `crates/hwntools-py`), now does the signature
  scan (`find_signatures`, about 13x faster), entropy (about 30x), the CRCs (CRC-32C about
  100x) and the `md.b` / `printenv` parsers, with results identical to the Python code they
  replace. The Python API is unchanged. Wheels are built per platform by maturin (abi3, one
  per platform for every Python from 3.10); building from the sdist needs a Rust toolchain.
  `Signature.parse` also takes the name of a built-in parser (`"uimage"`, `"jffs2"`, ...);
  custom Python parsers still work. The `HWNTOOLS_NO_NATIVE` switch and
  `hwntools._backend` are gone: there is no second, pure-Python implementation.
- **The built-in extractor moves to Rust as well** (`unpack(backend="python")` and the
  post-scan after unblob/binwalk): tar, cpio, ZIP, gzip/xz/LZMA/bzip2, uImage, FDT/FIT,
  `IKCFG`, U-Boot environments and the SquashFS/UBI/JFFS2 hand-off, with the same limits,
  file names, warnings and notes, and the path guard (`safe_join`, `safe_dir`) with it.
  `FallbackExtractor`, `Limits`, `UnsafePathError` and `ExtractionLimitError` keep their
  Python API; the GIL is released while it works. Decompression uses zlib-rs and
  libbz2-rs-sys (Rust ports of zlib and libbzip2) and liblzma built from its vendored
  sources. Corrupt tar, ZIP, bzip2 or LZMA data inside an archive is now a warning on that
  archive or member instead of an exception that ended the whole unpack.
- **The tube engine, the utilities and the device helpers' parsing move to Rust as well.**
  `Tube.buffer` is now a Rust receive buffer (`hwntools._native.RecvBuffer`) that compares equal
  to `bytes` and supports `len()`, `bytes()`, `in` and slicing; the delimiter search and
  `max_buffer` live there. `remote` and `process` read through a background thread in Rust (TCP
  socket and stdout pipe) with a bounded queue, without holding the GIL;
  `remote.from_socket()` takes the socket over. `recvregex()` still matches with Python's
  `re`, and the loops around `_recv_raw()` stay in Python so that `SimTube` and other Python
  tubes work as before; serial ports stay on pyserial. `cyclic`/`cyclic_find` (about 50-130x
  faster), `hexdump`, `xor` (about 60x), `printable_ratio`, `safe_text`, the autobaud score,
  the flashrom `Found ...` parser, OpenOCD reply handling (`catch` results, `read_memory`,
  `mem2array`, `reg`, `write_memory` commands, Tcl quoting), the Linux shell prompt
  classification and command framing, U-Boot echo removal, `setenv` quoting and `bootargs`
  merging, and the console's hex view and log timestamps are computed in Rust, with the same
  results as before on several hundred thousand differential test inputs.
- `pip install hwntools` now installs fwsift, bootlint, baudhound and mcpwarden as well (they
  were only in the `tools` extra). They come as prebuilt binaries from PyPI and are limited to
  the platforms that have wheels (Linux x86_64/aarch64 with glibc or musl, macOS x86_64/arm64,
  Windows x86_64), so installing hwntools never needs a Rust toolchain. On other platforms they
  are skipped as before; `pip install "hwntools[tools]"` still builds them from source there.
  The `tools` and `all` extras are kept for compatibility.
- The four Rust tools moved into this repository with their history, as a Cargo workspace under
  `crates/`. Their CI and wheel releases run from here (`rust.yml`, `release-<tool>.yml`, tags
  `<tool>-vX.Y.Z`), and issues for all five tools go to the hwntools issue tracker. The old
  repositories will be archived.
- The "tool not installed" message says whether the tool should have come with hwntools on this
  platform, and points `cargo install` at this repository
  (`cargo install --git https://github.com/reflex-hs/hwntools fwsift`).

### Deprecated
- `remote.sock` and `OpenOCD.sock` now return a duplicate of the connection's socket and warn
  with `DeprecationWarning`; they will be removed in the next release. Socket options and
  `getpeername()` work on it, but reading from it takes data away from the tube, which reads the
  socket in Rust. The duplicate is closed with the tube.

### Fixed
- `remote(strip_telnet=True)` removes a Telnet IAC sequence that arrives split across two reads
  instead of passing half of it through as data (#49).
- `cyclic()` with a one-letter alphabet no longer crashes with `IndexError`, `cyclic(alphabet=b"")`
  returns `b""`, and `cyclic_find()` returns `-1` instead of a bogus negative offset when the
  needle is shorter than `n` (an empty needle raises `ValueError`).
- `fw analyze` no longer reports `Findings: none` when nothing was scanned: a missing fwsift
  or bootlint, a scan that failed, or an image where no root filesystem was found now gives
  `Findings: not scanned (...)`. `AnalysisResult` has `scanned` and `not_scanned`, the JSON
  output has `"scanned"` and `"not_scanned"`, and `--fail-on` exits with status 3 when the
  scan was incomplete and no finding reached the threshold (#20, #35).
- `fw analyze` takes an already extracted directory (for example `squashfs-root`) and scans it
  in place without unpacking or writing into it; `fw unpack` on a directory says so instead of
  printing only the path (#35).
- Root filesystems are recognised by a score instead of requiring top-level `etc/` plus `bin/`
  or `sbin/`, so minimal initramfs roots (`init`, `etc/`, `usr/sbin/<daemon>`) and usr-merged
  roots (`bin -> /usr/bin`) are scanned. Symlinks in the image are never resolved on the host
  (#34).
- With `backend="auto"`, a partial native unblob result is kept when the retry in Docker fails,
  a backend that fails is reported as a warning and the next one is tried, and a failure
  without output says so (and where the log is) instead of ending in an empty error. A Docker
  run that wrote no report is no longer taken for a success because native unblob left one
  (#24).
- JFFS2 is only recognised when a node header checks out (known node type, sane length and
  header CRC), and one match covers the whole run of nodes, with its real size. The 2-byte
  magic alone gave over a thousand hits inside compressed kernels and in plain PDFs (#25).
- Built-in extractor: a carve whose external extractor produced nothing no longer counts as
  consumed, so the data after it is still scanned (with a "likely a false positive"
  warning), and a carve whose size is unknown stops at the next validated object instead of
  running to the end of the image and hiding it (#32).
- Built-in extractor: ZIP archives (at offset 0 or embedded) are extracted with the same path
  and size checks as tar and cpio; encrypted members and symlinks are reported, not
  extracted, and nothing inside the archive is carved again (#43).
- `UBoot.dump()` / `hwn uboot dump` no longer resume into a file from another dump, which
  silently mixed two regions. A record of the job (`<out>.hwn-dump.json`: address and size)
  sits next to the file while the dump runs and is removed when it completes; a file whose
  record shows another address, or that has no record (a finished dump, a file from
  elsewhere), is refused with a message pointing at `resume=False` / `--no-resume` (#50).
- Install docs: a note for hwntools 0.3.0, which has no `tools` extra, on installing the Rust
  tools next to it. CI runs on Python 3.14 and 3.15 too, and the classifiers list them (#63).

## [0.4.0] - 2026-12-07

### Added
- `pip install "hwntools[tools]"` installs prebuilt binaries of fwsift, bootlint, baudhound and
  mcpwarden from PyPI (wheels for Linux x86_64/aarch64 glibc and musl, macOS arm64/x86_64 and
  Windows x86_64), so the Rust tools no longer need a Rust toolchain. mcpwarden is published
  as `hwntools-mcpwarden` because `mcpwarden` is too close to an existing PyPI project name.
  `cargo install --git ...` still works as a fallback. `all` now includes `tools`.
- Auto-reconnect: `serial(..., reconnect=True, reconnect_timeout=60)` waits for a USB-serial
  adapter that dropped off the bus to come back, finds it again by USB VID/PID/serial number
  (also under a new device name), reopens it with the same settings and raises the new
  `ReconnectedError` so the caller can resynchronise. `UBoot.dump()` handles it by itself and
  carries on from the last complete chunk; if the adapter does not come back, the partial file
  is kept and the same call resumes it. `hwn console --reconnect` and
  `hwn uboot dump --reconnect` (with `--reconnect-timeout`) expose it on the command line; the
  console marks reconnects in its session log.
- USB selectors as ports: `serial("usb:0403:6001:A50285BI")`, `"usb:A50285BI"` or
  `"usb:10c4:ea60"` (also for `--port` and `hwn console`), plus `list_ports()`, `find_port()`
  and the new `hwn ports` command (`--usb`, `--json`).
- `UBoot(settle=..., always_settle=...)` to tune how long the line must be quiet before a
  command when the console state is uncertain.
- `benchmarks/bench_waits.py` measures command round trips and dumps on the simulator, over a
  pseudo-terminal with pyserial and through a tube paced like a real UART.

### Changed
- `hexdump()` builds its hex and ASCII columns with `bytes.hex(" ")` and a
  translate table instead of per-byte f-strings, so large dumps format much
  faster (about 6.8x on 1 MiB). Output is unchanged. Thanks to @haseemajaz (#13).
- Faster U-Boot and Linux shell commands: the fixed 20 ms wait before every command is gone.
  After a command ended cleanly at the prompt, the next one is sent right away; hwntools only
  waits for the line to go quiet when the state is uncertain (first command, after a timeout or
  a reconnect, or when stray output arrives after the prompt), and that quiet time scales with
  the baud rate. On the simulator a 256 KiB `dump()` went from 1.57 s to 0.15 s and 200 short
  commands from 4.6 s to 3 ms; on a 115200 baud line the line itself remains the limit.
- `UBoot.md()` scales its timeout with the tube's baud rate, so large chunks no longer time
  out on slow lines (9600 baud and below).
- Tool discovery also looks in the scripts directory of the running Python environment (where
  pip puts the prebuilt binaries, even when the environment is not activated, as with pipx)
  and in pip's `--user` scripts directory. The "tool not found" message suggests
  `pip install "hwntools[tools]"` first.

### Fixed
- A U-Boot prompt string in the middle of a line, such as `=> ` in the ASCII column of `md.b`
  output while dumping a U-Boot image, no longer ends a command early (which made the chunk
  fail to parse and be retried).

## [0.3.0] - 2026-12-05

### Added
- `hwn learn`: an interactive terminal tutorial on the built-in simulator, like rustlings or
  vimtutor. Nine lessons (0 to 8, the same as the Learn track of the docs) each create an
  exercise file with TODOs in a workspace (`./hwn-learn` by default); `hwn learn check`
  runs it in a child process against a simulated device and grades the result (random
  baud rates, serial numbers and reset vectors where a fixed answer could be copied).
  Also `check --watch` (re-check on save and move on), progressive `hint`, `solution`
  (asks first), `reset`, `hwn learn console` (stop U-Boot by hand, lesson 3) and progress
  saved in `.hwn-learn.json`. Offline; lesson 6 is skipped on Windows (needs `/bin/sh`).
- `hwntools.learn.lab`: the Learn track's practice device (synthetic router firmware,
  `sf read`, loose cable, garbling UART, OpenOCD stand-in, CTF board), moved from
  `docs/learn/lab.py` into the package so the docs and `hwn learn` share one copy. The
  docs lessons now import it instead of asking you to download `lab.py`.
- `hwn console`: an interactive serial console for real ports, pyserial URLs, `tcp:HOST:PORT`
  (ser2net) and the simulator (`--sim`). Keys are sent one by one, so Ctrl-C reaches the
  target; Ctrl-] quits; Ctrl-T opens a small menu (send BREAK, hex view, local echo).
  `--log FILE` appends everything received, framed per session, with optional per-line
  `--timestamps`. `-b auto` runs autobaud first. Also available as `hwntools.console.Console`.
- `unpack(force=True)` and `hwn fw unpack|analyze --force` redo an earlier extraction. Only
  directories created by `unpack()` (marked with `.hwntools/unpack.json`) are ever cleared;
  other non-empty directories are refused even with `force`.
- `uart.looks_like_console()` and `autobaud(stop_on_clean=True)`; `hwn autobaud --all` keeps
  trying every rate.
- `UnpackResult.notes` and `AnalysisResult.notes` for informational messages.

### Fixed
- `autobaud` stops as soon as a rate yields clean console text. Short replies at the right rate
  (a bare prompt or banner) could score just under `stop_score=0.95`, so the scan used to try
  all 18 rates (about 27 s) even after finding the right one.
- `UnpackResult.tree()` / `hwn fw unpack --tree` list every entry under its parent directory
  (the listing used to follow breadth-first walk order, so the indentation was misleading).
- Informational messages such as "U-Boot env found at 0x1000" are printed as `info:` and moved
  from `warnings` to `notes`; `warning:` is kept for real problems.
- The "tool not found" message for fwsift, bootlint, baudhound and mcpwarden suggests
  `cargo install --git https://github.com/reflex-hs/<tool>`, which works today (the tools are
  not on crates.io yet).

## [0.2.0] - 2026-12-03

### Removed
- `glitch` module (`GlitchSweep`, ChipWhisperer adapter) and the `chipwhisperer` extra. It was only a
  parameter-sweep skeleton untested on real glitch hardware; fault injection is better served
  by hardware-specific tooling for now.

### Changed
- `uart`, `openocd`, `spiflash` and `tools` are marked experimental until validated on real
  hardware.
- Tests for autobaud and process tubes are robust on slow and Windows CI runners.

## [0.1.0] - 2026-12-03

### Added
- `context` (log level, timeouts, arch/endianness, serial defaults) and pwntools-style `log`
  with progress lines.
- Tubes with a common API: `serial` (pyserial, optional extra), `remote` (TCP, optional telnet
  IAC stripping) and `process`.
- `UBoot`: autoboot interrupt, prompt detection, commands, env read/write, `saveenv(force=True)`,
  resumable `md.b` dumps with retries, bootargs injection, `audit_env()` via bootlint.
- `LinuxShell`: prompt classification, login, explicit default-credential check, marker-framed
  commands, file exfiltration (base64/hexdump/od) and upload (base64/printf).
- `uart.autobaud` for live ports and `autobaud_from_capture` via baudhound.
- `OpenOCD` TCL RPC client and `Flashrom` wrapper with double-read verification.
- `firmware`: entropy, signature scanning, carving, multi-backend `unpack()` (native unblob,
  unblob in Docker, binwalk v2/v3, pure-Python fallback with path-traversal and
  decompression-bomb guards) and `analyze()` (fwsift + bootlint).
- `tools`: wrappers for the fwsift, bootlint, baudhound and mcpwarden CLIs.
- `glitch.GlitchSweep` with CSV/JSONL logging and an optional ChipWhisperer adapter.
- `sim`: fake U-Boot and Linux shell devices, in-process or on a pseudo-terminal.
- `util`: packing, `flat`, `hexdump`, `xor`, `cyclic`, CRC helpers.
- `hwn` CLI: `uboot dump|env`, `autobaud`, `hexdump`, `entropy`, `sigs`, `fw unpack|analyze`.
