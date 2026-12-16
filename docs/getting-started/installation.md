# Installation

hwntools needs **Python 3.10 or newer** and runs on Linux, macOS and Windows (the
pseudo-terminal simulator, `PtyBridge`, is POSIX only).

```console
pip install hwntools            # core + prebuilt fwsift, bootlint, baudhound, mcpwarden
pip install "hwntools[serial]"  # + pyserial for real serial ports
```

The Python API (tubes over TCP and processes, the U-Boot and Linux shell helpers, the OpenOCD
client, firmware analysis and the utilities) sits on a Rust core, `hwntools._native`, built
from [`crates/hwntools-core`](https://github.com/reflex-hs/hwntools/tree/main/crates/hwntools-core).
It does the data processing (signature scans, entropy, CRCs, console and reply parsing, the
tube receive buffer, the TCP and process transports, the utilities) and comes
compiled inside the wheels for Linux (x86_64/aarch64, glibc and musl), macOS and Windows x86_64,
one wheel per platform for every Python from 3.10. On other platforms pip builds it from the
source distribution, which needs a [Rust toolchain](https://rustup.rs) (1.88 or newer). There
are no third-party Python dependencies. `pip install hwntools` also installs the [Reflex Rust
tools](#the-reflex-rust-tools) as prebuilt binaries where they exist, and puts the
[`hwn` command](../guides/cli.md) on your `PATH`.

!!! note "hwntools 0.3.0"
    The Rust tools come with `pip install hwntools` from 0.4.0 on. hwntools 0.3.0 has no
    `tools` extra (`pip install "hwntools[tools]"` warns and installs nothing more); install
    the tools next to it with `pip install fwsift bootlint baudhound hwntools-mcpwarden`.
    `hwn --version` shows which version you have.

## Extras

| Extra | Pulls in | Needed for |
|---|---|---|
| `serial` | `pyserial` | `serial()` / `serialtube`, `hwn uboot ...`, `hwn autobaud`, `hwn ports`, `PtyBridge` |
| `tools` | `fwsift`, `bootlint`, `baudhound`, `hwntools-mcpwarden` | the [Reflex Rust tools](#the-reflex-rust-tools) on every platform, built from source where there are no prebuilt binaries (kept for compatibility; a plain install already has them elsewhere) |
| `all` | `pyserial` and the `tools` extra | everything that is pip-installable |
| `dev` | pytest, ruff, mypy, build, twine, ... | development (see [Contributing](../contributing.md)) |
| `docs` | MkDocs Material, mkdocstrings | building this documentation site |

## Optional external programs

hwntools never installs or downloads these for you (apart from the Reflex Rust tools, see
below). They are used when present:

| Program | Used by |
|---|---|
| `flashrom` | [`Flashrom`](../guides/spi-flash.md) (SPI flash read/write) |
| `openocd` | [`OpenOCD`](../guides/openocd.md); you start OpenOCD yourself, hwntools connects to its TCL RPC port |
| `unblob` (native, or the `ghcr.io/onekey-sec/unblob` Docker image) | [`firmware.unpack()`](../guides/firmware.md) |
| `binwalk` (v2 or v3) | `firmware.unpack()` fallback |
| `unsquashfs`, `ubireader_extract_files`, `jefferson` | SquashFS, UBI and JFFS2 in the built-in extractor |
| `fwsift`, `bootlint`, `baudhound`, `mcpwarden` | [`firmware.analyze()`](../guides/firmware.md#findings-with-fwsift-and-bootlint) and [`hwntools.tools`](../reference/tools.md) |

### The Reflex Rust tools

`fwsift`, `bootlint`, `baudhound` and `mcpwarden` are Rust command-line tools from Reflex
Hardware Security. Their source lives in the hwntools repository under
[`crates/`](https://github.com/reflex-hs/hwntools/tree/main/crates), and each is published on
PyPI as wheels that contain the compiled binary (the same approach as ruff and uv). They are
dependencies of hwntools, so `pip install hwntools` installs all four without a Rust toolchain.
They also work on their own:

```console
pipx install fwsift              # one tool as a standalone command
```

| Tool | PyPI package | Binary |
|---|---|---|
| fwsift | [`fwsift`](https://pypi.org/project/fwsift/) | `fwsift` |
| bootlint | [`bootlint`](https://pypi.org/project/bootlint/) | `bootlint` |
| baudhound | [`baudhound`](https://pypi.org/project/baudhound/) | `baudhound` |
| mcpwarden | [`hwntools-mcpwarden`](https://pypi.org/project/hwntools-mcpwarden/) | `mcpwarden` |

Wheels are built for Linux (x86_64 and aarch64, glibc 2.17+ and musl), macOS (Apple Silicon
and Intel) and Windows (x86_64). hwntools only depends on the tools on those platforms, so that
installing it never needs Rust. Elsewhere (for example 32-bit ARM, Windows on ARM or FreeBSD)
the tools are skipped and hwntools works without them; build them from source with a
[Rust toolchain](https://rustup.rs) (1.88 or newer):

```console
pip install "hwntools[tools]"    # builds the four tools from their source distributions
# or with Cargo:
cargo install --locked --git https://github.com/reflex-hs/hwntools fwsift
cargo install --locked --git https://github.com/reflex-hs/hwntools bootlint
cargo install --locked --git https://github.com/reflex-hs/hwntools baudhound
cargo install --locked --git https://github.com/reflex-hs/hwntools mcpwarden
```

If pip still tries to build a tool from source on your machine (for example a 32-bit Python on
a 64-bit ARM Linux kernel reports `aarch64` but cannot use the aarch64 wheels), install hwntools
without its dependencies: `pip install --no-deps hwntools` (add `pyserial` yourself if you need
serial ports).

hwntools finds each binary through `$HWNTOOLS_<NAME>` (for example `HWNTOOLS_FWSIFT`, the path
to the executable), then the scripts directory of the Python environment hwntools runs in
(where pip put it, even if that environment is not activated, as with pipx), then `PATH`, then
pip's `--user` scripts directory, then `~/.cargo/bin` (or `$CARGO_HOME/bin`).

## Check the installation

```console
$ hwn --version
hwntools 0.4.0
$ python -c "import hwntools; print(hwntools.__version__)"
0.4.0
```

Next: [try everything against the simulator](simulator.md), no hardware needed.
