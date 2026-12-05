# Installation

hwntools needs **Python 3.10 or newer** and runs on Linux, macOS and Windows (the
pseudo-terminal simulator, `PtyBridge`, is POSIX only).

```console
pip install hwntools            # core: zero third-party dependencies
pip install "hwntools[serial]"  # + pyserial for real serial ports
pip install "hwntools[tools]"   # + prebuilt fwsift, bootlint, baudhound, mcpwarden (no Rust)
```

The core (tubes over TCP and processes, the U-Boot and Linux shell helpers, the OpenOCD
client, firmware analysis and the utilities) imports without any extra packages. Installing
the package also puts the [`hwn` command](../guides/cli.md) on your `PATH`.

## Extras

| Extra | Pulls in | Needed for |
|---|---|---|
| `serial` | `pyserial` | `serial()` / `serialtube`, `hwn uboot ...`, `hwn autobaud`, `hwn ports`, `PtyBridge` |
| `tools` | `fwsift`, `bootlint`, `baudhound`, `hwntools-mcpwarden` | prebuilt binaries of the [Reflex Rust tools](#the-reflex-rust-tools) |
| `all` | `pyserial` and the `tools` extra | everything that is pip-installable |
| `dev` | pytest, ruff, mypy, build, twine, ... | development (see [Contributing](../contributing.md)) |
| `docs` | MkDocs Material, mkdocstrings | building this documentation site |

## Optional external programs

hwntools never installs or downloads these for you. They are used when present:

| Program | Used by |
|---|---|
| `flashrom` | [`Flashrom`](../guides/spi-flash.md) (SPI flash read/write) |
| `openocd` | [`OpenOCD`](../guides/openocd.md); you start OpenOCD yourself, hwntools connects to its TCL RPC port |
| `unblob` (native, or the `ghcr.io/onekey-sec/unblob` Docker image) | [`firmware.unpack()`](../guides/firmware.md) |
| `binwalk` (v2 or v3) | `firmware.unpack()` fallback |
| `unsquashfs`, `ubireader_extract_files`, `jefferson` | SquashFS, UBI and JFFS2 in the built-in extractor |
| `fwsift`, `bootlint`, `baudhound`, `mcpwarden` | [`firmware.analyze()`](../guides/firmware.md#findings-with-fwsift-and-bootlint) and [`hwntools.tools`](../reference/tools.md) |

### The Reflex Rust tools

`fwsift`, `bootlint`, `baudhound` and `mcpwarden` are standalone Rust command-line tools from
Reflex Hardware Security. They are published on PyPI as wheels that contain the compiled
binary (the same approach as ruff and uv), so no Rust toolchain is needed:

```console
pip install "hwntools[tools]"   # all four
pip install fwsift bootlint      # or only the ones you need
```

| Tool | PyPI package | Binary |
|---|---|---|
| fwsift | [`fwsift`](https://pypi.org/project/fwsift/) | `fwsift` |
| bootlint | [`bootlint`](https://pypi.org/project/bootlint/) | `bootlint` |
| baudhound | [`baudhound`](https://pypi.org/project/baudhound/) | `baudhound` |
| mcpwarden | [`hwntools-mcpwarden`](https://pypi.org/project/hwntools-mcpwarden/) | `mcpwarden` |

Wheels are built for Linux (x86_64 and aarch64, glibc and musl), macOS (Apple Silicon and
Intel) and Windows (x86_64). On other platforms, or to build from source, use Cargo:

```console
cargo install --git https://github.com/reflex-hs/fwsift
cargo install --git https://github.com/reflex-hs/bootlint
cargo install --git https://github.com/reflex-hs/baudhound
cargo install --git https://github.com/reflex-hs/mcpwarden
```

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
