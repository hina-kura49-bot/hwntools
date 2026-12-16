# Contributing to hwntools

Thanks for helping make hardware assessments easier to script. Bug reports, fixes, docs,
simulator improvements and reports from real hardware are all welcome.

- Questions and ideas: [GitHub Discussions](https://github.com/reflex-hs/hwntools/discussions)
- Bugs and concrete feature requests: [issues](https://github.com/reflex-hs/hwntools/issues/new/choose),
  also for fwsift, bootlint, baudhound and mcpwarden (they live in this repository now; mention
  the tool in the title, for example `fwsift: ...`)
- Security problems in hwntools or the Rust tools: **do not open a public issue**, see [SECURITY.md](SECURITY.md)

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

If you are looking for a first task, the
[`good first issue`](https://github.com/reflex-hs/hwntools/labels/good%20first%20issue) label
lists small, well-scoped issues with pointers to the code. For anything larger than a bug fix,
please open an issue or a discussion first so we can agree on the approach before you spend
time on it.

## Reports from real hardware

`uart`, `openocd`, `spiflash` and `tools` are still marked experimental because they have only
been tested against simulated devices and recorded tool output. If you ran hwntools on a board,
the [hardware report template](https://github.com/reflex-hs/hwntools/issues/new?template=hardware_support.yml)
asks for what we need: the board, adapter, U-Boot / OpenOCD / flashrom version, and the console
output **with secrets removed**. Only share output from devices you own or are allowed to test.

## Repository layout

```text
src/hwntools/        the Python package (hatchling, pyproject.toml at the root)
tests/               Python tests (pytest)
docs/, mkdocs.yml    the documentation site
examples/, benchmarks/
crates/              the Rust tools, one Cargo workspace (Cargo.toml and Cargo.lock at the root)
  fwsift/            firmware rootfs / image triage
  bootlint/          U-Boot env, FIT/DTB and kernel config audit
  baudhound/         UART detection in logic-analyzer captures
  mcpwarden/         MCP config and tool metadata audit
.github/workflows/   ci.yml (Python), rust.yml (Rust), release.yml (hwntools),
                     release-<tool>.yml (wheels of each Rust tool)
```

Each crate keeps its own `Cargo.toml`, `pyproject.toml` (maturin, for its PyPI wheels),
`README.md`, `CHANGELOG.md` and licenses (MIT or Apache-2.0). They were separate repositories
until they moved here with their history.

## Development setup

hwntools needs Python 3.10 or newer and a [Rust toolchain](https://rustup.rs) (1.88 or newer):
the Python API calls a Rust core, `hwntools._native`, built from `crates/hwntools-core` (the
code) and `crates/hwntools-py` (the PyO3 bindings) by [maturin](https://www.maturin.rs).
`pip install -e .` compiles it. After changing Rust code, run `maturin develop --release` (or
`pip install -e .` again) before `pytest`. The only runtime dependencies are the four Rust
tools from `crates/`, installed from PyPI as prebuilt wheels.

With [uv](https://docs.astral.sh/uv/):

```console
git clone https://github.com/reflex-hs/hwntools.git
cd hwntools
uv venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
uv pip install -e ".[dev,docs]"
```

With plain pip:

```console
git clone https://github.com/reflex-hs/hwntools.git
cd hwntools
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,docs]"
```

You do not need any hardware, and you do not need the external programs (`flashrom`,
`openocd`, `unblob`) to run the Python test suite. The tests use fake tools
and hide the real Rust binaries that `pip install -e .` puts next to python (see
`tests/conftest.py`).

## Working on the Rust core

New data processing goes into `crates/hwntools-core` as plain Rust (byte slices in, plain
values out, no Python types), with unit tests there. The one module that touches the file system
is `extract` (the built-in firmware extractor), and only through its path guard in
`extract/safe.rs`. `crates/hwntools-py` only converts
arguments and results and releases the GIL for heavy work; `src/hwntools/_native.pyi` gives
mypy the types. The Python module keeps the public API (dataclasses, defaults, argument
checks, docstrings) and calls `_native`. The Python test suite is the specification: a port
must pass it unchanged.

## Working on the Rust tools

You need a Rust toolchain ([rustup](https://rustup.rs)); the crates need Rust 1.88 or newer
(baudhound 1.89). From the repository root:

```console
cargo build --workspace
cargo test --workspace
cargo test -p fwsift --no-default-features    # fwsift without its optional network code
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
```

`cargo build -p bootlint`, `cargo test -p bootlint` and so on work on one tool. To try your
build through the Python wrappers, point hwntools at it, either one tool at a time
(`HWNTOOLS_FWSIFT=target/debug/fwsift`) or all of them for the integration test:

```console
HWNTOOLS_TEST_BIN_DIRS=$PWD/target/debug pytest tests/test_tools.py -k real_tools
```

The `[profile.release]` settings and `Cargo.lock` are shared at the workspace root. If you
change a tool's JSON output, update the wrapper in `src/hwntools/tools/` and the recorded
output in `tests/data/tools/` in the same pull request.

## Tests

```console
pytest                      # the whole suite, about a minute
pytest tests/test_uboot.py  # one file
pytest --cov                # with coverage, as CI runs it
```

CI runs the tests on Linux, macOS and Windows with Python 3.10 to 3.15. Tests that need a
POSIX pseudo-terminal or `/bin/sh` are marked with `posix_only` (see `tests/conftest.py`) and are
skipped on Windows.

**Tests must not need hardware.** Use the simulator (`hwntools.sim`), the fake OpenOCD server
in `tests/fake_openocd.py`, the fake external tools in `tests/fake_tools.py` and the synthetic
firmware images in `tests/fwimages.py`.

Optional integration tests:

- `HWNTOOLS_TEST_BIN_DIRS=<dirs>`: directories holding the Rust binaries (fwsift, bootlint,
  baudhound, mcpwarden); tests against the real tools run when set.
- `HWNTOOLS_TEST_DOCKER=1`: runs the unblob Docker tests (needs the
  `ghcr.io/onekey-sec/unblob` image and `mksquashfs`).

## Lint, format and types

```console
ruff check src tests examples
ruff format src tests examples        # CI runs: ruff format --check
mypy                                  # strict mode, configured in pyproject.toml
```

Code style in short: line length 100, type hints everywhere in `src/` (the package ships
`py.typed`), Google-style docstrings (`Args:`, `Returns:`, `Raises:`) with Markdown.

## Documentation

The site at <https://hwntools.reflex-hs.jp> is built with
[MkDocs Material](https://squidfunk.github.io/mkdocs-material/) and
[mkdocstrings](https://mkdocstrings.github.io/). Pages live in `docs/`, the API reference is
generated from docstrings, and the CLI page from the real `hwn` argument parser.

```console
mkdocs serve                 # live preview on http://127.0.0.1:8000
mkdocs build --strict        # what CI runs on every pull request
```

Keep code examples runnable. If an example needs hardware, show the simulator version too.

## Packaging check

```console
python -m build
twine check --strict dist/*
```

## Adding a simulator feature

The simulator (`src/hwntools/sim.py`) is what makes hardware-free tests, docs and tutorials
possible, so it is a great place to contribute. The fakes model what matters for scripting
(echo, prompts, timing, output formats); they are not emulators.

1. **Find the real output.** Copy the exact text a real device prints (a U-Boot command, a
   login prompt, an error message), including line endings. Strip anything identifying.
2. **Add the behaviour.** For a new U-Boot command, add a branch to `FakeUBoot._run()` and a
   small helper method (see `_printenv()` and `_md()`). Emit output with `self._say()` /
   `self.emit()` and use `self.nl` for line endings. For the Linux side, look at
   `FakeLinuxShell`. New knobs go into the constructor as keyword arguments with defaults that
   keep the current behaviour.
3. **Test it.** Drive the fake through the public API, in-process with `SimTube`:

   ```python
   from hwntools import UBoot
   from hwntools.sim import FakeUBoot, SimTube

   def test_fake_uboot_version() -> None:
       ub = UBoot(SimTube(FakeUBoot(autoboot_delay=5), timeout=2))
       ub.interrupt(timeout=3)
       assert "U-Boot 2020.04" in ub.run("version")
   ```

   Use `PtyBridge` only when you need a real serial port, and mark that test `posix_only`.
4. **Document it** in the `FakeUBoot` / `FakeLinuxShell` docstring (it feeds the API reference)
   and, if it is user-visible, in `docs/getting-started/simulator.md`.

## Safety rules for new features

- Destructive operations (anything that writes flash, erases, or saves persistent settings)
  must require `force=True` and raise `SafetyError` otherwise.
- Never default to probing or scanning the user's own machine; inputs must be explicit.
- Do not add third-party dependencies to the core. Optional features go behind an extra or an
  external program that is detected at runtime.

## Commits and pull requests

- Keep each pull request focused on one change, with tests.
- Write commit subjects in the imperative mood and under about 72 characters, for example
  `Add sf probe to FakeUBoot` or `Fix autobaud early stop on short replies`. Explain the *why*
  in the body when it is not obvious.
- Add a line to `CHANGELOG.md` under the "Unreleased" heading (Added / Changed / Fixed /
  Removed), following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Changes to a
  Rust tool go into that crate's `CHANGELOG.md` (`crates/<tool>/CHANGELOG.md`).
- Make sure `pytest`, `ruff check`, `ruff format --check`, `mypy` and, for doc changes,
  `mkdocs build --strict` pass locally; for Rust changes, the `cargo` commands above. The pull
  request template has a checklist.
- First-time contributors' CI runs need a maintainer's approval; that is a GitHub default,
  not a judgement on your change.

Maintainers review pull requests, usually within a few days. Releases are described in
[RELEASING.md](RELEASING.md).

## License

By contributing you agree that your contributions are licensed under the project's
[MIT license](LICENSE), or, for code under `crates/`, under MIT or Apache-2.0 as stated in each
crate. The illustrations in `docs/art/` come from
[Reflex Design](https://github.com/reflex-hs/reflex-design) and are licensed separately under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
