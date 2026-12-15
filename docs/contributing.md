# Contributing

!!! tip "The full guide"
    This page is a summary. The complete guide, with the commit conventions and how to add a
    simulator feature, is
    [CONTRIBUTING.md](https://github.com/reflex-hs/hwntools/blob/main/CONTRIBUTING.md) on
    GitHub. Ask questions in [Discussions](https://github.com/reflex-hs/hwntools/discussions),
    report vulnerabilities privately as described in
    [SECURITY.md](https://github.com/reflex-hs/hwntools/blob/main/SECURITY.md), and follow the
    [Code of Conduct](https://github.com/reflex-hs/hwntools/blob/main/CODE_OF_CONDUCT.md).

Bug reports, fixes and new device support are welcome. Please open an
[issue](https://github.com/reflex-hs/hwntools/issues) first for larger changes, so we can agree
on the approach before you spend time on it. Issues for the Rust tools (fwsift, bootlint,
baudhound, mcpwarden) go to the same tracker.

Reports from **real hardware** are especially useful: `uart`, `openocd`, `spiflash` and `tools`
are still experimental because they have only been tested against simulated devices and
recorded tool output. If you ran them on a board, tell us what worked and what did not (the
board, adapter, U-Boot or OpenOCD version, and the console output with secrets removed).

## Development setup

```console
git clone https://github.com/reflex-hs/hwntools.git
cd hwntools
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Repository layout

The repository holds the Python package (`src/hwntools/`, `tests/`, `docs/`) and the Reflex
Rust tools as one Cargo workspace under `crates/` (`fwsift`, `bootlint`, `baudhound`,
`mcpwarden`), each with its own `Cargo.toml`, README, changelog and licenses (MIT or
Apache-2.0). Work on the tools needs a Rust toolchain ([rustup](https://rustup.rs)); the Python
side does not.

```console
cargo build --workspace
cargo test --workspace
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
```

## Checks

CI runs these on Linux, macOS and Windows with Python 3.10 to 3.13. Run them before you open a
pull request:

```console
pytest --cov            # pty-based tests are skipped on Windows
ruff check src tests examples && ruff format --check src tests examples && mypy
python -m build && twine check dist/*
```

Optional integration tests: set `HWNTOOLS_TEST_BIN_DIRS` to the directories that hold the Rust
binaries (fwsift, bootlint, baudhound, mcpwarden; `target/debug` after `cargo build
--workspace`), and `HWNTOOLS_TEST_DOCKER=1` to run the
unblob Docker tests (needs the unblob Docker image and `mksquashfs`).

Tests must not need hardware. Use the simulator (`hwntools.sim`), the fake OpenOCD server in
`tests/fake_openocd.py`, the fake external tools in `tests/fake_tools.py` and the synthetic
firmware images in `tests/fwimages.py`.

## Documentation

This site is built with [MkDocs Material](https://squidfunk.github.io/mkdocs-material/) and
[mkdocstrings](https://mkdocstrings.github.io/). The pages are in `docs/`, the API reference is
generated from the docstrings, and the CLI reference from the real `hwn` argument parser.

```console
pip install -e ".[docs]"
mkdocs serve                 # live preview on http://127.0.0.1:8000
mkdocs build --strict        # what CI runs on every pull request
```

Docstrings use Google style (`Args:`, `Returns:`, `Raises:`) with Markdown. Keep code examples
runnable; if one needs hardware, show the simulator version too.

## Pull requests

- Keep each pull request focused on one change and add tests for it.
- Destructive operations (anything that writes flash or persistent settings) must require
  `force=True` and raise `SafetyError` otherwise.
- Do not add third-party dependencies to the core. Optional features go behind an extra or an
  external program that is detected at runtime.
- Add a line to `CHANGELOG.md` under an "Unreleased" heading.

## License

By contributing you agree that your contributions are licensed under the project's
[MIT license](https://github.com/reflex-hs/hwntools/blob/main/LICENSE), or, for code under
`crates/`, under MIT or Apache-2.0 as stated in each crate. The illustrations in
`docs/art/` come from [Reflex Design](https://github.com/reflex-hs/reflex-design) and are
licensed separately under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
