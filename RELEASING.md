# Releasing hwntools

This repository releases five PyPI projects: the `hwntools` Python package and the four Rust
tools under `crates/` (`fwsift`, `bootlint`, `baudhound`, `hwntools-mcpwarden`). Each has its
own version, changelog, tag prefix and workflow:

| Project | Version in | Changelog | Tag | Workflow |
|---|---|---|---|---|
| hwntools | `src/hwntools/__about__.py` and `crates/hwntools-{core,py}/Cargo.toml` | `CHANGELOG.md` | `vX.Y.Z` | `release.yml` |
| fwsift | `crates/fwsift/Cargo.toml` | `crates/fwsift/CHANGELOG.md` | `fwsift-vX.Y.Z` | `release-fwsift.yml` |
| bootlint | `crates/bootlint/Cargo.toml` | `crates/bootlint/CHANGELOG.md` | `bootlint-vX.Y.Z` | `release-bootlint.yml` |
| baudhound | `crates/baudhound/Cargo.toml` | `crates/baudhound/CHANGELOG.md` | `baudhound-vX.Y.Z` | `release-baudhound.yml` |
| hwntools-mcpwarden | `crates/mcpwarden/Cargo.toml` | `crates/mcpwarden/CHANGELOG.md` | `mcpwarden-vX.Y.Z` | `release-mcpwarden.yml` |

hwntools depends on the tools with `>=` ranges, so a tool release reaches hwntools users without
a new hwntools release. If hwntools needs a new tool version (for example for a changed JSON
field), release the tool first, then raise the lower bound in `pyproject.toml` (both in
`dependencies` and in the `tools` extra) in the hwntools release.

## Releasing hwntools

Releases are published to [PyPI](https://pypi.org/project/hwntools/) by the
[`release` workflow](.github/workflows/release.yml) when a `v*` tag is pushed. It uses PyPI
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/) (OpenID Connect), so no API
token is stored in the repository.

The workflow:

1. checks that the tag (`v0.3.0`) matches `__version__` in `src/hwntools/__about__.py` and that
   `CHANGELOG.md` has a dated `## [0.3.0] - YYYY-MM-DD` heading,
2. builds one abi3 wheel per platform with the compiled Rust core (Linux x86_64/aarch64 with
   glibc and musl, macOS arm64/x86_64, Windows x86_64; maturin), smoke-tests three of them,
   and builds the sdist (checked by building a wheel from it and `twine check --strict`),
3. publishes them to PyPI from the `pypi` environment,
4. creates a GitHub Release for the tag with the `CHANGELOG.md` section as release notes and
   the built files attached (tags containing `a`, `b` or `rc` are marked as pre-releases).

## One-time setup

Only needed once per project (skip the parts that are already configured).

1. **PyPI trusted publisher.** Sign in to PyPI as an owner of `hwntools`, open
   *Your projects → hwntools → Manage → Publishing* (<https://pypi.org/manage/project/hwntools/settings/publishing/>)
   and add a GitHub publisher with:

   | Field | Value |
   |---|---|
   | Owner | `reflex-hs` |
   | Repository name | `hwntools` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

2. **GitHub environment.** The repository has an environment called `pypi`
   (*Settings → Environments*). Optionally add yourself as a required reviewer and restrict it
   to tags matching `v*`, so every upload needs a click.

## Making a release

1. Make sure `main` is green in CI and that the docs build.
2. In a pull request:
   - set `__version__` in `src/hwntools/__about__.py`, `version` in
     `crates/hwntools-core/Cargo.toml` and `crates/hwntools-py/Cargo.toml` (the wheels take it
     from there; the release workflow and `tests/test_native.py` check that they agree), and
     `version` in `CITATION.cff`,
   - in `CHANGELOG.md`, turn the `Unreleased` heading into `## [X.Y.Z] - YYYY-MM-DD`,
   - merge it.
3. Tag the merge commit on `main` and push the tag:

   ```console
   git switch main && git pull
   git tag -a vX.Y.Z -m "hwntools X.Y.Z"
   git push origin vX.Y.Z
   ```

4. Watch the run under *Actions → release*. When it finishes, check
   <https://pypi.org/project/hwntools/> and the new entry under *Releases*, and try it in a
   clean environment:

   ```console
   python -m venv /tmp/hwn && /tmp/hwn/bin/pip install "hwntools[serial]==X.Y.Z"
   /tmp/hwn/bin/hwn --version
   ```

5. Add a fresh `## [Unreleased]` heading to `CHANGELOG.md` for the next changes.

If the build or the checks fail, nothing is uploaded: fix the problem, delete the tag
(`git push --delete origin vX.Y.Z && git tag -d vX.Y.Z`) and tag again. A version that has
reached PyPI can never be uploaded again; publish a new patch version instead.

## Releasing a Rust tool

`release-<tool>.yml` builds one wheel per platform with the compiled binary inside (maturin,
`bindings = "bin"`) for Linux x86_64/aarch64 (manylinux 2.17 and musllinux 1.2), macOS
arm64/x86_64 and Windows x86_64, plus an sdist. It runs on pull requests that touch the tool's
packaging (build only, no upload) and can be started by hand (*Actions → release-<tool> → Run
workflow*, also build only). Only a `<tool>-v*` tag publishes.

If you add or drop a wheel platform, update the environment marker on the tool dependencies in
`pyproject.toml` and `PREBUILT_PLATFORMS` in `src/hwntools/tools/_common.py` to match.

One-time setup per tool (the tools used to be released from their own repositories): on PyPI,
add a trusted publisher to the project (`fwsift`, `bootlint`, `baudhound`,
`hwntools-mcpwarden`) with owner `reflex-hs`, repository `hwntools`, workflow
`release-<tool>.yml` (for example `release-fwsift.yml`) and environment `pypi`. If the `pypi`
environment is restricted to `v*` tags, also allow `*-v*`.

1. In a pull request: set `version` in `crates/<tool>/Cargo.toml`, run `cargo build` so
   `Cargo.lock` follows, date the entry in `crates/<tool>/CHANGELOG.md`, merge.
2. Tag the merge commit and push the tag, for example:

   ```console
   git switch main && git pull
   git tag -a fwsift-vX.Y.Z -m "fwsift X.Y.Z"
   git push origin fwsift-vX.Y.Z
   ```

3. The workflow checks that the tag matches the version in `Cargo.toml`, builds and
   smoke-tests the wheels and publishes them. Check the project page on PyPI and
   `pip install <package>==X.Y.Z` in a clean environment.
