# Releasing hwntools

Releases are published to [PyPI](https://pypi.org/project/hwntools/) by the
[`release` workflow](.github/workflows/release.yml) when a `v*` tag is pushed. It uses PyPI
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/) (OpenID Connect), so no API
token is stored in the repository.

The workflow:

1. checks that the tag (`v0.3.0`) matches `__version__` in `src/hwntools/__about__.py` and that
   `CHANGELOG.md` has a dated `## [0.3.0] - YYYY-MM-DD` heading,
2. builds the sdist and wheel and runs `twine check --strict`,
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
   - set `__version__` in `src/hwntools/__about__.py` (and `version` in `CITATION.cff`),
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
