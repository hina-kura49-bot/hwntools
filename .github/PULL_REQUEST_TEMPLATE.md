## What and why

<!-- What does this change, and why? Link the issue it fixes, e.g. "Fixes #12". -->

## How it was tested

<!-- Tests added, commands run, simulator or real hardware (board, adapter). -->

## Checklist

- [ ] Tests added or updated (no hardware needed; use `hwntools.sim` or the fakes in `tests/`)
- [ ] `pytest`, `ruff check src tests examples`, `ruff format --check src tests examples` and `mypy` pass
- [ ] `mkdocs build --strict` passes (if docs or docstrings changed)
- [ ] `CHANGELOG.md` updated under "Unreleased" (if user-visible)
- [ ] Destructive operations require `force=True`; no new core dependencies
- [ ] No secrets, customer names or device identifiers in code, tests or output samples
