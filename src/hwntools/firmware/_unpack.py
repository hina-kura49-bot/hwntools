"""One-call firmware extraction with several backends.

Backend order for ``backend="auto"``:

1. native ``unblob`` (if on PATH). If it reports missing extractors or failed chunks for
   filesystem formats (typically SquashFS without ``sasquatch`` on macOS) and the Docker
   image is present, unblob is run again in Docker. The native result is kept and used
   again if the Docker run fails.
2. ``unblob`` in Docker (``ghcr.io/onekey-sec/unblob``), run with ``--network none``. The
   container sees a private directory holding only the image (read-only) and the output
   directory (writable), nothing else of the host.
3. ``binwalk`` (v2 or v3).
4. The built-in extractor (:mod:`hwntools.firmware._fallback`, done in Rust).

Set ``HWNTOOLS_UNBLOB_DOCKER=1`` (or ``backend="docker"``) to go to Docker first.

With ``backend="auto"`` a backend that fails is reported as a warning and the next one is
tried; with an explicit backend the error is raised.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..context import context
from ..exceptions import HwnError, ToolNotFoundError
from ..log import log
from ..tools._common import which
from ..util.misc import safe_text
from ._fallback import FallbackExtractor, Limits
from ._safe import ExtractionLimitError, UnsafePathError

__all__ = ["DOCKER_IMAGE", "UnpackResult", "classify_tree", "docker_available", "unpack"]

DOCKER_IMAGE = "ghcr.io/onekey-sec/unblob:latest"
_META = ".hwntools"
_MARKER = "unpack.json"  # inside _META; marks a directory created by unpack()
_FS_HANDLERS = re.compile(r"squashfs|ubi|jffs2|cramfs|yaffs|romfs|ext|erofs", re.I)


@dataclass
class UnpackResult:
    """What :func:`unpack` produced."""

    image: Path
    outdir: Path
    backend: str  # unblob | unblob-docker | binwalk | python
    files: list[Path] = field(default_factory=list)
    rootfs: list[Path] = field(default_factory=list)
    kernels: list[Path] = field(default_factory=list)
    dtbs: list[Path] = field(default_factory=list)
    env_candidates: list[Path] = field(default_factory=list)
    kconfigs: list[Path] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)  # problems: missing tools, skipped data
    notes: list[str] = field(default_factory=list)  # informational, e.g. "U-Boot env found"
    report: Any = None  # unblob JSON report when available

    def tree(self, max_entries: int = 200) -> str:
        """Indented listing of the extracted tree: each entry sits under its parent
        directory, sub-directories before files, both sorted by name.

        Names and link targets come from the image: control characters in them are shown
        as ``\\xNN`` (see :func:`hwntools.util.safe_text`)."""
        lines: list[str] = []
        for path, depth in _walk_tree(self.outdir):
            if len(lines) >= max_entries:
                lines.append("...")
                break
            if path.is_symlink():
                suffix = f" -> {os.readlink(path)}"
            elif path.is_dir():
                suffix = "/"
            else:
                suffix = ""
            lines.append("  " * depth + safe_text(path.name + suffix))
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready summary with paths relative to :attr:`outdir`."""

        def rel(ps: list[Path]) -> list[str]:
            return [str(p.relative_to(self.outdir)) for p in ps]

        return {
            "image": str(self.image),
            "outdir": str(self.outdir),
            "backend": self.backend,
            "files": len(self.files),
            "rootfs": rel(self.rootfs),
            "kernels": rel(self.kernels),
            "dtbs": rel(self.dtbs),
            "env_candidates": rel(self.env_candidates),
            "kconfigs": rel(self.kconfigs),
            "warnings": self.warnings,
            "notes": self.notes,
        }


# ---------------------------------------------------------------------- classification


def _walk(root: Path) -> Iterator[Path]:
    """Walk *root* without following symlinks, skipping hwntools' metadata dir."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != _META)
        base = Path(dirpath)
        for d in dirnames:
            yield base / d
        for f in sorted(filenames):
            yield base / f


def _walk_tree(root: Path, depth: int = 0) -> Iterator[tuple[Path, int]]:
    """Depth-first walk for :meth:`UnpackResult.tree`: ``(path, depth)`` in display order.

    Symlinks are listed but never followed; hwntools' metadata dir is skipped.
    """
    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError:
        return
    dirs: list[Path] = []
    others: list[Path] = []
    for p in entries:
        if p.name == _META:
            continue
        (dirs if p.is_dir() and not p.is_symlink() else others).append(p)
    for d in dirs:
        yield d, depth
        yield from _walk_tree(d, depth + 1)
    for f in others:
        yield f, depth


def _head(path: Path, n: int) -> bytes:
    try:
        with path.open("rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def _is_env_text(head: bytes) -> bool:
    lines = [ln for ln in head.splitlines() if ln.strip() and not ln.startswith(b"#")]
    keys = (b"bootcmd=", b"bootargs=", b"bootdelay=")
    return (
        bool(lines)
        and any(ln.startswith(keys) for ln in lines)
        and all(b"=" in ln for ln in lines[:20])
    )


def _is_env_bin(head: bytes) -> bool:
    body = head[4:] if head[4:5] != b"\x00" else head[5:]
    return (b"bootcmd=" in body[:4096] or b"bootargs=" in body[:4096]) and b"\x00" in body[:4096]


_EXEC_DIRS = ("bin", "sbin", "usr/bin", "usr/sbin")
_ROOT_FILES = ("etc/passwd", "etc/shadow", "etc/inittab", "etc/fstab")


def _entry(path: Path, rel: str, want_dir: bool) -> bool:
    """True if *rel* exists under *path* as a directory (or a file), or as a symlink.

    Symlinks are never followed: an absolute link such as ``bin -> /usr/bin`` points into
    the image, and following it on the host would look at the analyst's own ``/usr/bin``.
    Parent components are checked the same way.
    """
    cur = path
    for part in rel.split("/"):
        cur = cur / part
        if cur.is_symlink():
            return True
        if not cur.exists():
            return False
    return cur.is_dir() if want_dir else cur.is_file()


def _looks_like_root(path: Path) -> bool:
    """Score *path* as a root filesystem (``/etc/passwd``, ``bin``/``sbin`` or their
    ``usr/`` versions, ``lib*``, ``init``), so that minimal initramfs and usr-merged roots
    count too. ``etc/``, an ``init`` file or an extractor's ``*-root`` name is required,
    so that ``usr/`` itself (``bin`` + ``lib``) is not taken for a root."""
    has_etc = _entry(path, "etc", want_dir=True)
    has_init = any(_entry(path, n, want_dir=False) for n in ("init", "linuxrc"))
    extractor_root = path.name.endswith("-root")
    if not (has_etc or has_init or extractor_root):
        return False
    score = int(has_etc) + int(has_init)
    if any(_entry(path, f, want_dir=False) for f in _ROOT_FILES):
        score += 2
    if any(_entry(path, d, want_dir=True) for d in _EXEC_DIRS):
        score += 2
    try:
        if any(c.name.startswith("lib") for c in path.iterdir()):
            score += 1
    except OSError:
        pass
    if extractor_root:
        score += 1
    return score >= 3


def classify_tree(outdir: Path) -> dict[str, list[Path]]:
    """Find root filesystems, kernels, DTBs, U-Boot env candidates and kernel configs."""
    out: dict[str, list[Path]] = {
        k: [] for k in ("files", "rootfs", "kernels", "dtbs", "env", "kconfigs")
    }
    for path in _walk(outdir):
        if path.is_symlink():
            continue
        if path.is_dir():
            if _looks_like_root(path) and not any(r in path.parents for r in out["rootfs"]):
                out["rootfs"].append(path)
            continue
        if not path.is_file():
            continue
        out["files"].append(path)
        in_rootfs = any(r in path.parents for r in out["rootfs"])
        name = path.name.lower()
        try:
            size = path.stat().st_size
        except OSError:
            continue
        head = _head(path, 8192)
        if head[:4] == b"\xd0\x0d\xfe\xed" or name.endswith((".dtb", ".dts")):
            out["dtbs"].append(path)
        elif not in_rootfs and (
            re.search(r"vmlinu[xz]|zimage|^image$|kernel", name) or head[:4] == b"\x27\x05\x19\x56"
        ):
            out["kernels"].append(path)
        elif (
            name.endswith(".config")
            or name.startswith("config-")
            or name == "ikconfig"
            or (b"Kernel Configuration" in head[:256] and head.startswith(b"#"))
        ):
            if b"CONFIG_" in head:
                out["kconfigs"].append(path)
        elif not name.endswith(".unknown") and (
            size <= 1024 * 1024
            and ("env" in name or (not in_rootfs and head[:4] != b"\x7fELF"))
            and (_is_env_text(head) or _is_env_bin(head))
        ):
            out["env"].append(path)
    return out


# ---------------------------------------------------------------------- backends


def docker_available(image: str = DOCKER_IMAGE) -> bool:
    """True if ``docker`` works and *image* is present locally (never pulls)."""
    exe = which("docker")
    if exe is None:
        return False
    try:
        proc = subprocess.run(
            [exe, "image", "inspect", image], capture_output=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def _load_report(path: Path) -> Any:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _unblob_problems(report: Any) -> list[str]:
    """Extraction errors for filesystem-like chunks in an unblob JSON report."""
    problems: list[str] = []
    if not isinstance(report, list):
        return problems
    stack = list(report)
    while stack:
        task = stack.pop()
        if not isinstance(task, dict):
            continue
        for rep in task.get("reports", []):
            if not isinstance(rep, dict) or rep.get("__typename__") != "ChunkReport":
                continue
            handler = str(rep.get("handler_name", ""))
            for er in rep.get("extraction_reports", []):
                if (
                    isinstance(er, dict)
                    and er.get("severity") == "ERROR"
                    and _FS_HANDLERS.search(handler)
                ):
                    deps = ", ".join(er.get("dependencies", []))
                    problems.append(
                        f"{handler}: {er.get('__typename__')}" + (f" ({deps})" if deps else "")
                    )
        stack.extend(task.get("subtasks", []))
    return problems


def _mark(outdir: Path, image: Path) -> None:
    """Record that *outdir* belongs to :func:`unpack`, so ``force=True`` may clear it later."""
    from ..__about__ import __version__

    meta = outdir / _META
    meta.mkdir(exist_ok=True)
    (meta / _MARKER).write_text(
        json.dumps({"tool": "hwntools", "version": __version__, "image": str(image)}) + "\n"
    )


def _is_marked(outdir: Path) -> bool:
    marker = outdir / _META / _MARKER
    return marker.is_file() and not marker.is_symlink()


def _clear(outdir: Path) -> None:
    for child in outdir.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()


def _failure(what: str, proc: subprocess.CompletedProcess[str], log_path: Path | None) -> str:
    """``"<what> failed (<code>): <last output>"``, never with an empty reason."""
    detail = (proc.stderr.strip() or proc.stdout.strip())[-300:]
    if not detail:
        detail = "no output"
        if log_path is not None and log_path.is_file():
            detail += f"; see {log_path}"
    return f"{what} failed ({proc.returncode}): {detail}"


def _set_aside(outdir: Path) -> Path:
    """Move everything in *outdir* (but hwntools' metadata) to ``.hwntools/kept`` and return it."""
    kept = outdir / _META / "kept"
    if kept.exists():
        shutil.rmtree(kept)
    kept.mkdir(parents=True)
    for child in list(outdir.iterdir()):
        if child.name != _META:
            child.rename(kept / child.name)
    return kept


def _restore(kept: Path, outdir: Path) -> None:
    """Undo :func:`_set_aside`: drop what is in *outdir* now and move the kept files back."""
    for child in list(outdir.iterdir()):
        if child.name == _META:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()
    for child in list(kept.iterdir()):
        child.rename(outdir / child.name)
    kept.rmdir()


def _run(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    log.debug("Running %s", " ".join(argv))
    return subprocess.run(
        argv, capture_output=True, text=True, timeout=timeout, check=False, errors="replace"
    )


def _unblob_native(exe: str, image: Path, outdir: Path, timeout: float) -> tuple[Any, list[str]]:
    meta = outdir / _META
    meta.mkdir(exist_ok=True)
    report = meta / "unblob-report.json"
    report.unlink(missing_ok=True)  # never read an earlier run's report as this one's
    proc = _run(
        [
            exe,
            "-e",
            str(outdir),
            "--report",
            str(report),
            "--log",
            str(meta / "unblob.log"),
            str(image),
        ],
        timeout,
    )
    data = _load_report(report)
    if proc.returncode not in (0, 1) or data is None:
        raise HwnError(_failure("unblob", proc, meta / "unblob.log"))
    return data, _unblob_problems(data)


def _bind_mount(source: Path, target: str, readonly: bool = False) -> str:
    """A ``docker run --mount`` value. Unlike ``-v src:dst`` it copes with ``:`` in *source*;
    the CSV quoting takes care of commas and quotes."""
    fields = ["type=bind", f"source={source}", f"target={target}"]
    if readonly:
        fields.append("readonly")
    buf = io.StringIO()
    csv.writer(buf, lineterminator="").writerow(fields)
    return buf.getvalue()


def _unblob_docker(
    image: Path, outdir: Path, timeout: float, docker_image: str
) -> tuple[Any, list[str]]:
    exe = which("docker")
    if exe is None:
        raise ToolNotFoundError("docker not found on PATH")
    meta = outdir / _META
    meta.mkdir(exist_ok=True)
    (meta / "unblob-report.json").unlink(missing_ok=True)  # e.g. left by native unblob
    # The container only gets the image, not the directory it lies in: whatever else is in
    # ~/Downloads is none of an extractor's business while it parses hostile input.
    with tempfile.TemporaryDirectory(prefix="hwn-unblob-") as tmp:
        stage = Path(tmp).resolve()
        staged = stage / image.name
        try:
            os.link(image, staged)
        except OSError:  # another filesystem, or hard links not allowed
            shutil.copyfile(image, staged)
        argv = [
            exe,
            "run",
            "--rm",
            "--network",
            "none",
            "--mount",
            _bind_mount(stage, "/data/input", readonly=True),
            "--mount",
            _bind_mount(outdir, "/data/output"),
        ]
        if hasattr(os, "getuid"):  # not on Windows; files then belong to the caller
            argv += ["--user", f"{os.getuid()}:{os.getgid()}"]
        argv += [
            docker_image,
            "-e",
            "/data/output",
            "--report",
            f"/data/output/{_META}/unblob-report.json",
            "--log",
            f"/data/output/{_META}/unblob.log",
            f"/data/input/{image.name}",
        ]
        proc = _run(argv, timeout)
    data = _load_report(meta / "unblob-report.json")
    if proc.returncode not in (0, 1) or data is None:
        raise HwnError(_failure("unblob (docker)", proc, meta / "unblob.log"))
    return data, _unblob_problems(data)


def binwalk_major(exe: str) -> int:
    """Return the binwalk major version (2 or 3) from its help/version output."""
    for flag in ("--version", "--help"):
        try:
            proc = _run([exe, flag], 30)
        except (OSError, subprocess.TimeoutExpired):
            continue
        m = re.search(r"[Bb]inwalk\s+v?(\d+)\.", proc.stdout + proc.stderr)
        if m:
            return int(m.group(1))
    return 2


def _binwalk(exe: str, image: Path, outdir: Path, timeout: float) -> None:
    major = binwalk_major(exe)
    if major >= 3:
        argv = [exe, "--extract", "--matryoshka", "--directory", str(outdir), str(image)]
    else:
        argv = [exe, "-e", "-M", "-C", str(outdir), str(image)]
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            argv.insert(1, "--run-as=root")
    proc = _run(argv, timeout)
    if proc.returncode != 0:
        raise HwnError(_failure("binwalk", proc, None))


_POSTSCAN_MAX = 64 * 1024 * 1024


def _postscan(outdir: Path, limits: Limits, timeout: float) -> tuple[list[str], list[str]]:
    """Run the built-in carver over chunks the external tool left unidentified.

    unblob/binwalk do not split out U-Boot environments and may leave uImage kernels,
    DTB/FIT blobs or the kernel's embedded config inside "unknown" chunks. Results go to a
    ``<chunk>.hwn`` directory next to the chunk, inside *outdir*. Returns
    ``(warnings, notes)``.
    """
    warnings: list[str] = []
    notes: list[str] = []
    found = classify_tree(outdir)
    targets = [
        p
        for p in found["files"]
        if not any(r in p.parents for r in found["rootfs"])
        and p.stat().st_size <= _POSTSCAN_MAX
        and not any(part.endswith(".hwn") for part in p.relative_to(outdir).parts)
    ]
    # One extractor for all chunks: its size, time and count budgets are shared, so many
    # small chunks cannot each claim a full set of limits.
    fx = FallbackExtractor(outdir, limits, timeout=timeout)
    for done, chunk in enumerate(targets):
        rel = chunk.relative_to(outdir)
        fx.warnings, fx.notes = [], []
        stopped = False
        try:
            sub = _postscan_dir(chunk)
            fx.extract(chunk.read_bytes(), sub)
            if sub.is_dir() and not any(sub.iterdir()):
                sub.rmdir()
        except ExtractionLimitError as exc:
            left = len(targets) - done - 1
            fx.warnings.append(
                f"post-scan stopped: {exc}"
                + (f" ({left} more chunk(s) not scanned)" if left else "")
            )
            stopped = True
        except (OSError, UnsafePathError) as exc:
            # One odd chunk (a name collision, a planted symlink) must not lose the whole unpack.
            fx.warnings.append(f"post-scan skipped: {exc}")
        warnings += [f"{rel}: {w}" for w in fx.warnings]
        notes += [f"{rel}: {n}" for n in fx.notes]
        if stopped:
            break
    return warnings, notes


def _postscan_dir(chunk: Path) -> Path:
    """Where the post-scan of *chunk* goes: ``<chunk>.hwn``, or ``<chunk>.N.hwn`` when the
    extracted tree already has something of that name (a file, a directory or a symlink)."""
    for suffix in ("", *(f".{n}" for n in range(1, 100))):
        sub = chunk.with_name(f"{chunk.name}{suffix}.hwn")
        if not os.path.lexists(sub):
            return sub  # extract() checks it again: inside outdir, not through a symlink
    raise UnsafePathError(f"no free post-scan directory name next to {chunk.name!r}")


def unpack(
    image: str | os.PathLike[str],
    outdir: str | os.PathLike[str] | None = None,
    backend: str = "auto",
    limits: Limits | None = None,
    timeout: float | None = None,
    docker_image: str = DOCKER_IMAGE,
    force: bool = False,
) -> UnpackResult:
    """Extract *image* into *outdir* (default ``<image>.extracted`` next to it).

    *backend* is ``auto``, ``unblob``, ``docker``, ``binwalk`` or ``python``. The output
    directory must be new or empty; extractors never write outside it.

    With *force*, a non-empty *outdir* left by an earlier :func:`unpack` is emptied and the
    extraction redone. Only directories carrying hwntools' marker (``.hwntools/unpack.json``,
    written by every :func:`unpack`) are ever cleared: any other non-empty directory is
    refused even with *force*, so a mistyped ``-o`` cannot wipe unrelated files.
    """
    src = Path(image).resolve()
    if src.is_dir():
        raise HwnError(
            f"{src} is a directory, not a firmware image: to scan an extracted tree run "
            "hwn fw analyze <dir> (or fwsift <dir>)"
        )
    if not src.is_file():
        raise FileNotFoundError(src)
    dest = Path(outdir) if outdir is not None else src.with_name(src.name + ".extracted")
    dest = dest.resolve()
    if dest == src.parent or dest in src.parents:
        raise HwnError("output directory must not contain the input's directory")
    if dest.exists() and not dest.is_dir():
        raise HwnError(f"output path {dest} exists and is not a directory")
    if dest.exists() and any(dest.iterdir()):
        if not force:
            raise HwnError(
                f"output directory {dest} is not empty "
                "(use --force / force=True to replace an earlier unpack)"
            )
        if not _is_marked(dest):
            raise HwnError(
                f"refusing to clear {dest}: it was not created by hwntools unpack "
                f"(no {_META}/{_MARKER}); remove it yourself or pick another output directory"
            )
        log.info("Removing the previous extraction in %s", dest)
        _clear(dest)
    dest.mkdir(parents=True, exist_ok=True)
    _mark(dest, src)
    t = context.tool_timeout if timeout is None else timeout
    warnings: list[str] = []
    notes: list[str] = []
    report: Any = None
    used = ""

    if backend == "auto":
        order = ["unblob", "docker", "binwalk", "python"]
        if os.environ.get("HWNTOOLS_UNBLOB_DOCKER") == "1":
            order = ["docker", "unblob", "binwalk", "python"]
    elif backend in ("unblob", "docker", "binwalk", "python"):
        order = [backend]
    else:
        raise ValueError(f"unknown backend {backend!r}")
    explicit = backend != "auto"

    kept: Path | None = None  # a partial native unblob result, kept while Docker runs
    kept_report: Any = None
    kept_problems = ""
    for name in order:
        try:
            if name == "unblob":
                exe = which("unblob")
                if exe is None:
                    if explicit:
                        raise ToolNotFoundError("unblob not found on PATH (pipx install unblob)")
                    continue
                log.info("Unpacking %s with unblob", src.name)
                report, problems = _unblob_native(exe, src, dest, t)
                warnings += [f"unblob: {p}" for p in problems]
                used = "unblob"
                if (
                    problems
                    and not explicit
                    and "docker" in order[order.index(name) + 1 :]
                    and docker_available(docker_image)
                ):
                    log.info(
                        "native unblob could not extract %s; trying unblob in Docker",
                        "; ".join(problems),
                    )
                    kept, kept_report = _set_aside(dest), report
                    kept_problems = "; ".join(problems)
                    _mark(dest, src)
                    continue
            elif name == "docker":
                if not docker_available(docker_image):
                    if explicit:
                        raise ToolNotFoundError(
                            f"docker or image {docker_image} not available "
                            f"(docker pull {docker_image})"
                        )
                    continue
                log.info("Unpacking %s with unblob in Docker", src.name)
                report, problems = _unblob_docker(src, dest, t, docker_image)
                if kept is not None:
                    # Docker did the job: its result replaces the partial native one.
                    warnings = [w for w in warnings if not w.startswith("unblob: ")]
                    warnings.append(
                        f"native unblob could not extract: {kept_problems} (used unblob in Docker)"
                    )
                    shutil.rmtree(kept)
                    kept = None
                warnings += [f"unblob (docker): {p}" for p in problems]
                used = "unblob-docker"
            elif name == "binwalk":
                exe = which("binwalk")
                if exe is None:
                    if explicit:
                        raise ToolNotFoundError("binwalk not found on PATH")
                    continue
                log.info("Unpacking %s with binwalk", src.name)
                _binwalk(exe, src, dest, t)
                used = "binwalk"
            else:
                log.info("Unpacking %s with the built-in extractor", src.name)
                fx = FallbackExtractor(dest, limits or Limits(), timeout=t)
                try:
                    fx.extract(src.read_bytes(), dest)
                except ExtractionLimitError as exc:
                    fx.warnings.append(f"extraction stopped: {exc}")
                warnings += fx.warnings
                notes += fx.notes
                if fx.missing_tools:
                    warnings.append(
                        "install for full extraction: " + ", ".join(sorted(fx.missing_tools))
                    )
                used = "python"
        except subprocess.TimeoutExpired as exc:
            raise HwnError(f"{name} timed out after {t:.0f}s") from exc
        except HwnError as exc:
            if explicit or isinstance(exc, ToolNotFoundError):
                raise
            # auto: say what went wrong and go on with the next backend
            if kept is not None:
                _restore(kept, dest)
                kept, report = None, kept_report
                warnings.append(f"{exc} (native unblob result kept)")
                break
            warnings.append(f"{exc} (trying the next backend)")
            log.warning("%s; trying the next backend", exc)
            _clear(dest)
            _mark(dest, src)
            continue
        break
    if kept is not None:  # Docker was not reached; should not happen, but never lose data
        _restore(kept, dest)
        report = kept_report

    if used in ("unblob", "unblob-docker", "binwalk"):
        post_warnings, post_notes = _postscan(dest, limits or Limits(), t)
        warnings += post_warnings
        notes += post_notes
    found = classify_tree(dest)
    result = UnpackResult(
        image=src,
        outdir=dest,
        backend=used,
        files=found["files"],
        rootfs=found["rootfs"],
        kernels=found["kernels"],
        dtbs=found["dtbs"],
        env_candidates=found["env"],
        kconfigs=found["kconfigs"],
        warnings=warnings,
        notes=notes,
        report=report,
    )
    log.success(
        "Unpacked with %s: %d files, %d rootfs, %d kernel(s), %d dtb(s), %d env candidate(s)",
        used,
        len(result.files),
        len(result.rootfs),
        len(result.kernels),
        len(result.dtbs),
        len(result.env_candidates),
    )
    return result
