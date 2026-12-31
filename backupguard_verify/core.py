"""Bounded, read-only file manifest generation and comparison."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

MAX_ENTRIES = 20_000
MAX_DEPTH = 128
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024
IS_WINDOWS = os.name == "nt"
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class ReviewError(Exception):
    """A tree or manifest cannot be safely compared."""


def _valid_path(value: Any) -> bool:
    # A portable, normalized relative key. Never used to open a file.
    if not isinstance(value, str) or not value or len(value) > 4096:
        return False
    parts = value.split("/")
    return (len(parts) <= MAX_DEPTH and all(part not in ("", ".", "..") for part in parts)
            and not any(c in value for c in "\\:\x00")
            and not any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in value))


def _is_reparse(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) &
                getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _signature(st: os.stat_result) -> tuple:
    return st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _same_across_views(path_stat: os.stat_result, descriptor_stat: os.stat_result) -> bool:
    if not IS_WINDOWS:
        return _signature(path_stat) == _signature(descriptor_stat)
    # CPython Windows lstat and fstat may disagree on ctime semantics:
    # https://github.com/python/cpython/issues/157671
    # Compare identity and common attributes across APIs. Compare ctime
    # separately using the same API before/after the read.
    if (path_stat.st_dev, path_stat.st_ino, stat.S_IFMT(path_stat.st_mode),
        path_stat.st_size, path_stat.st_mtime_ns) != (
        descriptor_stat.st_dev, descriptor_stat.st_ino, stat.S_IFMT(descriptor_stat.st_mode),
        descriptor_stat.st_size, descriptor_stat.st_mtime_ns):
        return False
    # If both views expose creation time, it must match as well.
    a = getattr(path_stat, "st_birthtime_ns", None)
    b = getattr(descriptor_stat, "st_birthtime_ns", None)
    return a is None or b is None or a == b


def _kind(st: os.stat_result) -> str:
    if stat.S_ISLNK(st.st_mode) or _is_reparse(st):
        raise ReviewError("symbolic link or reparse point found; no manifest produced")
    if stat.S_ISREG(st.st_mode):
        return "file"
    if stat.S_ISDIR(st.st_mode):
        return "directory"
    raise ReviewError("unsupported special file found; no manifest produced")


def _hash_file(path: Path, initial: os.stat_result) -> dict:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    # NONBLOCK avoids waiting for a raced FIFO on systems that support it.
    flags |= getattr(os, "O_NONBLOCK", 0)
    digest = hashlib.sha256()
    total = 0
    fd = os.open(path, flags)
    try:
        with os.fdopen(fd, "rb", closefd=False) as handle:
            opened = os.fstat(fd)
            if (_kind(opened) != "file" or not _same_across_views(initial, opened)
                    or _signature(initial) != _signature(path.lstat())):
                raise ReviewError("file changed while opening; retry on a stable copy")
            while chunk := handle.read(CHUNK_SIZE):
                total += len(chunk)
                if total > initial.st_size:
                    raise ReviewError("file changed during hashing; retry on a stable copy")
                digest.update(chunk)
            final = os.fstat(fd)
        if (_signature(opened) != _signature(final) or
                _signature(initial) != _signature(path.lstat()) or total != initial.st_size):
            raise ReviewError("file changed during hashing; retry on a stable copy")
    finally:
        os.close(fd)
    return {"kind": "file", "size": total, "sha256": digest.hexdigest()}


def capture(root: Path) -> dict:
    """Hash a stable local folder; never writes to it or follows contained links."""
    entries: dict[str, dict] = {}
    try:
        if _kind(root.lstat()) != "directory":
            raise ReviewError("root must be a directory")
        root = root.resolve(strict=True)

        def walk(directory: Path, prefix: str, depth: int) -> None:
            initial = directory.lstat()
            if _kind(initial) != "directory":
                raise ReviewError("directory changed while scanning")
            with os.scandir(directory) as listing:
                for entry in listing:
                    rel = f"{prefix}/{entry.name}" if prefix else entry.name
                    if depth >= MAX_DEPTH or not _valid_path(rel):
                        raise ReviewError("unsupported path or maximum depth exceeded")
                    if len(entries) >= MAX_ENTRIES:
                        raise ReviewError("maximum 20,000 tree entries exceeded")
                    path = directory / entry.name
                    st = path.lstat()
                    kind = _kind(st)
                    if kind == "directory":
                        entries[rel] = {"kind": kind}
                        walk(path, rel, depth + 1)
                    else:
                        entries[rel] = _hash_file(path, st)
            if _signature(initial) != _signature(directory.lstat()):
                raise ReviewError("directory changed while scanning; retry on a stable copy")
        walk(root, "", 0)
    except (OSError, UnicodeError, RecursionError):
        raise ReviewError("cannot read complete directory tree") from None
    result = {"schema_version": 1, "algorithm": "sha256", "entries": entries}
    if len(json.dumps(result, ensure_ascii=True, sort_keys=True).encode("utf-8")) > MAX_MANIFEST_BYTES:
        raise ReviewError("manifest exceeds 16 MiB")
    return result


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReviewError("duplicate key in manifest")
        result[key] = value
    return result


def _entry_map(manifest: Any) -> dict:
    if (not isinstance(manifest, dict) or set(manifest) != {"schema_version", "algorithm", "entries"}
            or type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1
            or manifest["algorithm"] != "sha256" or not isinstance(manifest["entries"], dict)):
        raise ReviewError("invalid manifest schema")
    entries = manifest["entries"]
    if len(entries) > MAX_ENTRIES:
        raise ReviewError("maximum manifest entries exceeded")
    for path, data in entries.items():
        if not _valid_path(path) or not isinstance(data, dict):
            raise ReviewError("invalid manifest path or entry")
        kind = data.get("kind")
        if kind == "directory":
            if set(data) != {"kind"}:
                raise ReviewError("invalid directory entry")
        elif kind == "file":
            if (set(data) != {"kind", "size", "sha256"} or type(data["size"]) is not int
                    or data["size"] < 0 or not isinstance(data["sha256"], str)
                    or not DIGEST.fullmatch(data["sha256"])):
                raise ReviewError("invalid file size or SHA-256 digest")
        else:
            raise ReviewError("unknown manifest entry kind")
        if "/" in path:
            parent = path.rpartition("/")[0]
            if entries.get(parent) != {"kind": "directory"}:
                raise ReviewError("missing or invalid parent directory entry")
    return entries


def _reject_constant(_: str):
    raise ReviewError("invalid JSON constant")


def load_manifest(path: Path) -> dict:
    try:
        with path.open("rb") as file:
            content = file.read(MAX_MANIFEST_BYTES + 1)
        if len(content) > MAX_MANIFEST_BYTES:
            raise ReviewError("manifest exceeds 16 MiB")
        manifest = json.loads(content.decode("utf-8"), object_pairs_hook=_no_duplicates,
                              parse_constant=_reject_constant)
    except (OSError, UnicodeError, ValueError, RecursionError):
        raise ReviewError("unreadable or malformed JSON manifest") from None
    _entry_map(manifest)
    return manifest


def compare(expected: dict, actual: dict, summary_only: bool = False) -> dict:
    before, after = _entry_map(expected), _entry_map(actual)
    missing = sorted(before.keys() - after.keys())
    extra = sorted(after.keys() - before.keys())
    changed = []
    for path in sorted(before.keys() & after.keys()):
        old, new = before[path], after[path]
        if old == new:
            continue
        reason = []
        if old["kind"] != new["kind"]:
            reason.append("type_changed")
        else:
            if old["size"] != new["size"]:
                reason.append("size_changed")
            if old["sha256"] != new["sha256"]:
                reason.append("content_changed")
        changed.append({"path": path, "reasons": reason})
    report = {
        "schema_version": 1, "matches": not (missing or extra or changed),
        "summary": {"expected_entries": len(before), "actual_entries": len(after),
                    "missing": len(missing), "extra": len(extra), "changed": len(changed),
                    "unchanged": len(before.keys() & after.keys()) - len(changed)}
    }
    if not summary_only:
        report.update(missing=missing, extra=extra, changed=changed)
    return report
