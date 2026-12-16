"""Repository file discovery with binary, large-file, partial and symlink handling."""
from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Iterator

from .config import BINARY_EXTENSIONS, MAX_FILE_BYTES, MAX_PARTIAL_BYTES, SKIP_DIRS
from .model import ScanStats
from .textfile import TextFile, read_text_file


def _record_error(stats: ScanStats, relpath: str, exc: BaseException) -> None:
    stats.read_errors.append({"path": relpath, "error": type(exc).__name__})


def _excluded(relpath: str, excludes: list[str] | tuple[str, ...]) -> bool:
    for pattern in excludes:
        if fnmatch.fnmatch(relpath, pattern):
            return True
    return False


def iter_lines_capped(
    path: Path, max_bytes: int = MAX_PARTIAL_BYTES, max_line: int = 4000
) -> Iterator[tuple[int, str]]:
    """Yield (line_no, capped text) for big files: linear-time checks only."""
    read = 0
    with open(path, "rb") as fh:
        for line_no, raw in enumerate(fh, 1):
            read += len(raw)
            if read > max_bytes:
                break
            yield line_no, raw[:max_line].decode("utf-8", "replace")


def walk_repo(
    root: Path,
    stats: ScanStats,
    max_file_bytes: int = MAX_FILE_BYTES,
    excludes: list[str] | tuple[str, ...] = (),
) -> list[TextFile]:
    root = Path(root)
    root_str = str(root)
    files: list[TextFile] = []
    exclude_list = list(excludes or [])

    for dirpath, dirnames, filenames in os.walk(
        root_str, topdown=True, followlinks=False
    ):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, root_str)
        rel_dir_posix = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")

        kept_dirs: list[str] = []
        for d in dirnames:
            if d in SKIP_DIRS:
                continue
            full = os.path.join(dirpath, d)
            rel = f"{rel_dir_posix}/{d}" if rel_dir_posix else d
            if os.path.islink(full):
                stats.skipped_symlink.append(rel)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = f"{rel_dir_posix}/{name}" if rel_dir_posix else name
            rel = rel.replace(os.sep, "/")
            if _excluded(rel, exclude_list):
                continue
            if os.path.islink(full):
                stats.skipped_symlink.append(rel)
                continue

            ext = os.path.splitext(name)[1].lower()
            if ext in BINARY_EXTENSIONS:
                stats.skipped_binary.append(rel)
                continue

            try:
                size = os.stat(full, follow_symlinks=False).st_size
            except OSError as exc:
                _record_error(stats, rel, exc)
                continue

            if size > MAX_PARTIAL_BYTES:
                stats.skipped_large.append(rel)
                continue

            partial = size > max_file_bytes
            if partial:
                # Check the header for NUL bytes before classifying as text.
                try:
                    with open(full, "rb") as handle:
                        head = handle.read(8192)
                except OSError as exc:
                    _record_error(stats, rel, exc)
                    continue
                if b"\x00" in head:
                    stats.skipped_binary.append(rel)
                    continue
                stats.partially_scanned.append(rel)
                continue

            try:
                with open(full, "rb") as handle:
                    head = handle.read(8192)
            except OSError as exc:
                _record_error(stats, rel, exc)
                continue
            if b"\x00" in head:
                stats.skipped_binary.append(rel)
                continue

            try:
                tf = read_text_file(Path(full), rel)
            except OSError as exc:
                _record_error(stats, rel, exc)
                continue
            files.append(tf)

    files.sort(key=lambda f: f.relpath)
    stats.files_scanned = len(files)
    return files
