"""Git tracking checks."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


def has_git_metadata(repo: Path) -> bool:
    return (Path(repo) / ".git").exists()


def git_available() -> bool:
    return shutil.which("git") is not None


def is_tracked(repo: Path, relpath: str) -> bool | None:
    """Return True/False if git metadata is available, else None."""
    repo = Path(repo)
    if not has_git_metadata(repo) or not git_available():
        return None
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "--error-unmatch", "--", relpath],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.returncode == 0
