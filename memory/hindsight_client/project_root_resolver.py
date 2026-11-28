#!/usr/bin/env python3
"""唯讀解析 confirmed cwd 所屬的專案根目錄。

前置條件：呼叫端只傳入宿主確認的 cwd；Git CLI 可不存在或逾時。
輸入：cwd、選用的 explicit_root，以及可調整的 Git timeout。
輸出：ProjectResolution；本模組不建立、修改或刪除任何檔案。
錯誤處理：無效路徑、Git 失敗或逾時一律回傳 unresolved，不阻止 thread。
回滾：刪除本模組與對應測試即可；尚未接入任何 live hook。
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Literal


ResolutionSource = Literal["explicit", "git", "marker", "unresolved"]

APPROVED_MARKER_SETS: tuple[tuple[str, ...], ...] = (
    ("AGENTS.md", "handoff.compact.json"),
    ("AGENTS.md", "feature_list.json"),
)
DEFAULT_GIT_TIMEOUT_SECONDS = 0.5
MAX_MARKER_ASCENT = 8


# 繁中註解：不使用 Python 3.10 才支援的 dataclass slots，確保 Codex 宿主的
# macOS system Python 3.9 與較新 Python 都能載入 SessionStart resolver。
@dataclass(frozen=True)
class ProjectResolution:
    root: str | None
    source: ResolutionSource
    resolved: bool
    warning: str | None = None


def _is_same_or_descendant(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _canonical_directory(path: Path) -> Path | None:
    try:
        canonical = path.expanduser().resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    return canonical if canonical.is_dir() else None


def _resolve_git_root(cwd: Path, timeout_seconds: float) -> tuple[Path | None, str | None]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(cwd), "rev-parse", "--show-toplevel"],
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return None, "git_timeout"
    except FileNotFoundError:
        return None, "git_unavailable"
    except OSError:
        return None, "git_error"

    if proc.returncode != 0:
        return None, None

    output = proc.stdout.strip()
    if not output:
        return None, "git_empty_root"

    root = _canonical_directory(Path(output))
    if root is None or not _is_same_or_descendant(cwd, root):
        return None, "git_root_invalid"
    return root, None


def _resolve_marker_root(cwd: Path) -> Path | None:
    candidate = cwd
    for _ in range(MAX_MARKER_ASCENT + 1):
        if any(all((candidate / marker).is_file() for marker in markers) for markers in APPROVED_MARKER_SETS):
            return candidate
        if candidate.parent == candidate:
            break
        candidate = candidate.parent
    return None


def resolve_project_root(
    cwd: Path,
    explicit_root: Path | None = None,
    *,
    git_timeout_seconds: float = DEFAULT_GIT_TIMEOUT_SECONDS,
) -> ProjectResolution:
    """依 explicit、Git、核准 marker、unresolved 的順序解析專案根目錄。"""

    canonical_cwd = _canonical_directory(Path(cwd))
    if canonical_cwd is None:
        return ProjectResolution(None, "unresolved", False, "cwd_missing")

    warning: str | None = None
    if explicit_root is not None:
        canonical_explicit = _canonical_directory(Path(explicit_root))
        if canonical_explicit is None:
            warning = "explicit_root_invalid"
        elif not _is_same_or_descendant(canonical_cwd, canonical_explicit):
            warning = "explicit_root_not_ancestor"
        else:
            return ProjectResolution(str(canonical_explicit), "explicit", True, None)

    git_root, git_warning = _resolve_git_root(canonical_cwd, git_timeout_seconds)
    if git_root is not None:
        marker_root = _resolve_marker_root(canonical_cwd)
        canonical_home = _canonical_directory(Path.home())
        if marker_root is not None and canonical_home is not None and git_root == canonical_home and marker_root != git_root:
            # Home legacy repository 不得把 marker project 誤判成整個使用者目錄；
            # SessionStart bootstrap 成功後會重新解析 exact Git root，失敗時則保持 unresolved。
            return ProjectResolution(None, "unresolved", False, "legacy_home_git_root")
        return ProjectResolution(str(git_root), "git", True, None)
    if git_warning is not None:
        warning = git_warning

    marker_root = _resolve_marker_root(canonical_cwd)
    if marker_root is not None:
        return ProjectResolution(str(marker_root), "marker", True, warning)

    return ProjectResolution(None, "unresolved", False, warning)
