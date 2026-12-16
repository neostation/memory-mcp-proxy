"""單一來源的寫入白名單、保護清單、路徑正規化與逐段符號連結檢查策略。"""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
import re
import sys
from typing import Dict, Mapping, Optional

from .i18n import tr

_DARWIN_SYSTEM_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def is_stat_link_or_reparse(st: object) -> bool:
    """D38：從 stat 結果判斷是否為符號連結或 Windows 重解析點（含 Junction）。"""
    import stat as stat_mod

    mode = getattr(st, "st_mode", 0)
    if isinstance(mode, int) and stat_mod.S_ISLNK(mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return isinstance(attrs, int) and bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def is_link_or_reparse(path: Path) -> bool:
    """D38：同時檢查一般符號連結與 Windows 重解析點（含 Junction）。"""
    if path.is_symlink():
        return True
    try:
        st = path.lstat()
    except OSError:
        return False
    if is_stat_link_or_reparse(st):
        return True
    if sys.platform == "win32":
        is_junc = getattr(path, "is_junction", None)
        if callable(is_junc):
            try:
                if is_junc():
                    return True
            except OSError:
                pass
    return False

ALLOWED_EXTENSIONS = frozenset({
    ".py",
    ".md",
    ".json",
    ".sh",
    ".ps1",
    ".tsv",
    ".txt",
    ".yaml",
    ".yml",
    ".toml",
})

# 核心明確白名單（不得以萬用字元涵蓋 memory/ 內的 db/journal）
WHITELIST_EXACT_PATHS = frozenset({
    "scripts/memory_mcp_proxy.py",
    "scripts/manage_memory_mcp_proxy.py",
    "scripts/journal_compact.py",
    "scripts/memory_install.py",
    "scripts/memory_install.ps1",
    "scripts/payload_manifest.json",
    "memory/__init__.py",
    "memory/compaction.py",
    "memory/journal.py",
    "memory/privacy_guard.py",
    "memory/i18n.py",
    "memory/notes.py",
    "memory/replay.py",
    "memory/hindsight_client/__init__.py",
    "memory/hindsight_client/common.py",
    "memory/hindsight_client/project_root_resolver.py",
    "memory/hindsight_client/workspace_authorization.py",
    "security/__init__.py",
    "security/notify.py",
    "security/pairing.py",
})

WHITELIST_PREFIX_DIRS = (
    "mesh/",
    "scripts/memory_installer/",
)

# 任何情況都不得透過 payload 或還原覆寫／刪除的受保護路徑
PROTECTED_EXACT_LOWER = frozenset({
    "agentignore",
    ".agentignore",
    "agents.md",
    "memory/memory.db",
    "memory/checkpoints.json",
    "memory/privacy_policy.json",
    "rules/host_permissions.json",
    "rules/local_paths.md",
    "conf/local_paths.json",
    "security/identity.pub",
    "security/trusted_devices.json",
    "security/mcp_proxy.token",
})

PROTECTED_PREFIX_LOWER = (
    "conf/",
    "memory/journals/",
)

PROTECTED_SUFFIX_LOWER = (
    ".db",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".sqlite",
    ".sqlite3",
    ".key",
    ".token",
    ".bak",
    ".log",
    ".pyc",
    ".pyo",
)

WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
})

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


class PolicyViolationError(RuntimeError):
    """違反白名單、保護清單、路徑安全或符號連結策略時拋出。"""


def normalize_rel_path(raw_path: str) -> str:
    """正規化相對路徑；若為絕對路徑、含 '..'、控制字元或 Windows 保留名稱則拋出例外。"""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise PolicyViolationError(tr("空白或無效的路徑", "Empty or invalid path"))
    if "\x00" in raw_path:
        raise PolicyViolationError(tr("路徑含 NUL 字元", "Path contains a NUL character"))
    if raw_path.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(raw_path):
        raise PolicyViolationError(tr(f"拒絕絕對路徑或磁碟機前綴: {raw_path!r}", f"Absolute paths and drive prefixes are not allowed: {raw_path!r}"))

    unified = raw_path.replace("\\", "/")
    if "//" in unified:
        raise PolicyViolationError(tr(f"路徑含重複斜線: {raw_path!r}", f"Path contains repeated slashes: {raw_path!r}"))

    parts = unified.split("/")
    for seg in parts:
        if not seg or seg in (".", ".."):
            raise PolicyViolationError(tr(f"路徑含非法區段: {raw_path!r}", f"Path contains an invalid segment: {raw_path!r}"))
        if ":" in seg:
            raise PolicyViolationError(tr(f"路徑區段含冒號（Windows 不相容）: {raw_path!r}", f"Path segment contains a colon (incompatible with Windows): {raw_path!r}"))
        if seg.endswith(".") or seg.endswith(" "):
            raise PolicyViolationError(tr(f"路徑區段結尾不可為點或空白: {raw_path!r}", f"Path segments cannot end with a dot or space: {raw_path!r}"))
        stem = seg.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            raise PolicyViolationError(tr(f"路徑含 Windows 保留裝置名稱: {raw_path!r}", f"Path contains a reserved Windows device name: {raw_path!r}"))
        if re.search(r"~\d+(?:\.|$)", seg):
            raise PolicyViolationError(tr(f"路徑含 Windows 8.3 短檔名形式: {raw_path!r}", f"Path contains a Windows 8.3 short name: {raw_path!r}"))

    return "/".join(parts)


def is_protected_rel_path(rel_path: str) -> bool:
    """判斷正規化後的相對路徑是否屬於保護清單（不分大小寫）。"""
    norm = normalize_rel_path(rel_path)
    low = norm.lower()
    if low in PROTECTED_EXACT_LOWER:
        return True
    if any(low.startswith(prefix) for prefix in PROTECTED_PREFIX_LOWER):
        return True
    if any(low.endswith(suffix) for suffix in PROTECTED_SUFFIX_LOWER):
        return True
    parts_low = [p.lower() for p in low.split("/")]
    for part in parts_low:
        if "agentignore" in part:
            return True
        if part in ("__pycache__", ".git", ".agent-claims"):
            return True
        if part.startswith("agents_") and part.endswith(".md"):
            return True
        if part.startswith("checkpoint") and part.endswith(".json"):
            return True
    name_low = parts_low[-1]
    if name_low.startswith(("test_", "bench_")):
        return True
    return False


def is_whitelisted_rel_path(rel_path: str) -> bool:
    """判斷正規化後的相對路徑是否符合安裝器寫入白名單。"""
    norm = normalize_rel_path(rel_path)
    if is_protected_rel_path(norm):
        return False
    low = norm.lower()
    ext = PurePosixPath(low).suffix
    if ext not in ALLOWED_EXTENSIONS:
        return False
    if low in WHITELIST_EXACT_PATHS:
        return True
    for prefix in WHITELIST_PREFIX_DIRS:
        if low.startswith(prefix) and ext == ".py":
            return True
    return False


def validate_managed_rel_path(rel_path: str) -> str:
    """驗證受管目標路徑同時通過正規化、非保護清單與白名單檢查。"""
    norm = normalize_rel_path(rel_path)
    if is_protected_rel_path(norm):
        raise PolicyViolationError(tr(f"拒絕寫入受保護路徑: {rel_path!r}", f"Refusing to write to a protected path: {rel_path!r}"))
    if not is_whitelisted_rel_path(norm):
        raise PolicyViolationError(tr(f"拒絕寫入白名單外路徑: {rel_path!r}", f"Refusing to write outside the allowlist: {rel_path!r}"))
    return norm


def is_allowed_pair_key_rel_path(rel_path: str) -> bool:
    """D29：僅 pair 子指令允許寫入 conf/<群組>.key 單層路徑，其餘 conf/* 一律維持受保護。"""
    norm = normalize_rel_path(rel_path)
    parts = norm.split("/")
    if len(parts) != 2 or parts[0] != "conf":
        return False
    fname = parts[1]
    if not fname.endswith(".key"):
        return False
    stem = fname[:-4]
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", stem))


def assert_no_symlink_components(target: Path, *, anchor: Optional[Path] = None) -> None:
    """從 anchor（預設為 target.parent 或 home）起逐段檢查至 target，任何一段為符號連結即拒絕。

    注意：不可先呼叫 .resolve() 再比較，以免繞過中間目錄符號連結檢查。
    """
    expanded_target = target.expanduser()
    if anchor is not None:
        expanded_anchor = anchor.expanduser()
        if is_link_or_reparse(expanded_anchor):
            raise PolicyViolationError(tr(f"拒絕符號連結基準目錄: {expanded_anchor}", f"Refusing a symlinked base directory: {expanded_anchor}"))
        try:
            rel = expanded_target.relative_to(expanded_anchor)
        except ValueError as exc:
            raise PolicyViolationError(tr(f"路徑 {expanded_target} 不在允許範圍 {expanded_anchor} 內", f"Path {expanded_target} is outside the allowed scope {expanded_anchor}")) from exc
        cur = expanded_anchor
        for part in rel.parts:
            cur = cur / part
            if is_link_or_reparse(cur):
                raise PolicyViolationError(tr(f"偵測到符號連結路徑區段: {cur}", f"Symlinked path segment detected: {cur}"))
        return

    # 無 anchor 時，從根目錄起逐段檢查至 target（僅在 macOS 略過 /var、/tmp、/etc 系統符號連結）
    if is_link_or_reparse(expanded_target):
        raise PolicyViolationError(tr(f"偵測到符號連結目標: {expanded_target}", f"Symlinked target detected: {expanded_target}"))
    abs_target = Path(os.path.abspath(str(expanded_target)))
    parts = abs_target.parts
    if not parts:
        return
    cur = Path(parts[0])
    for part in parts[1:]:
        cur = cur / part
        if sys.platform == "darwin" and str(cur) in _DARWIN_SYSTEM_SYMLINKS:
            continue
        if is_link_or_reparse(cur):
            raise PolicyViolationError(tr(f"偵測到符號連結路徑區段: {cur}", f"Symlinked path segment detected: {cur}"))


def validate_safe_target(base_dir: Path, rel_path: str, *, anchor: Optional[Path] = None) -> Path:
    """結合相對路徑正規化與逐段符號連結檢查，回傳安全目標 Path。"""
    norm = normalize_rel_path(rel_path)
    target = base_dir / Path(*norm.split("/"))
    assert_no_symlink_components(target, anchor=anchor or base_dir)
    return target


EXTERNAL_CLI_ENV_ALLOWLIST = frozenset({
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "SYSTEMDRIVE",
    "OS",
    "PROCESSOR_ARCHITECTURE",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "NUMBER_OF_PROCESSORS",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
})

CUSTOM_CONFIG_ENV_KEYS = (
    "CLAUDE_CONFIG_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "CODEX_HOME",
    "GEMINI_CONFIG_DIR",
)


def is_isolated_home(home_dir: Optional[Path]) -> bool:
    """D51：判斷指定的 home_dir 是否與系統預設家目錄不同（隔離模式）。"""
    if home_dir is None:
        return False
    given = os.path.normcase(os.path.abspath(str(home_dir.expanduser())))
    default_home = os.path.normcase(os.path.abspath(str(Path.home())))
    return given != default_home


def detect_custom_config_env_vars(base_env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """D51：偵測非隔離模式下使用者自訂之外部設定目錄環境變數（不讀取任何機敏變數）。"""
    src = os.environ if base_env is None else base_env
    found: Dict[str, str] = {}
    for k, v in src.items():
        ku = k.upper()
        if not v:
            continue
        if ku in CUSTOM_CONFIG_ENV_KEYS or (
            ku.startswith("CLAUDE_") and ku.endswith(("_DIR", "_HOME", "_PATH"))
        ):
            found[k] = v
    return found


def build_external_cli_env(
    home_dir: Optional[Path] = None,
    *,
    base_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """D51：建立外部命令列執行環境；指定非預設家目錄時僅保留白名單與四個隔離家目錄變數。"""
    src = os.environ if base_env is None else base_env
    if not is_isolated_home(home_dir):
        return dict(src)

    assert home_dir is not None
    env: Dict[str, str] = {}
    for k, v in src.items():
        if k.upper() in EXTERNAL_CLI_ENV_ALLOWLIST:
            env[k] = v
    home_str = str(home_dir)
    env["HOME"] = home_str
    env["USERPROFILE"] = home_str
    env["APPDATA"] = str(home_dir / "AppData" / "Roaming")
    env["LOCALAPPDATA"] = str(home_dir / "AppData" / "Local")
    return env
