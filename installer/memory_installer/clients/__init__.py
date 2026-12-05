"""客戶端接線與政策匯入 adapter 接口（INST-01 預留接口，INST-02 實作完整多客戶端格式）。"""

from __future__ import annotations

import os
from pathlib import Path
import re
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

KNOWN_CLIENTS = ("claude", "codex", "gemini", "antigravity")
CLIENT_INSTRUCTION_MAP = (
    ("claude", ".claude", "CLAUDE.md"),
    ("codex", ".codex", "AGENTS.md"),
    ("gemini", ".gemini", "GEMINI.md"),
)

POLICY_IMPORT_BEGIN = "<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->"
POLICY_IMPORT_END = "<!-- END MEMORY_MCP_POLICY_IMPORT -->"


def _atomic_write_text(target: Path, content: str, mode: Optional[int] = 0o644) -> None:
    if target.is_symlink():
        raise RuntimeError(f"拒絕寫入符號連結目標: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = -1
    tmp_path: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fd = -1
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None and os.name != "nt":
            os.chmod(tmp_path, mode)
        os.replace(str(tmp_path), str(target))
        tmp_path = None
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()


def _upsert_policy_import_block(raw_text: str, agents_home: Path) -> Tuple[str, str]:
    block = (
        f"{POLICY_IMPORT_BEGIN}\n"
        f"@{agents_home / 'AGENTS.md'}\n"
        f"{POLICY_IMPORT_END}"
    )
    normalized = raw_text.replace("\r\n", "\n")
    pattern = re.compile(re.escape(POLICY_IMPORT_BEGIN) + r"[\s\S]*?" + re.escape(POLICY_IMPORT_END))
    match = pattern.search(normalized)
    if match:
        if match.group(0) == block:
            return normalized, "unchanged"
        updated = normalized[:match.start()] + block + normalized[match.end():]
        return updated, "updated"
    if f"@{agents_home / 'AGENTS.md'}" in normalized or "@~/.agents/AGENTS.md" in normalized:
        return normalized, "unchanged"
    sep = "" if (not normalized or normalized.endswith("\n\n")) else ("\n" if normalized.endswith("\n") else "\n\n")
    return normalized + sep + block + "\n", "appended"


def probe_clients(
    home_dir: Path,
    agents_home: Path,
    *,
    selected_clients: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """唯讀偵測各客戶端目錄與全域政策匯入狀態（INST-02 擴充 MCP 設定檔檢查）。"""
    selected = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)
    detected: List[str] = []
    missing_wiring: List[Dict[str, str]] = []
    details: Dict[str, Dict[str, Any]] = {}

    for name, dotdir, inst_name in CLIENT_INSTRUCTION_MAP:
        if name not in selected:
            continue
        cdir = home_dir / dotdir
        if not cdir.is_dir() or cdir.is_symlink():
            details[name] = {"installed": False}
            continue
        detected.append(name)
        inst_file = cdir / inst_name
        has_import = False
        if inst_file.is_file() and not inst_file.is_symlink():
            content = inst_file.read_text(encoding="utf-8", errors="ignore")
            _, status = _upsert_policy_import_block(content, agents_home)
            has_import = status == "unchanged"
        if not has_import:
            missing_wiring.append({"client": name, "reason": "missing_policy_import", "target": str(inst_file)})
        details[name] = {
            "installed": True,
            "instruction_file": str(inst_file),
            "has_policy_import": has_import,
        }

    if "antigravity" in selected:
        ag_dir = home_dir / ".gemini" / "antigravity"
        ag_installed = ag_dir.is_dir() and not ag_dir.is_symlink()
        if ag_installed:
            detected.append("antigravity")
        details["antigravity"] = {"installed": ag_installed}

    return {
        "detected": detected,
        "missing_wiring": missing_wiring,
        "needs_repair": len(missing_wiring) > 0,
        "details": details,
    }


def plan_clients(
    home_dir: Path,
    agents_home: Path,
    *,
    selected_clients: Optional[Sequence[str]] = None,
) -> List[Dict[str, str]]:
    """產生客戶端修復／接線計畫清單。"""
    status = probe_clients(home_dir, agents_home, selected_clients=selected_clients)
    actions: List[Dict[str, str]] = []
    for item in status["missing_wiring"]:
        actions.append({
            "client": item["client"],
            "action": "upsert_policy_import",
            "target": item["target"],
        })
    return actions


def apply_clients(
    home_dir: Path,
    agents_home: Path,
    *,
    apply: bool = False,
    backup_fn: Optional[Callable[[Path, str], None]] = None,
    created_fn: Optional[Callable[[Path], None]] = None,
    selected_clients: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """套用客戶端全域政策匯入（INST-01 介面；完整 MCP 接線於 INST-02 補齊）。"""
    home_dir = home_dir.expanduser().resolve()
    agents_home = agents_home.expanduser().resolve()
    selected = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)
    results: Dict[str, str] = {}
    touched_files: List[str] = []

    for name, dotdir, inst_name in CLIENT_INSTRUCTION_MAP:
        if name not in selected:
            continue
        cdir = home_dir / dotdir
        if not cdir.is_dir() or cdir.is_symlink():
            continue
        inst_file = cdir / inst_name
        if inst_file.is_symlink():
            raise RuntimeError(f"拒絕寫入符號連結客戶端指令檔: {inst_file}")
        existed_before = inst_file.is_file()
        orig = inst_file.read_text(encoding="utf-8") if existed_before else ""
        updated, status = _upsert_policy_import_block(orig, agents_home)
        results[name] = status
        if status != "unchanged" and apply:
            if existed_before:
                if backup_fn is not None:
                    backup_fn(inst_file, f"clients/{name}_{inst_name}")
            else:
                if created_fn is not None:
                    created_fn(inst_file)
            _atomic_write_text(inst_file, updated, mode=0o644)
            touched_files.append(str(inst_file))

    return {
        "ok": True,
        "applied": apply,
        "results": results,
        "touched_files": touched_files,
    }
