"""AGENTS.md 觸發區塊管理（D31：僅限 MEMORY_INSTALL_TRIGGER 受管區塊，區塊外位元組完全不變）。"""

from __future__ import annotations

import hashlib
from pathlib import Path
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .apply import _clear_active_tx, _record_created_file_hash, _write_tx_state
from .fs_ops import atomic_write_bytes, copy_file_atomic, mkdir_safe, read_file_once, resolve_checked_path
from .policy import PolicyViolationError, assert_no_symlink_components
from .redact import redact_mapping, redact_text
from .restore import create_exclusive_backup_dir, restore_from_backup, write_restore_artifacts

TRIGGER_BEGIN = "<!-- BEGIN MEMORY_INSTALL_TRIGGER -->"
TRIGGER_END = "<!-- END MEMORY_INSTALL_TRIGGER -->"

_TRIGGER_LINES = (
    TRIGGER_BEGIN,
    "## 記憶安裝與維護觸發（Memory Install Trigger）",
    "- **觸發語句**：「記憶安裝」、「記憶升級」、「記憶修復」、「記憶安裝狀態」。",
    "- **預授權範圍**：僅限預覽與狀態查詢（`status` 與不帶 `--apply` 之 `auto`／`new`／`upgrade`／`update`／`repair` 乾跑）。",
    "- **變更控制**：任何含 `--apply` 或實質寫入／服務變更之操作皆屬受控變更，必須每次取得使用者明確確認，嚴禁預授權。",
    "- **macOS / Linux 呼叫**：`~/.local/bin/memory-installer <status|auto|new|upgrade|update|repair>` 或 `uv run --script ~/.agents/scripts/memory_install.py <模式>`。",
    "- **Windows 呼叫**：`%USERPROFILE%\\.local\\bin\\memory-installer.cmd <status|auto|new|upgrade|update|repair>` 或 `uv run --script %USERPROFILE%\\.agents\\scripts\\memory_install.py <模式>`。",
    TRIGGER_END,
)


def _render_block_bytes(nl: bytes) -> bytes:
    return nl.join(line.encode("utf-8") for line in _TRIGGER_LINES)


def _compute_trigger_update(raw_bytes: bytes, *, remove: bool) -> Tuple[bytes, str]:
    nl = b"\r\n" if b"\r\n" in raw_bytes else b"\n"
    begin_b = TRIGGER_BEGIN.encode("utf-8")
    end_b = TRIGGER_END.encode("utf-8")

    b_count = raw_bytes.count(begin_b)
    e_count = raw_bytes.count(end_b)
    if b_count > 1 or e_count > 1 or b_count != e_count:
        raise ValueError("AGENTS.md 內偵測到重複或不成對的 MEMORY_INSTALL_TRIGGER 區塊，拒絕修改")

    if b_count == 1:
        b_idx = raw_bytes.index(begin_b)
        e_idx = raw_bytes.index(end_b)
        if e_idx < b_idx:
            raise ValueError("AGENTS.md 內的 MEMORY_INSTALL_TRIGGER 標記順序錯誤，拒絕修改")
        e_end = e_idx + len(end_b)
        if remove:
            prefix = raw_bytes[:b_idx]
            suffix = raw_bytes[e_end:]
            if suffix.startswith(nl):
                suffix = suffix[len(nl):]
            if prefix.endswith(nl + nl):
                prefix = prefix[:-len(nl)]
            return prefix + suffix, "removed"
        block_b = _render_block_bytes(nl)
        if raw_bytes[b_idx:e_end] == block_b:
            return raw_bytes, "unchanged"
        return raw_bytes[:b_idx] + block_b + raw_bytes[e_end:], "updated"

    if remove:
        return raw_bytes, "not_found"

    block_b = _render_block_bytes(nl)
    if not raw_bytes:
        return block_b + nl, "inserted"
    if raw_bytes.endswith(nl + nl):
        sep = b""
    elif raw_bytes.endswith(nl):
        sep = nl
    else:
        sep = nl + nl
    return raw_bytes + sep + block_b + nl, "inserted"


def execute_trigger(
    *,
    home_dir: Path,
    agents_home: Path,
    remove: bool = False,
    apply: bool = False,
    fault_hook: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """D31：插入、更新或移除 AGENTS.md 中的 MEMORY_INSTALL_TRIGGER 區塊（預設乾跑）。"""
    home_dir = resolve_checked_path(home_dir)
    agents_home = resolve_checked_path(agents_home)
    agents_md = agents_home / "AGENTS.md"

    try:
        assert_no_symlink_components(agents_md, anchor=home_dir)
    except PolicyViolationError as exc:
        return {"ok": False, "mode": "trigger", "exit_code": 2, "error": str(exc)}

    existed = agents_md.is_file()
    raw_before = b""
    if existed:
        try:
            raw_before, _ = read_file_once(agents_md, anchor=home_dir)
        except Exception as exc:
            return {"ok": False, "mode": "trigger", "exit_code": 2, "error": f"讀取 AGENTS.md 失敗: {exc}"}

    try:
        raw_after, status = _compute_trigger_update(raw_before, remove=remove)
    except ValueError as exc:
        return {"ok": False, "mode": "trigger", "exit_code": 2, "error": str(exc)}

    if status in ("unchanged", "not_found") or not apply:
        return redact_mapping({
            "ok": True,
            "mode": "trigger",
            "action": "remove" if remove else "upsert",
            "status": status if (status in ("unchanged", "not_found") or apply) else f"would_{status}",
            "applied": False if not apply else True,
            "dry_run": not apply,
            "exit_code": 0,
            "target": str(agents_md),
            "sync_notice": "此變更會隨同步散布到其他設備",
        }, agents_home=agents_home if apply else None)

    tx_started_at_ns = time.time_ns()
    backup_dir = create_exclusive_backup_dir(agents_home / "backups", "trigger", anchor=home_dir)
    backup_pairs: List[Tuple[Path, Path]] = []
    created_files: List[Path] = []
    created_hashes: Dict[Path, str] = {}
    try:
        if existed:
            bak = backup_dir / "AGENTS.md"
            copy_file_atomic(agents_md, bak, src_anchor=home_dir, dst_anchor=backup_dir)
            backup_pairs.append((bak, agents_md))
        else:
            created_files.append(agents_md)
            created_hashes[agents_md] = hashlib.sha256(raw_after).hexdigest()

        restore_info = write_restore_artifacts(
            backup_dir,
            backup_pairs=backup_pairs,
            created_files=created_files,
            created_expected_hashes=created_hashes,
            agents_home=agents_home,
            home_dir=home_dir,
            tx_started_at_ns=tx_started_at_ns,
            tx_kind="trigger",
        )
        _write_tx_state(agents_home, backup_dir, state="applying_trigger", mode="trigger")
        mkdir_safe(agents_home, anchor=home_dir, mode=0o755)
        atomic_write_bytes(agents_md, raw_after, anchor=home_dir, mode=0o644)
        if not existed:
            _record_created_file_hash(backup_dir, agents_md, agents_home=agents_home, home_dir=home_dir)
        if fault_hook:
            fault_hook("after_trigger_write")
        _write_tx_state(agents_home, backup_dir, state="committed", mode="trigger")
        _clear_active_tx(agents_home)
        return redact_mapping({
            "ok": True,
            "mode": "trigger",
            "action": "remove" if remove else "upsert",
            "status": status,
            "applied": True,
            "exit_code": 0,
            "target": str(agents_md),
            "sync_notice": "此變更會隨同步散布到其他設備",
            "restore": restore_info,
        }, agents_home=agents_home)
    except Exception as exc:
        try:
            rb = restore_from_backup(backup_dir, agents_home=agents_home, home_dir=home_dir, apply=True, restart_service=False)
        except Exception as rb_exc:
            rb = {"ok": False, "rollback_incomplete": True, "error": str(rb_exc)}
        if rb.get("ok"):
            _write_tx_state(agents_home, backup_dir, state="rolled_back", mode="trigger")
            _clear_active_tx(agents_home)
            return redact_mapping({
                "ok": False,
                "mode": "trigger",
                "applied": False,
                "rolled_back": True,
                "rollback_incomplete": False,
                "exit_code": 1,
                "error": redact_text(str(exc), agents_home=agents_home),
                "rollback": rb,
            }, agents_home=agents_home)
        return redact_mapping({
            "ok": False,
            "mode": "trigger",
            "applied": False,
            "rolled_back": False,
            "rollback_incomplete": True,
            "exit_code": 3,
            "error": redact_text(f"觸發區塊回滾未完成: {exc}", agents_home=agents_home),
            "rollback": rb,
        }, agents_home=agents_home)
