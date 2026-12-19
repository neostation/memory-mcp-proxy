"""AGENTS.md 觸發區塊管理（D31/D35：受管區塊精確位元組與權限保留、可逆還原與保守移除）。"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .apply import _clear_active_tx, _record_created_file_hash, _write_tx_state
from .fs_ops import atomic_write_bytes, copy_file_atomic, mkdir_safe, read_file_once, resolve_checked_path
from .policy import PolicyViolationError, assert_no_symlink_components, is_link_or_reparse
from .redact import redact_mapping, redact_text
from .i18n import tr
from .restore import create_exclusive_backup_dir, restore_from_backup, write_restore_artifacts

TRIGGER_BEGIN = "<!-- BEGIN MEMORY_INSTALL_TRIGGER -->"
TRIGGER_END = "<!-- END MEMORY_INSTALL_TRIGGER -->"
TRIGGER_STATE_FILENAME = "installer_trigger_state.json"

# AGENTS.md 為英文主檔：說明為英文，觸發語句同時列出英文與中文（使用者實際會說的原文）
_TRIGGER_LINES = (
    TRIGGER_BEGIN,
    "## Memory Install Trigger",
    "- **Trigger phrases**: \"install memory\", \"upgrade memory\", \"repair memory\", \"memory install status\"; Chinese: 「記憶安裝」, 「記憶升級」, 「記憶修復」, 「記憶安裝狀態」.",
    "- **Pre-authorized scope**: preview and status only (`status`, and `auto`/`new`/`upgrade`/`update`/`repair` dry runs without `--apply`).",
    "- **Change control**: any run with `--apply` or any real write or service change is a controlled change; get the user's explicit confirmation every time and never pre-authorize it.",
    "- **macOS / Linux**: `~/.local/bin/memory-installer <status|auto|new|upgrade|update|repair>` or `uv run --script ~/.agents/scripts/memory_install.py <mode>`.",
    "- **Windows**: `%USERPROFILE%\\.local\\bin\\memory-installer.cmd <status|auto|new|upgrade|update|repair>` or `uv run --script %USERPROFILE%\\.agents\\scripts\\memory_install.py <mode>`.",
    "- **Hindsight mode**: manage remote sync with `hindsight --hindsight-action <status|init|enable|disable|check>`.",
    TRIGGER_END,
)


def _render_block_bytes(nl: bytes) -> bytes:
    return nl.join(line.encode("utf-8") for line in _TRIGGER_LINES)


def _load_trigger_state(state_path: Path, *, anchor: Path) -> Dict[str, Any]:
    if not state_path.is_file() or is_link_or_reparse(state_path):
        return {}
    try:
        raw, _ = read_file_once(state_path, anchor=anchor)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _detect_newline(raw_bytes: bytes, begin_b: bytes, end_b: bytes) -> bytes:
    """決定區塊換行：已有區塊時沿用區塊本身的換行；否則依檔案多數行的換行（平手或無換行時用 LF）。

    不能用「檔內只要有 CRLF 就用 CRLF」：Windows 的 LOCAL_DEVICE_PATHS 區塊不參與同步、常為 CRLF，
    其餘內容同步自其他設備為 LF，若整個區塊改成 CRLF，同步回其他設備會造成來回改寫。
    """
    b_idx = raw_bytes.find(begin_b)
    if b_idx != -1:
        e_idx = raw_bytes.find(end_b, b_idx)
        if e_idx != -1:
            return b"\r\n" if b"\r\n" in raw_bytes[b_idx:e_idx] else b"\n"
    crlf = raw_bytes.count(b"\r\n")
    lf_only = raw_bytes.count(b"\n") - crlf
    return b"\r\n" if crlf > lf_only else b"\n"


def _compute_trigger_update(
    raw_bytes: bytes,
    *,
    remove: bool,
    recorded_insert: Optional[Dict[str, Any]] = None,
) -> Tuple[bytes, str, Optional[Dict[str, Any]], Optional[str]]:
    begin_b = TRIGGER_BEGIN.encode("utf-8")
    end_b = TRIGGER_END.encode("utf-8")
    nl = _detect_newline(raw_bytes, begin_b, end_b)

    b_count = raw_bytes.count(begin_b)
    e_count = raw_bytes.count(end_b)
    if b_count > 1 or e_count > 1 or b_count != e_count:
        raise ValueError(tr("AGENTS.md 內偵測到重複或不成對的 MEMORY_INSTALL_TRIGGER 區塊，拒絕修改", "Duplicate or unpaired MEMORY_INSTALL_TRIGGER blocks found in AGENTS.md; refusing to modify"))

    if b_count == 1:
        b_idx = raw_bytes.index(begin_b)
        e_idx = raw_bytes.index(end_b)
        if e_idx < b_idx:
            raise ValueError(tr("AGENTS.md 內的 MEMORY_INSTALL_TRIGGER 標記順序錯誤，拒絕修改", "MEMORY_INSTALL_TRIGGER markers in AGENTS.md are out of order; refusing to modify"))
        e_end = e_idx + len(end_b)
        if remove:
            # D35：優先依插入記錄精確反向還原；若相鄰內容已變動則采保守移除
            if isinstance(recorded_insert, dict):
                try:
                    rec_sep = base64.b64decode(recorded_insert.get("sep_b64", ""))
                    rec_blk = base64.b64decode(recorded_insert.get("block_b64", ""))
                    rec_trail = base64.b64decode(recorded_insert.get("trail_b64", ""))
                    if (
                        b_idx >= len(rec_sep)
                        and raw_bytes[b_idx - len(rec_sep):b_idx] == rec_sep
                        and raw_bytes[b_idx:e_end] == rec_blk
                        and raw_bytes[e_end:e_end + len(rec_trail)] == rec_trail
                        and e_end + len(rec_trail) == len(raw_bytes)
                    ):
                        return raw_bytes[:b_idx - len(rec_sep)], "removed", None, None
                except Exception:
                    pass

            # 保守移除：僅移除區塊與本工具所加分隔，不吃掉使用者相鄰內容
            note = tr("偵測到區塊附近內容或換行曾被編輯，已採保守移除（保留相鄰使用者內容）", "Content or line breaks near the block were edited; removed conservatively (adjacent user content kept)")
            prefix = raw_bytes[:b_idx]
            suffix = raw_bytes[e_end:]
            if isinstance(recorded_insert, dict):
                try:
                    rec_sep = base64.b64decode(recorded_insert.get("sep_b64", ""))
                    rec_trail = base64.b64decode(recorded_insert.get("trail_b64", ""))
                    if rec_sep and prefix.endswith(rec_sep):
                        prefix = prefix[:-len(rec_sep)]
                    if rec_trail and suffix.startswith(rec_trail):
                        suffix = suffix[len(rec_trail):]
                    return prefix + suffix, "removed", None, note
                except Exception:
                    pass
            if suffix.startswith(nl):
                suffix = suffix[len(nl):]
            return prefix + suffix, "removed", None, note

        block_b = _render_block_bytes(nl)
        if raw_bytes[b_idx:e_end] == block_b:
            return raw_bytes, "unchanged", None, None
        # 更新區塊時同步更新插入紀錄的區塊內容，之後移除才能精確還原（分隔與尾端換行維持原紀錄）
        updated_meta: Optional[Dict[str, Any]] = None
        if isinstance(recorded_insert, dict):
            updated_meta = dict(recorded_insert)
            updated_meta["block_b64"] = base64.b64encode(block_b).decode("ascii")
        return raw_bytes[:b_idx] + block_b + raw_bytes[e_end:], "updated", updated_meta, None

    if remove:
        return raw_bytes, "not_found", None, None

    block_b = _render_block_bytes(nl)
    if not raw_bytes:
        sep = b""
    elif raw_bytes.endswith(nl + nl):
        sep = b""
    elif raw_bytes.endswith(nl):
        sep = nl
    else:
        sep = nl + nl
    insert_meta = {
        "sep_b64": base64.b64encode(sep).decode("ascii"),
        "block_b64": base64.b64encode(block_b).decode("ascii"),
        "trail_b64": base64.b64encode(nl).decode("ascii"),
    }
    return raw_bytes + sep + block_b + nl, "inserted", insert_meta, None


def execute_trigger(
    *,
    home_dir: Path,
    agents_home: Path,
    remove: bool = False,
    apply: bool = False,
    fault_hook: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """D31/D35：插入、更新或移除 AGENTS.md 中的 MEMORY_INSTALL_TRIGGER 區塊（預設乾跑，保留原檔權限與位元組）。"""
    home_dir = resolve_checked_path(home_dir)
    agents_home = resolve_checked_path(agents_home)
    agents_md = agents_home / "AGENTS.md"
    state_dir = agents_home / "backups"
    state_path = state_dir / TRIGGER_STATE_FILENAME

    try:
        assert_no_symlink_components(agents_md, anchor=home_dir)
    except PolicyViolationError as exc:
        return {"ok": False, "mode": "trigger", "exit_code": 2, "error": str(exc)}

    existed = agents_md.is_file()
    raw_before = b""
    orig_mode = 0o644
    if existed:
        try:
            raw_before, _ = read_file_once(agents_md, anchor=home_dir)
            if os.name != "nt":
                orig_mode = agents_md.lstat().st_mode & 0o777
        except Exception as exc:
            return {"ok": False, "mode": "trigger", "exit_code": 2, "error": tr(f"讀取 AGENTS.md 失敗: {exc}", f"Failed to read AGENTS.md: {exc}")}

    trig_state = _load_trigger_state(state_path, anchor=home_dir)
    recorded_insert = trig_state.get(str(agents_md))
    try:
        raw_after, status, insert_meta, note = _compute_trigger_update(
            raw_before,
            remove=remove,
            recorded_insert=recorded_insert if isinstance(recorded_insert, dict) else None,
        )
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
            "sync_notice": tr("此變更會隨同步散布到其他設備", "This change will spread to other devices through sync"),
        }, agents_home=agents_home if apply else None)

    tx_started_at_ns = time.time_ns()
    backup_dir = create_exclusive_backup_dir(state_dir, "trigger", anchor=home_dir)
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
        atomic_write_bytes(agents_md, raw_after, anchor=home_dir, mode=orig_mode)
        if not existed:
            _record_created_file_hash(backup_dir, agents_md, agents_home=agents_home, home_dir=home_dir)
        if insert_meta is not None:
            trig_state[str(agents_md)] = insert_meta
            atomic_write_bytes(
                state_path,
                (json.dumps(trig_state, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                anchor=home_dir,
                mode=0o644,
            )
        elif remove and str(agents_md) in trig_state:
            del trig_state[str(agents_md)]
            atomic_write_bytes(
                state_path,
                (json.dumps(trig_state, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                anchor=home_dir,
                mode=0o644,
            )
        if fault_hook:
            fault_hook("after_trigger_write")
        _write_tx_state(agents_home, backup_dir, state="committed", mode="trigger")
        _clear_active_tx(agents_home)
        out: Dict[str, Any] = {
            "ok": True,
            "mode": "trigger",
            "action": "remove" if remove else "upsert",
            "status": status,
            "applied": True,
            "exit_code": 0,
            "target": str(agents_md),
            "sync_notice": tr("此變更會隨同步散布到其他設備", "This change will spread to other devices through sync"),
            "restore": restore_info,
        }
        if note:
            out["note"] = note
        return redact_mapping(out, agents_home=agents_home)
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
            "error": redact_text(tr(f"觸發區塊回滾未完成: {exc}", f"Trigger block rollback incomplete: {exc}"), agents_home=agents_home),
            "rollback": rb,
        }, agents_home=agents_home)
