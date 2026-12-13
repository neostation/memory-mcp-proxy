"""配對引導介面（D29：安全金鑰複製／產生、SAS 人工核對、契約對齊配對核准與交易回滾）。"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .apply import _clear_active_tx, _record_created_file_hash, _write_tx_state, default_service_runner
from .fs_ops import (
    atomic_write_bytes,
    chmod_safe,
    copy_file_atomic,
    mkdir_safe,
    read_file_once,
    resolve_checked_path,
)
from .policy import PolicyViolationError, assert_no_symlink_components, is_allowed_pair_key_rel_path, is_link_or_reparse
from .i18n import tr
from .redact import redact_mapping, redact_text
from .restore import create_exclusive_backup_dir, restore_from_backup, write_restore_artifacts

FORBIDDEN_SECRET_FLAGS = (
    "--secret",
    "--key-secret",
    "--token",
    "--raw-key",
    "--secret-key",
    "--key-value",
    "--passphrase",
)

_GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PEER_FP_RE = re.compile(r"^[0-9A-Fa-f]{8}$")
_MAX_KEY_FILE_BYTES = 16 * 1024


def assert_no_cli_secret_flags(argv: Sequence[str]) -> None:
    """命令列禁止直接傳入密鑰或 token 值，只允許 --key-file <路徑>。"""
    for arg in argv:
        flag = arg.split("=", 1)[0]
        if flag in FORBIDDEN_SECRET_FLAGS:
            raise ValueError(tr(f"安全限制：禁止於命令列傳入 {flag} 明文密鑰，請改用 --key-file <路徑>", f"Security: passing a plaintext secret via {flag} on the command line is not allowed; use --key-file <path>"))


def validate_group_name(group: str) -> str:
    if not isinstance(group, str) or not _GROUP_NAME_RE.fullmatch(group):
        raise ValueError(tr(f"群組名稱格式無效: {group!r}", f"Invalid group name: {group!r}"))
    return group


def _normalize_peer(peer: str) -> str:
    if not isinstance(peer, str) or not _PEER_FP_RE.fullmatch(peer.strip()):
        raise ValueError(tr("對端設備指紋必須是 8 位十六進位字元", "The peer fingerprint must be 8 hexadecimal characters"))
    return peer.strip().upper()


def _normalize_sas(sas: str) -> str:
    digits = sas.replace(" ", "").strip()
    if not re.fullmatch(r"[0-9]{6}", digits):
        raise ValueError(tr("SAS 必須是 6 位數字", "The SAS must be 6 digits"))
    return digits


def _validate_key_bytes(raw: bytes) -> None:
    if len(raw) > _MAX_KEY_FILE_BYTES:
        raise ValueError(tr("金鑰檔超過 16 KiB 上限", "The key file exceeds the 16 KiB limit"))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(tr("金鑰檔必須為 UTF-8 純文字", "The key file must be UTF-8 plain text")) from exc
    effective = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not effective:
        raise ValueError(tr("金鑰檔缺少有效密鑰行", "The key file has no valid key line"))


def _generate_key_bytes(group: str) -> bytes:
    secret_val = secrets.token_urlsafe(24)
    lines = [
        f"# Agent memory-sync 群組金鑰 ({group})",
        "# 第 1 行為固定 Key（同群組設備填寫相同字串即可自動加入）；第 2 行起可選填指定 IP",
        secret_val,
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _is_peer_already_approved(agents_home: Path, peer: str) -> bool:
    wl = agents_home / "security" / "trusted_devices.json"
    if not wl.is_file() or is_link_or_reparse(wl):
        return False
    try:
        data = json.loads(wl.read_text(encoding="utf-8"))
        entry = data.get(peer.upper())
        return isinstance(entry, dict) and entry.get("status") == "approved"
    except Exception:
        return False


def execute_pair(
    *,
    home_dir: Path,
    agents_home: Path,
    key_file: Optional[Path] = None,
    generate_key: bool = False,
    group: Optional[str] = None,
    replace_key: bool = False,
    peer: Optional[str] = None,
    sas: Optional[str] = None,
    peer_name: str = "peer-device",
    interactive: bool = False,
    apply: bool = False,
    python_exe: Optional[Path] = None,
    service_runner: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    input_fn: Optional[Callable[[str], str]] = None,
    fault_hook: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """D29：執行配對引導（預設乾跑預覽，--apply 才寫入金鑰與核准對端）。"""
    home_dir = resolve_checked_path(home_dir)
    agents_home = resolve_checked_path(agents_home)
    runner = service_runner or default_service_runner
    prompt_fn = input_fn or input

    if key_file is not None and generate_key:
        return {"ok": False, "mode": "pair", "exit_code": 2, "error": tr("--key-file 與 --generate-key 不可同時使用", "--key-file and --generate-key cannot be used together")}

    try:
        resolved_group = validate_group_name(
            group if group is not None else (key_file.stem if key_file is not None else "default")
        )
    except ValueError as exc:
        return {"ok": False, "mode": "pair", "exit_code": 2, "error": str(exc)}

    rel_key = f"conf/{resolved_group}.key"
    if not is_allowed_pair_key_rel_path(rel_key):
        return {"ok": False, "mode": "pair", "exit_code": 2, "error": tr(f"拒絕寫入非法的金鑰目標路徑: {rel_key}", f"Refusing to write to an invalid key path: {rel_key}")}

    conf_dir = agents_home / "conf"
    target_key = conf_dir / f"{resolved_group}.key"
    try:
        assert_no_symlink_components(target_key, anchor=home_dir)
    except PolicyViolationError as exc:
        return {"ok": False, "mode": "pair", "exit_code": 2, "error": str(exc)}

    new_key_bytes: Optional[bytes] = None
    new_key_sha: Optional[str] = None
    if key_file is not None:
        try:
            checked_kf = resolve_checked_path(key_file)
            assert_no_symlink_components(checked_kf)
            new_key_bytes, new_key_sha = read_file_once(checked_kf)
            _validate_key_bytes(new_key_bytes)
        except (PolicyViolationError, ValueError, OSError) as exc:
            return {"ok": False, "mode": "pair", "exit_code": 2, "error": tr(f"讀取 --key-file 失敗: {exc}", f"Failed to read --key-file: {exc}")}
    elif generate_key:
        new_key_bytes = _generate_key_bytes(resolved_group)
        new_key_sha = hashlib.sha256(new_key_bytes).hexdigest()

    key_exists = target_key.is_file()
    existing_sha: Optional[str] = None
    if key_exists:
        try:
            _, existing_sha = read_file_once(target_key, anchor=home_dir)
        except Exception as exc:
            return {"ok": False, "mode": "pair", "exit_code": 2, "error": tr(f"讀取既有群組金鑰失敗: {exc}", f"Failed to read the existing group key: {exc}")}
    elif new_key_bytes is None:
        return {"ok": False, "mode": "pair", "exit_code": 2, "error": tr(f"找不到群組金鑰 {target_key}，請提供 --key-file 或 --generate-key", f"Group key {target_key} not found; provide --key-file or --generate-key")}

    key_action = "none"
    if new_key_bytes is not None:
        if not key_exists:
            key_action = "create"
        elif existing_sha == new_key_sha:
            key_action = "unchanged"
        elif replace_key:
            key_action = "replace"
        else:
            return {
                "ok": False,
                "mode": "pair",
                "exit_code": 2,
                "error": tr(f"群組金鑰 {rel_key} 已存在且內容不同；若確定取代請明確加上 --replace-key", f"Group key {rel_key} already exists with different content; add --replace-key to replace it"),
            }

    # 非互動模式（非純產生首台金鑰時）必須明確提供 peer 與 sas
    gen_only = generate_key and peer is None and sas is None and not interactive
    norm_peer: Optional[str] = None
    norm_sas: Optional[str] = None
    if peer is not None:
        try:
            norm_peer = _normalize_peer(peer)
        except ValueError as exc:
            return {"ok": False, "mode": "pair", "exit_code": 2, "error": str(exc)}
    if sas is not None:
        try:
            norm_sas = _normalize_sas(sas)
        except ValueError as exc:
            return {"ok": False, "mode": "pair", "exit_code": 2, "error": str(exc)}

    if apply and not interactive and not gen_only:
        if not norm_peer or not norm_sas:
            return {
                "ok": False,
                "mode": "pair",
                "exit_code": 2,
                "error": tr("非互動配對模式必須同時明確提供 --peer（對端指紋）與 --sas（人工核對後之 6 位數驗證碼）", "Non-interactive pairing requires both --peer (peer fingerprint) and --sas (the 6-digit code after manual verification)"),
            }

    if not apply:
        return redact_mapping({
            "ok": True,
            "mode": "pair",
            "applied": False,
            "dry_run": True,
            "exit_code": 0,
            "group": resolved_group,
            "key_target": str(target_key),
            "key_action": key_action,
            "peer": norm_peer,
            "interactive": interactive,
            "trust_note": tr("核准屬於信任邏輯變更，不納入自動回滾；此步驟需以既有信任管理機制撤銷", "Approval changes trust and is not rolled back automatically; revoke it with your existing trust management"),
        })

    # 套用階段 1：群組金鑰複製／取代（納入交易與備份，可回滾）
    tx_started_at_ns = time.time_ns()
    backup_dir: Optional[Path] = None
    restore_info: Optional[Dict[str, str]] = None
    key_changed = key_action in ("create", "replace")
    svc_opts: Dict[str, Any] = {"agents_home": agents_home, "home_dir": home_dir}
    if python_exe is not None:
        svc_opts["python_exe"] = str(python_exe)

    if key_changed:
        assert new_key_bytes is not None
        conf_existed = conf_dir.is_dir()
        dir_modes_before: List[Tuple[Path, int]] = []
        if os.name != "nt" and conf_existed:
            dir_modes_before.append((conf_dir, conf_dir.lstat().st_mode & 0o777))
        backup_dir = create_exclusive_backup_dir(agents_home / "backups", "pair", anchor=home_dir)
        created_dirs: List[Path] = [conf_dir] if not conf_existed else []
        backup_pairs: List[Tuple[Path, Path]] = []
        created_files: List[Path] = []
        created_hashes: Dict[Path, str] = {}
        try:
            if key_action == "replace":
                bak = backup_dir / "conf" / f"{resolved_group}.key"
                copy_file_atomic(target_key, bak, src_anchor=home_dir, dst_anchor=backup_dir)
                backup_pairs.append((bak, target_key))
            else:
                created_files.append(target_key)
                if new_key_sha:
                    created_hashes[target_key] = new_key_sha

            restore_info = write_restore_artifacts(
                backup_dir,
                backup_pairs=backup_pairs,
                created_files=created_files,
                created_expected_hashes=created_hashes,
                created_dirs=created_dirs,
                dir_modes=dir_modes_before,
                agents_home=agents_home,
                home_dir=home_dir,
                tx_started_at_ns=tx_started_at_ns,
                tx_kind="pair",
            )
            _write_tx_state(agents_home, backup_dir, state="applying_key", mode="pair")
            if not conf_existed:
                mkdir_safe(conf_dir, anchor=home_dir, mode=0o700)
            elif os.name != "nt":
                chmod_safe(conf_dir, 0o700, anchor=home_dir)
            atomic_write_bytes(target_key, new_key_bytes, anchor=home_dir, mode=0o600)
            if key_action == "create":
                _record_created_file_hash(backup_dir, target_key, agents_home=agents_home, home_dir=home_dir)
            if fault_hook:
                fault_hook("after_key_write")
            if not gen_only:
                info_check = runner("pair-info", {**svc_opts, "group": resolved_group})
                if not info_check.get("ok"):
                    raise RuntimeError(tr(f"取得配對資訊失敗: {info_check.get('error', 'unknown')}", f"Failed to get pairing info: {info_check.get('error', 'unknown')}"))
            if fault_hook:
                fault_hook("after_pair_info")
            _write_tx_state(agents_home, backup_dir, state="committed", mode="pair")
            _clear_active_tx(agents_home)
        except Exception as exc:
            try:
                rb = restore_from_backup(backup_dir, agents_home=agents_home, home_dir=home_dir, apply=True, restart_service=False)
            except Exception as rb_exc:
                rb = {"ok": False, "rollback_incomplete": True, "error": str(rb_exc)}
            if rb.get("ok"):
                _write_tx_state(agents_home, backup_dir, state="rolled_back", mode="pair")
                _clear_active_tx(agents_home)
                return redact_mapping({
                    "ok": False,
                    "mode": "pair",
                    "applied": False,
                    "rolled_back": True,
                    "rollback_incomplete": False,
                    "exit_code": 1,
                    "error": redact_text(str(exc), agents_home=agents_home),
                    "rollback": rb,
                }, agents_home=agents_home)
            return redact_mapping({
                "ok": False,
                "mode": "pair",
                "applied": False,
                "rolled_back": False,
                "rollback_incomplete": True,
                "exit_code": 3,
                "error": redact_text(tr(f"配對金鑰回滾未完成: {exc}", f"Pairing key rollback did not complete: {exc}"), agents_home=agents_home),
                "rollback": rb,
            }, agents_home=agents_home)

    if gen_only:
        return redact_mapping({
            "ok": True,
            "mode": "pair",
            "applied": True,
            "exit_code": 0,
            "group": resolved_group,
            "key_target": str(target_key),
            "key_action": key_action,
            "key_generated": True,
            "message": tr("已產生群組金鑰，請以離線方式交給其他設備（不顯示金鑰內容）", "Group key generated; hand it to other devices offline (key content not shown)"),
            "restore": restore_info,
        }, agents_home=agents_home)

    # 套用階段 2：取得本機配對資訊／SAS，人工核對後才核准（不納入自動回滾）
    if interactive and not norm_peer:
        base_info = runner("pair-info", {**svc_opts, "group": resolved_group})
        if not base_info.get("ok"):
            return {"ok": False, "mode": "pair", "exit_code": 1, "error": base_info.get("error", tr("pair-info 失敗", "pair-info failed"))}
        try:
            norm_peer = _normalize_peer(prompt_fn(tr(f"本機指紋={base_info.get('fingerprint')} key_id={base_info.get('key_id')}，請輸入對端指紋: ", f"Local fingerprint={base_info.get('fingerprint')} key_id={base_info.get('key_id')}; enter the peer fingerprint: ")))
        except ValueError as exc:
            return {"ok": False, "mode": "pair", "exit_code": 2, "error": str(exc)}

    assert norm_peer is not None
    if _is_peer_already_approved(agents_home, norm_peer):
        return redact_mapping({
            "ok": True,
            "mode": "pair",
            "applied": True,
            "exit_code": 0,
            "group": resolved_group,
            "key_action": key_action,
            "peer": norm_peer,
            "approve_status": "already_approved",
            "message": tr("該對端設備已核准，略過重複核准", "This peer is already approved; skipping"),
            "trust_note": tr("核准屬於信任邏輯變更，不納入自動回滾；此步驟需以既有信任管理機制撤銷", "Approval changes trust and is not rolled back automatically; revoke it with your existing trust management"),
            "restore": restore_info,
        }, agents_home=agents_home)

    peer_info = runner("pair-info", {**svc_opts, "group": resolved_group, "peer": norm_peer})
    if not peer_info.get("ok"):
        return redact_mapping({
            "ok": False,
            "mode": "pair",
            "exit_code": 1,
            "error": peer_info.get("error", tr("計算 SAS 失敗", "Failed to compute SAS")),
            "restore": restore_info,
        }, agents_home=agents_home)

    expected_sas_raw = str(peer_info.get("sas", ""))
    try:
        expected_sas_digits = _normalize_sas(expected_sas_raw)
    except ValueError:
        return {"ok": False, "mode": "pair", "exit_code": 1, "error": tr("管理腳本回傳無效的 SAS 格式", "The management script returned an invalid SAS")}

    if interactive and not norm_sas:
        try:
            norm_sas = _normalize_sas(prompt_fn(tr(f"本機算出 SAS={expected_sas_raw}，請輸入對端裝置顯示的 6 位數 SAS: ", f"Local SAS={expected_sas_raw}; enter the 6-digit SAS shown on the peer device: ")))
        except ValueError as exc:
            return {"ok": False, "mode": "pair", "exit_code": 2, "error": str(exc)}

    assert norm_sas is not None
    if not hmac.compare_digest(norm_sas, expected_sas_digits):
        return redact_mapping({
            "ok": False,
            "mode": "pair",
            "applied": False,
            "exit_code": 2,
            "group": resolved_group,
            "peer": norm_peer,
            "error": tr("SAS 核對不一致，已拒絕核准（未呼叫 pair-approve）", "SAS mismatch; approval refused (pair-approve was not called)"),
            "restore": restore_info,
        }, agents_home=agents_home)

    approve_res = runner(
        "pair-approve",
        {**svc_opts, "peer": norm_peer, "sas": norm_sas, "name": peer_name},
    )
    if not approve_res.get("ok"):
        return redact_mapping({
            "ok": False,
            "mode": "pair",
            "exit_code": 1,
            "error": approve_res.get("error", tr("pair-approve 失敗", "pair-approve failed")),
            "trust_note": tr("核准屬於信任邏輯變更，不納入自動回滾；此步驟需以既有信任管理機制撤銷", "Approval changes trust and is not rolled back automatically; revoke it with your existing trust management"),
            "restore": restore_info,
        }, agents_home=agents_home)

    return redact_mapping({
        "ok": True,
        "mode": "pair",
        "applied": True,
        "exit_code": 0,
        "group": resolved_group,
        "key_target": str(target_key),
        "key_action": key_action,
        "key_id": peer_info.get("key_id"),
        "local_fingerprint": peer_info.get("fingerprint"),
        "peer": norm_peer,
        "approve_status": approve_res.get("status", "approved"),
        "trust_note": tr("核准屬於信任邏輯變更，不納入自動回滾；此步驟需以既有信任管理機制撤銷", "Approval changes trust and is not rolled back automatically; revoke it with your existing trust management"),
        "restore": restore_info,
    }, agents_home=agents_home)
