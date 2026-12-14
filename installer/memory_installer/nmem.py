"""nmem：多設備同步與安裝管理的引導式終端選單。

English: guided terminal menu for multi-device sync and install management (`nmem`).

前置：Python 3.11+、只用標準函式庫；服務已安裝於 ~/.agents（建立／加入群組時服務會在下次同步自動載入新金鑰，無需重啟）。
功能：查看狀態與設備、建立同步群組（顯示金鑰）、加入同步群組（隱藏輸入金鑰）、移除設備（撤銷並換新金鑰）、
      退出同步群組、更新／修復安裝、解除安裝（還原各 AI 助理設定與 nmem 指令）。
安全：任何寫入前先預覽並詢問；金鑰只在建立或換新時顯示一次，加入時以不回顯方式輸入，不接受命令列參數。
      群組金鑰是信任根：持有同一把金鑰的設備會自動互相信任（見 security/pairing.py auto_trust_key_holder）。
備份：金鑰與設定變更前備份到 ~/.agents/backups/nmem-<時間>/；解除安裝的備份放在家目錄下
      .memory-mcp-proxy-uninstall-<時間>/（附 restore_uninstall.py）。
"""

from __future__ import annotations

import contextlib
import datetime as dt
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .i18n import tr
from .policy import is_link_or_reparse

GROUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
POLICY_BEGIN = "<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->"
POLICY_END = "<!-- END MEMORY_MCP_POLICY_IMPORT -->"
TRIGGER_BEGIN = "<!-- BEGIN MEMORY_INSTALL_TRIGGER -->"
TRIGGER_END = "<!-- END MEMORY_INSTALL_TRIGGER -->"
MCP_NAME = "memory-mcp-proxy"
CODEX_TABLE_RE = re.compile(r"^\[mcp_servers\.memory_mcp_proxy(?:\.[^\]]+)?\]\s*$")
TOML_HEADER_RE = re.compile(r"^\s*\[")

# ---------------------------------------------------------------- nmem 快捷指令

NMEM_POSIX = (
    "#!/usr/bin/env sh\n"
    "# nmem：memory-mcp-proxy 引導式選單（由安裝程式建立，解除安裝時移除）\n"
    "set -eu\n"
    "ENTRY=\"$HOME/.agents/scripts/memory_install.py\"\n"
    "if [ ! -f \"$ENTRY\" ]; then echo \"memory-mcp-proxy not installed / 尚未安裝: $ENTRY\" >&2; exit 1; fi\n"
    "if command -v uv >/dev/null 2>&1; then exec uv run --script \"$ENTRY\" menu \"$@\"; fi\n"
    "echo \"uv not found / 找不到 uv: https://docs.astral.sh/uv/\" >&2\n"
    "exit 2\n"
)
NMEM_WINDOWS = (
    "@echo off\r\n"
    "rem nmem: memory-mcp-proxy guided menu (created by the installer, removed on uninstall)\r\n"
    "setlocal\r\n"
    "set \"ENTRY=%USERPROFILE%\\.agents\\scripts\\memory_install.py\"\r\n"
    "if not exist \"%ENTRY%\" (\r\n"
    "  echo memory-mcp-proxy not installed: %ENTRY% 1>&2\r\n"
    "  exit /b 1\r\n"
    ")\r\n"
    "where uv >nul 2>&1\r\n"
    "if errorlevel 1 goto nouv\r\n"
    "uv run --script \"%ENTRY%\" menu %*\r\n"
    "exit /b %errorlevel%\r\n"
    ":nouv\r\n"
    "echo uv not found: https://docs.astral.sh/uv/ 1>&2\r\n"
    "exit /b 2\r\n"
)


def nmem_paths(home_dir: Path, windows: Optional[bool] = None) -> Tuple[Path, str]:
    win = (os.name == "nt") if windows is None else windows
    name = "nmem.cmd" if win else "nmem"
    return home_dir / ".local" / "bin" / name, (NMEM_WINDOWS if win else NMEM_POSIX)


def ensure_nmem(home_dir: Path, *, apply: bool, windows: Optional[bool] = None) -> Dict[str, Any]:
    """建立或更新 nmem 快捷指令；目標已有非本工具建立的檔案時不覆寫。"""
    path, content = nmem_paths(home_dir, windows)
    data = content.encode("utf-8")
    if is_link_or_reparse(path) or (path.exists() and not path.is_file()):
        return {"ok": False, "path": str(path), "error": tr("nmem 目標不是一般檔案，略過", "nmem target is not a regular file; skipped")}
    if path.is_file():
        current = path.read_bytes()
        if current == data:
            return {"ok": True, "path": str(path), "action": "unchanged"}
        if b"nmem" not in current or b"memory-mcp-proxy" not in current:
            return {"ok": False, "path": str(path), "error": tr("已有其他程式名為 nmem，未覆寫", "Another program named nmem exists; not overwritten")}
    if not apply:
        return {"ok": True, "path": str(path), "action": "would_write", "dry_run": True}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    if not str(path).endswith(".cmd"):
        os.chmod(tmp, 0o755)
    os.replace(tmp, path)
    on_path = str(path.parent) in os.environ.get("PATH", "").split(os.pathsep)
    out: Dict[str, Any] = {"ok": True, "path": str(path), "action": "written"}
    if not on_path:
        out["path_hint"] = tr(f"請把 {path.parent} 加入 PATH 後即可直接輸入 nmem", f"Add {path.parent} to PATH to run nmem directly")
    return out


# ---------------------------------------------------------------- 群組與設備


def _conf_dir(agents_home: Path) -> Path:
    return agents_home / "conf"


def list_groups(agents_home: Path) -> List[str]:
    d = _conf_dir(agents_home)
    if not d.is_dir():
        return []
    return sorted(p.stem for p in d.glob("*.key") if p.is_file() and not is_link_or_reparse(p) and GROUP_RE.fullmatch(p.stem))


def _read_secret(key_path: Path) -> Optional[str]:
    try:
        for ln in key_path.read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if s and not s.startswith("#"):
                return s
    except (OSError, UnicodeDecodeError):
        return None
    return None


def local_fingerprint(agents_home: Path) -> Optional[str]:
    pub = agents_home / "security" / "identity.pub"
    try:
        return hashlib.sha256(pub.read_text(encoding="utf-8").strip().encode()).hexdigest()[:8].upper()
    except OSError:
        return None


def load_devices(agents_home: Path) -> Dict[str, Dict[str, Any]]:
    wl = agents_home / "security" / "trusted_devices.json"
    try:
        data = json.loads(wl.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_devices(agents_home: Path, devices: Dict[str, Any]) -> None:
    wl = agents_home / "security" / "trusted_devices.json"
    wl.parent.mkdir(parents=True, exist_ok=True)
    tmp = wl.with_suffix(".tmp")
    tmp.write_text(json.dumps(devices, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, wl)


@contextlib.contextmanager
def _whitelist_lock(agents_home: Path, timeout: float = 5.0):
    """信任清單跨程序鎖（與 security/pairing.py 相同的鎖檔）。"""
    lock = agents_home / "security" / "trusted_devices.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    while True:
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            break
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > 30:
                    lock.unlink()
                    continue
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise TimeoutError(str(lock))
            time.sleep(0.05)
    try:
        yield
    finally:
        try:
            lock.unlink()
        except OSError:
            pass


def _backup_dir(agents_home: Path, tag: str) -> Path:
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    d = agents_home / "backups" / f"nmem-{tag}-{ts}-{secrets.token_hex(3)}"
    d.mkdir(parents=True, exist_ok=False)
    return d


def _extra_lines(key_path: Path) -> List[str]:
    """金鑰檔第 2 行起的固定 peer IP（非註解）行；更新金鑰時保留。"""
    try:
        eff = [ln.strip() for ln in key_path.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    except (OSError, UnicodeDecodeError):
        return []
    return [ln for ln in eff[1:] if " " not in ln]


def _write_key(agents_home: Path, group: str, secret_value: str, extra: Optional[List[str]] = None) -> Path:
    conf = _conf_dir(agents_home)
    conf.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(conf, 0o700)
    target = conf / f"{group}.key"
    body = (f"# Agent memory-sync group key ({group}) / 群組金鑰\n"
            "# Line 1 is the shared key; optional peer IPs may follow / 第 1 行為共用金鑰，第 2 行起可選填 IP\n"
            f"{secret_value}\n" + "".join(f"{x}\n" for x in (extra or [])))
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(body, encoding="utf-8")
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    os.replace(tmp, target)
    return target


def _validate_secret(value: str) -> Optional[str]:
    v = value.strip()
    if len(v) < 16 or len(v) > 512 or any(c.isspace() for c in v):
        return None
    return v


def create_group(agents_home: Path, group: str) -> Dict[str, Any]:
    """建立群組：產生新金鑰並寫入 conf/<群組>.key；回傳金鑰（只顯示一次）。已存在則拒絕。"""
    if not GROUP_RE.fullmatch(group):
        return {"ok": False, "error": tr("群組名稱只能使用英數字、底線、點與連字號", "Group names may only use letters, digits, underscore, dot and hyphen")}
    target = _conf_dir(agents_home) / f"{group}.key"
    if target.exists():
        return {"ok": False, "error": tr(f"群組 {group} 已存在；要更換金鑰請用「移除設備」", f"Group {group} already exists; use \"Remove a device\" to change its key")}
    secret_value = secrets.token_urlsafe(32)
    _write_key(agents_home, group, secret_value)
    return {"ok": True, "group": group, "key": secret_value, "path": str(target)}


def join_group(agents_home: Path, group: str, secret_value: str) -> Dict[str, Any]:
    """加入或更新群組金鑰；既有金鑰先備份。"""
    if not GROUP_RE.fullmatch(group):
        return {"ok": False, "error": tr("群組名稱只能使用英數字、底線、點與連字號", "Group names may only use letters, digits, underscore, dot and hyphen")}
    v = _validate_secret(secret_value)
    if v is None:
        return {"ok": False, "error": tr("金鑰格式不正確（請完整貼上建立群組時顯示的金鑰）", "Invalid key (paste the full key shown when the group was created)")}
    target = _conf_dir(agents_home) / f"{group}.key"
    backup = None
    if target.is_file():
        if _read_secret(target) == v:
            return {"ok": True, "group": group, "action": "unchanged"}
        backup = _backup_dir(agents_home, "join")
        shutil.copy2(target, backup / target.name)
    _write_key(agents_home, group, v, _extra_lines(target) if target.is_file() else None)
    return {"ok": True, "group": group, "action": "updated" if backup else "joined", "backup": str(backup) if backup else None}


def leave_group(agents_home: Path, group: str) -> Dict[str, Any]:
    target = _conf_dir(agents_home) / f"{group}.key"
    if not target.is_file():
        return {"ok": False, "error": tr(f"找不到群組 {group}", f"Group {group} not found")}
    backup = _backup_dir(agents_home, "leave")
    shutil.copy2(target, backup / target.name)
    target.unlink()
    return {"ok": True, "group": group, "backup": str(backup)}


def remove_device(agents_home: Path, group: str, fingerprint: str) -> Dict[str, Any]:
    """撤銷設備並為群組換新金鑰（被移除的設備手上的舊金鑰從此失效）。

    整個信任清單讀改寫在跨程序鎖內完成；先換金鑰再寫撤銷（原子取代），失敗只還原金鑰檔，
    不會用舊的信任清單覆蓋他人期間的變更。
    """
    target = _conf_dir(agents_home) / f"{group}.key"
    if not target.is_file():
        return {"ok": False, "error": tr(f"找不到群組 {group}", f"Group {group} not found")}
    fp = fingerprint.upper()
    backup = _backup_dir(agents_home, "remove")
    shutil.copy2(target, backup / target.name)
    new_secret = secrets.token_urlsafe(32)
    key_written = False
    try:
        with _whitelist_lock(agents_home):
            devices = load_devices(agents_home)
            if fp not in devices:
                return {"ok": False, "error": tr(f"找不到設備 {fp}", f"Device {fp} not found")}
            wl = agents_home / "security" / "trusted_devices.json"
            if wl.is_file():
                shutil.copy2(wl, backup / wl.name)
            _write_key(agents_home, group, new_secret, _extra_lines(target))
            key_written = True
            devices[fp]["status"] = "revoked"
            devices[fp]["revoked_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            _save_devices(agents_home, devices)
    except Exception as exc:  # noqa: BLE001
        if key_written:
            shutil.copy2(backup / target.name, target)
        return {"ok": False, "error": tr(f"移除失敗，已還原：{exc}", f"Removal failed and was rolled back: {exc}")}
    return {"ok": True, "group": group, "removed": fp, "key": new_secret, "backup": str(backup)}


# ---------------------------------------------------------------- 解除安裝


def _strip_block(text: str, begin: str, end: str) -> Tuple[str, bool]:
    pat = re.compile(r"\n{0,2}" + re.escape(begin) + r"[\s\S]*?" + re.escape(end) + r"[ \t]*\r?\n?")
    new, n = pat.subn("\n", text, count=1)
    if not n:
        return text, False
    new = re.sub(r"\n{3,}", "\n\n", new)
    if not text.startswith("\n") and new.startswith("\n"):
        new = new.lstrip("\n")
    return new, True


def _strip_codex_table(text: str) -> Tuple[str, bool]:
    out: List[str] = []
    skipping = False
    changed = False
    for line in text.splitlines(keepends=True):
        if CODEX_TABLE_RE.match(line.strip()):
            skipping = True
            changed = True
            continue
        if skipping and TOML_HEADER_RE.match(line):
            skipping = False
        if not skipping:
            out.append(line)
    return "".join(out), changed


def _strip_json_server(path: Path, top_level_only: bool = True) -> Tuple[Optional[str], bool]:
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, ValueError):
        return None, False
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict) or MCP_NAME not in servers:
        return None, False
    del servers[MCP_NAME]
    indent = "\t" if "\n\t" in raw else 2
    return json.dumps(data, indent=indent, ensure_ascii=False) + "\n", True


def plan_uninstall(home_dir: Path, agents_home: Path) -> Dict[str, Any]:
    """列出解除安裝會變更的項目（唯讀）。"""
    edits: List[Dict[str, str]] = []
    for rel in (".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md"):
        p = home_dir / rel
        if p.is_file() and not is_link_or_reparse(p) and POLICY_BEGIN in p.read_text(encoding="utf-8", errors="replace"):
            edits.append({"path": str(p), "action": "remove_policy_import"})
    ag = agents_home / "AGENTS.md"
    if ag.is_file() and TRIGGER_BEGIN in ag.read_text(encoding="utf-8", errors="replace"):
        edits.append({"path": str(ag), "action": "remove_trigger_block"})
    codex = home_dir / ".codex" / "config.toml"
    if codex.is_file() and any(CODEX_TABLE_RE.match(l.strip()) for l in codex.read_text(encoding="utf-8", errors="replace").splitlines()):
        edits.append({"path": str(codex), "action": "remove_mcp"})
    for rel in (".claude.json", ".gemini/settings.json", ".gemini/config/mcp_config.json", ".gemini/antigravity/mcp_config.json"):
        p = home_dir / rel
        if p.is_file() and not is_link_or_reparse(p) and _strip_json_server(p)[1]:
            edits.append({"path": str(p), "action": "remove_mcp"})
    removals: List[str] = []
    skipped: List[str] = []
    for name in ("nmem", "nmem.cmd", "memory-installer", "memory-installer.cmd"):
        p = home_dir / ".local" / "bin" / name
        if p.is_file() and not is_link_or_reparse(p):
            try:
                body = p.read_bytes()
            except OSError:
                continue
            # 只移除本工具建立的快捷指令（內容指向 ~/.agents/scripts/memory_install.py）
            if b"memory_install.py" in body and (b"nmem" in body or b".agents" in body):
                removals.append(str(p))
            else:
                skipped.append(str(p))
    return {"edits": edits, "remove_files": removals, "skipped_not_ours": skipped, "service": "uninstall"}


_RESTORE_UNINSTALL = '''#!/usr/bin/env python3
"""還原 nmem 解除安裝所做的檔案變更（服務請重新執行安裝程式註冊）。Restore files changed by the uninstall."""
import json, shutil
from pathlib import Path
here = Path(__file__).resolve().parent
m = json.loads((here / "uninstall_manifest.json").read_text(encoding="utf-8"))
purged = m.get("purged_agents_home")
if purged:
    import tarfile
    dst_root = Path(purged["path"])
    dst_root.mkdir(parents=True, exist_ok=True)
    with tarfile.open(here / purged["archive"], "r:gz") as tf:
        try:
            tf.extractall(dst_root, filter="tar")  # 保留權限與符號連結，拒絕跳出目標目錄
        except TypeError:
            tf.extractall(dst_root)
    print("restored", dst_root)
for item in m["files"]:
    src = here / item["backup"]
    dst = Path(item["path"])
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    print("restored", dst)
print("Files restored. Re-run the installer (install.sh / install.ps1 auto --apply) to register the service again.")
'''


def execute_uninstall(
    home_dir: Path,
    agents_home: Path,
    *,
    purge: bool = False,
    service_runner: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    claude_runner: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None,
) -> Dict[str, Any]:
    """解除安裝：停止並移除服務、還原各助理設定中的引用與 MCP 連線、移除 nmem／memory-installer；
    purge=True 另外刪除整個 ~/.agents（先完整備份）。"""
    plan = plan_uninstall(home_dir, agents_home)
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bdir = home_dir / f".memory-mcp-proxy-uninstall-{ts}-{secrets.token_hex(3)}"
    bdir.mkdir(parents=True, exist_ok=False, mode=0o700)
    if os.name != "nt":
        os.chmod(bdir, 0o700)  # 備份可能含金鑰與記憶資料，只限擁有者存取
    manifest: Dict[str, Any] = {"files": [], "purged_agents_home": None}
    done: List[str] = []
    errors: List[str] = []


    def save_manifest() -> None:
        tmp = bdir / "uninstall_manifest.json.tmp"
        tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, bdir / "uninstall_manifest.json")

    def backup(p: Path) -> None:
        rel = f"f{len(manifest['files']):03d}_{p.name}"
        shutil.copy2(p, bdir / rel)
        manifest["files"].append({"path": str(p), "backup": rel})
        save_manifest()

    (bdir / "restore_uninstall.py").write_text(_RESTORE_UNINSTALL, encoding="utf-8")
    # 任何變更前先寫入清冊，確保中斷時還原腳本仍可執行
    save_manifest()

    # 1) 服務：失敗即停止，不做任何後續變更
    if service_runner is not None:
        try:
            res = service_runner("uninstall", {"agents_home": agents_home, "home_dir": home_dir})
        except Exception as exc:  # noqa: BLE001
            res = {"ok": False, "error": str(exc)}
        if not res.get("ok"):
            return {"ok": False, "done": [], "errors": [f"service: {res.get('error') or 'failed'}"], "backup_dir": str(bdir),
                    "restore_hint": tr("服務移除失敗，未做任何其他變更；請排除後重試", "Removing the service failed; nothing else was changed. Fix it and retry")}
        done.append("service: uninstalled")

    # 2) 設定檔
    for item in plan["edits"]:
        p = Path(item["path"])
        try:
            text = p.read_text(encoding="utf-8")
            if item["action"] == "remove_policy_import":
                new, ch = _strip_block(text, POLICY_BEGIN, POLICY_END)
            elif item["action"] == "remove_trigger_block":
                new, ch = _strip_block(text, TRIGGER_BEGIN, TRIGGER_END)
            elif p.suffix == ".toml":
                new, ch = _strip_codex_table(text)
            elif p.name == ".claude.json" and claude_runner is not None:
                backup(p)
                proc = claude_runner(["claude", "mcp", "remove", "--scope", "user", MCP_NAME])
                if proc.returncode == 0:
                    done.append(f"{p}: remove_mcp (claude cli)")
                    continue
                new_j, ch = _strip_json_server(p)
                if ch and new_j is not None:
                    p.write_text(new_j, encoding="utf-8")
                    done.append(f"{p}: remove_mcp")
                continue
            else:
                new_j, ch = _strip_json_server(p)
                new = new_j or text
            if ch:
                backup(p)
                p.write_text(new, encoding="utf-8")
                done.append(f"{p}: {item['action']}")
        except OSError as exc:
            errors.append(f"{p}: {exc}")

    # 3) 快捷指令
    for f in plan["remove_files"]:
        p = Path(f)
        try:
            backup(p)
            p.unlink()
            done.append(f"{p}: removed")
        except OSError as exc:
            errors.append(f"{p}: {exc}")

    # 4) 選用：刪除 ~/.agents（先整包備份）
    if purge and agents_home.is_dir() and not is_link_or_reparse(agents_home):
        # tar.gz 保留檔案權限、目錄與符號連結
        archive = shutil.make_archive(str(bdir / "agents_home"), "gztar", root_dir=str(agents_home))
        manifest["purged_agents_home"] = {"path": str(agents_home), "archive": Path(archive).name}
        save_manifest()
        shutil.rmtree(agents_home)
        done.append(f"{agents_home}: purged")

    return {"ok": not errors, "done": done, "errors": errors, "backup_dir": str(bdir),
            "restore_hint": tr(f"還原：python3 {bdir / 'restore_uninstall.py'}", f"To restore: python3 {bdir / 'restore_uninstall.py'}")}


# ---------------------------------------------------------------- 互動選單


def _ask(input_fn: Callable[[str], str], prompt: str) -> str:
    try:
        return input_fn(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        return ""


def _yes(input_fn: Callable[[str], str], prompt: str) -> bool:
    return _ask(input_fn, prompt + " [y/N]: ").lower() in ("y", "yes")


def _choose_group(groups: List[str], input_fn, out) -> Optional[str]:
    if not groups:
        out(tr("  目前沒有任何同步群組。", "  No sync groups yet."))
        return None
    if len(groups) == 1:
        return groups[0]
    for i, g in enumerate(groups, 1):
        out(f"  {i}) {g}")
    raw = _ask(input_fn, tr("  選擇群組編號：", "  Group number: "))
    return groups[int(raw) - 1] if raw.isdigit() and 1 <= int(raw) <= len(groups) else None


def _show_key(out, group: str, key: str) -> None:
    out("")
    out(tr(f"  群組「{group}」的金鑰（請抄下或存入密碼管理器，只顯示這一次）：", f"  Key for group \"{group}\" (write it down or save it in a password manager; shown only once):"))
    out("")
    out(f"    {key}")
    out("")
    out(tr("  其他設備：執行 nmem → 加入同步群組 → 輸入相同群組名稱並貼上這把金鑰。",
           "  On other devices: run nmem → Join a sync group → enter the same group name and paste this key."))


def show_status(home_dir: Path, agents_home: Path, out, health: Optional[Callable[[int], Dict[str, Any]]] = None, port: int = 49210) -> None:
    h: Dict[str, Any] = {}
    if health is not None:
        try:
            h = health(port) or {}
        except Exception:  # noqa: BLE001
            h = {}
    status = tr("運作中", "running") if h.get("status") == "ok" else tr("未運作", "not running")
    out(tr(f"  服務：{status}  版本：{h.get('version') or '-'}", f"  Service: {status}  Version: {h.get('version') or '-'}"))
    groups = list_groups(agents_home)
    out(tr(f"  同步群組：{', '.join(groups) if groups else '（無）'}", f"  Sync groups: {', '.join(groups) if groups else '(none)'}"))
    me = local_fingerprint(agents_home)
    devs = load_devices(agents_home)
    out(tr("  設備：", "  Devices:"))
    if me:
        out(tr(f"    - {me}  本機", f"    - {me}  this device"))
    for fp, d in sorted(devs.items()):
        st = d.get("status")
        label = {"approved": tr("已信任", "trusted"), "revoked": tr("已移除", "removed")}.get(st, st)
        out(f"    - {fp}  {d.get('device_name', '')}  {d.get('ip') or '-'}  {label}  {d.get('last_seen') or d.get('approved_at') or ''}")


def run_menu(
    home_dir: Path,
    agents_home: Path,
    *,
    input_fn: Callable[[str], str] = input,
    secret_fn: Callable[[str], str] = getpass.getpass,
    out: Callable[[str], None] = print,
    health: Optional[Callable[[int], Dict[str, Any]]] = None,
    service_runner: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    claude_runner: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None,
    update_fn: Optional[Callable[[], int]] = None,
    version: str = "",
) -> int:
    while True:
        out("")
        out(f" memory-mcp-proxy {version}")
        show_status(home_dir, agents_home, out, health)
        out("")
        out(tr(" 1) 查看狀態與設備", " 1) Status and devices"))
        out(tr(" 2) 建立同步群組", " 2) Create a sync group"))
        out(tr(" 3) 加入同步群組（或更新金鑰）", " 3) Join a sync group (or update its key)"))
        out(tr(" 4) 移除設備", " 4) Remove a device"))
        out(tr(" 5) 退出同步群組", " 5) Leave a sync group"))
        out(tr(" 6) 更新／修復安裝", " 6) Update / repair the install"))
        out(tr(" 7) 解除安裝", " 7) Uninstall"))
        out(tr(" 0) 離開", " 0) Exit"))
        choice = _ask(input_fn, tr(" 請選擇：", " Choose: "))
        if choice in ("0", ""):
            return 0
        if choice == "1":
            continue
        if choice == "2":
            g = _ask(input_fn, tr("  新群組名稱（例如 home）：", "  New group name (e.g. home): ")) or "home"
            res = create_group(agents_home, g)
            if res["ok"]:
                _show_key(out, g, res["key"])
            else:
                out("  " + res["error"])
            continue
        if choice == "3":
            g = _ask(input_fn, tr("  群組名稱：", "  Group name: "))
            if not g:
                continue
            try:
                key = secret_fn(tr("  貼上金鑰（輸入時不顯示）：", "  Paste the key (hidden): "))
            except (EOFError, KeyboardInterrupt):
                continue
            res = join_group(agents_home, g, key)
            if res["ok"]:
                out(tr(f"  已加入群組「{g}」；同群組在線設備會自動互相信任並開始同步。",
                       f"  Joined \"{g}\"; online devices in the group will trust each other and start syncing."))
            else:
                out("  " + res["error"])
            continue
        if choice == "4":
            g = _choose_group(list_groups(agents_home), input_fn, out)
            if not g:
                continue
            me = local_fingerprint(agents_home)
            cands = [(fp, d) for fp, d in sorted(load_devices(agents_home).items()) if d.get("status") == "approved" and fp != me]
            if not cands:
                out(tr("  沒有可移除的設備。", "  No devices to remove."))
                continue
            for i, (fp, d) in enumerate(cands, 1):
                out(f"  {i}) {fp}  {d.get('device_name', '')}  {d.get('ip') or '-'}")
            raw = _ask(input_fn, tr("  要移除哪一台？", "  Which device? "))
            if not (raw.isdigit() and 1 <= int(raw) <= len(cands)):
                continue
            fp = cands[int(raw) - 1][0]
            out(tr("  移除後會為群組換一把新金鑰，其他設備需用新金鑰「加入同步群組」更新。",
                   "  Removing a device changes the group key; other devices must update it via \"Join a sync group\"."))
            if not _yes(input_fn, tr(f"  確定移除 {fp}？", f"  Remove {fp}?")):
                continue
            res = remove_device(agents_home, g, fp)
            if res["ok"]:
                out(tr(f"  已移除 {fp}。", f"  Removed {fp}."))
                _show_key(out, g, res["key"])
            else:
                out("  " + res["error"])
            continue
        if choice == "5":
            g = _choose_group(list_groups(agents_home), input_fn, out)
            if g and _yes(input_fn, tr(f"  確定退出群組「{g}」？本機金鑰會先備份再刪除", f"  Leave \"{g}\"? The local key is backed up, then deleted")):
                res = leave_group(agents_home, g)
                out("  " + (tr(f"已退出「{g}」，備份：{res['backup']}", f"Left \"{g}\", backup: {res['backup']}") if res["ok"] else res["error"]))
            continue
        if choice == "6":
            if update_fn is not None:
                update_fn()
            continue
        if choice == "7":
            plan = plan_uninstall(home_dir, agents_home)
            out(tr("  解除安裝將會：", "  Uninstall will:"))
            out(tr("    - 停止並移除服務", "    - stop and remove the service"))
            for e in plan["edits"]:
                out(f"    - {e['action']}: {e['path']}")
            for f in plan["remove_files"]:
                out(tr(f"    - 刪除 {f}", f"    - delete {f}"))
            out(tr("    - 記憶資料、金鑰與 skills 預設保留在 ~/.agents", "    - memory data, keys and skills stay in ~/.agents by default"))
            if not _yes(input_fn, tr("  確定解除安裝？", "  Uninstall now?")):
                continue
            purge = _ask(input_fn, tr("  連同 ~/.agents 全部刪除？（會先整包備份）輸入 DELETE 確認，直接 Enter 保留：",
                                      "  Also delete all of ~/.agents? (a full backup is made first) Type DELETE to confirm, Enter to keep: ")) == "DELETE"
            res = execute_uninstall(home_dir, agents_home, purge=purge, service_runner=service_runner, claude_runner=claude_runner)
            for line in res["done"]:
                out("    ✓ " + line)
            for line in res["errors"]:
                out("    ✗ " + line)
            out("  " + res["restore_hint"])
            return 0 if res["ok"] else 1
        out(tr("  請輸入選單中的數字。", "  Please enter a number from the menu."))
