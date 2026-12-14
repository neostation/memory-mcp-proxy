#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42"]
# ///
"""Cross-platform lifecycle manager for the local Memory MCP Proxy (macOS LaunchAgent, Windows Scheduled Task, Linux systemd user service)."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import plistlib
import re
import hmac
import io
from contextlib import redirect_stdout
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence


def _load_i18n_tr():
    """載入同層 memory/i18n.py 的 tr()；找不到時一律回傳中文。"""
    try:
        import importlib.util as _ilu
        path = Path(__file__).resolve().parent.parent / "memory" / "i18n.py"
        spec = _ilu.spec_from_file_location("manage_i18n", path)
        mod = _ilu.module_from_spec(spec)  # type: ignore[arg-type]
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        return mod.tr
    except Exception:  # noqa: BLE001
        return lambda zh, en: zh


tr = _load_i18n_tr()

SERVICE_LABEL = "com.agents.memory-mcp-proxy"
WINDOWS_TASK_NAME = "AgentsMemoryMcpProxy"
DEFAULT_PORT = 49210


def _norm_path(path: Path, *, is_windows: bool) -> Path:
    """Expand user home and normalize without dereferencing Windows reparse points/junctions."""
    expanded = path.expanduser()
    if is_windows:
        return Path(os.path.abspath(str(expanded)))
    return expanded.resolve()


def _default_port() -> int:
    raw = os.environ.get("MEMORY_MCP_PROXY_PORT", "").strip()
    if raw:
        try:
            val = int(raw)
            if 1 <= val <= 65535:
                return val
        except ValueError:
            pass
    return DEFAULT_PORT


def _is_windows(platform_override: Optional[str] = None) -> bool:
    if platform_override == "win32":
        return True
    if platform_override in ("darwin", "linux"):
        return False
    return os.name == "nt"


def _is_linux(platform_override: Optional[str] = None) -> bool:
    if platform_override == "linux":
        return True
    if platform_override in ("darwin", "win32"):
        return False
    return sys.platform.startswith("linux")


def linux_unit_path(home_dir: Path) -> Path:
    return home_dir / ".config" / "systemd" / "user" / f"{SERVICE_LABEL}.service"


def _systemd_quote(arg: str) -> str:
    """systemd ExecStart 引號：以雙引號包住，跳脫反斜線、雙引號與百分號（%% 為 systemd 展開字元）。"""
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def build_linux_unit_text(*, agents_home: Path, port: int, python_exe: str) -> str:
    # WorkingDirectory 與 append: 路徑不支援引號，只跳脫 systemd 展開字元 %
    log_path = str(log_file_path(agents_home)).replace("%", "%%")
    exec_start = " ".join(_systemd_quote(x) for x in [str(python_exe), *_proxy_cli_args(agents_home, port)])
    return (
        "[Unit]\n"
        "Description=Memory MCP Proxy\n"
        "After=network.target\n\n"
        "[Service]\n"
        f"ExecStart={exec_start}\n"
        f"WorkingDirectory={str(agents_home).replace('%', '%%')}\n"
        "Environment=PYTHONUNBUFFERED=1\n"
        f"Environment=MEMORY_MCP_PROXY_PORT={port}\n"
        f"StandardOutput=append:{log_path}\n"
        f"StandardError=append:{log_path}\n"
        "Restart=always\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def _default_systemctl_runner(cmd: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def _write_linux_restore_script(backup_dir: Path, unit_path: Path, backed_up_unit: Optional[Path]) -> Path:
    backup_dir.mkdir(parents=True, exist_ok=True)
    sh_path = backup_dir / "restore_service.sh"
    if backed_up_unit is not None:
        body = (
            "#!/bin/sh\n"
            f'mkdir -p "{unit_path.parent}"\n'
            f'cp -f "{backed_up_unit}" "{unit_path}"\n'
            f'systemctl --user daemon-reload || true\n'
            f'systemctl --user restart "{SERVICE_LABEL}.service" || true\n'
        )
    else:
        body = (
            "#!/bin/sh\n"
            f'systemctl --user disable --now "{SERVICE_LABEL}.service" || true\n'
            f'rm -f "{unit_path}"\n'
            "systemctl --user daemon-reload || true\n"
        )
    _atomic_write_text(sh_path, body, mode=0o755)
    return sh_path


def _atomic_write_bytes(target: Path, data: bytes, *, mode: Optional[int] = None) -> None:
    if target.is_symlink():
        raise RuntimeError(f"Refusing symlink target: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = -1
    tmp_path: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None and os.name != "nt":
            os.chmod(tmp_path, mode)
        os.replace(str(tmp_path), str(target))
        tmp_path = None
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()


def _atomic_write_text(target: Path, text: str, *, mode: Optional[int] = None) -> None:
    _atomic_write_bytes(target, text.encode("utf-8"), mode=mode)


def token_file_path(agents_home: Path) -> Path:
    return agents_home / "security" / "mcp_proxy.token"


def log_file_path(agents_home: Path) -> Path:
    return agents_home / "logs" / "memory_mcp_proxy.log"


def pid_file_path(agents_home: Path) -> Path:
    return agents_home / "logs" / "memory_mcp_proxy.pid"


def proxy_script_path(agents_home: Path) -> Path:
    return agents_home / "scripts" / "memory_mcp_proxy.py"


def macos_plist_path(home_dir: Path) -> Path:
    return home_dir / "Library" / "LaunchAgents" / f"{SERVICE_LABEL}.plist"


def ensure_token(agents_home: Path, *, dry_run: bool = False) -> Dict[str, Any]:
    """Ensure <agents_home>/security/mcp_proxy.token exists with 0o600 permissions. Never returns or logs token."""
    sec_dir = agents_home / "security"
    if sec_dir.is_symlink():
        raise RuntimeError(f"Refusing symlink security directory: {sec_dir}")
    tok_path = token_file_path(agents_home)
    if tok_path.is_symlink():
        raise RuntimeError(f"Refusing symlink token file: {tok_path}")

    if tok_path.is_file():
        existing = tok_path.read_text(encoding="utf-8").strip()
        if existing:
            if not dry_run and os.name != "nt":
                os.chmod(tok_path, 0o600)
            return {
                "ok": True,
                "status": "existing",
                "token_path": str(tok_path),
                "permissions": "0600" if os.name != "nt" else "windows-acl",
            }

    if dry_run:
        return {
            "ok": True,
            "status": "would_create",
            "token_path": str(tok_path),
            "permissions": "0600" if os.name != "nt" else "windows-acl",
        }

    sec_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(sec_dir, 0o700)
        except OSError:
            pass
    token_value = secrets.token_hex(32)
    _atomic_write_text(tok_path, token_value + "\n", mode=0o600)
    return {
        "ok": True,
        "status": "created",
        "token_path": str(tok_path),
        "permissions": "0600" if os.name != "nt" else "windows-acl",
    }


def query_health(port: int, *, timeout: float = 2.0) -> Dict[str, Any]:
    """Query GET http://127.0.0.1:<port>/health (no auth required)."""
    url = f"http://127.0.0.1:{port}/health"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status_code = getattr(resp, "status", 200)
            raw = resp.read().decode("utf-8", errors="replace")
            payload = json.loads(raw) if raw.strip() else {}
            if not isinstance(payload, dict):
                payload = {"raw": payload}
            return {
                "ok": status_code == 200 and payload.get("status") == "ok",
                "reachable": True,
                "http_status": status_code,
                "url": url,
                "health": payload,
            }
    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "reachable": True,
            "http_status": exc.code,
            "url": url,
            "error": str(exc),
        }
    except Exception as exc:
        return {
            "ok": False,
            "reachable": False,
            "http_status": None,
            "url": url,
            "error": str(exc),
        }


def _wait_for_health(port: int, *, timeout_sec: float = 10.0) -> Dict[str, Any]:
    deadline = time.monotonic() + max(0.5, timeout_sec)
    last_res: Dict[str, Any] = {"ok": False, "reachable": False, "error": "timeout"}
    while time.monotonic() < deadline:
        last_res = query_health(port, timeout=1.5)
        if last_res.get("ok"):
            return last_res
        time.sleep(0.25)
    return last_res


def resolve_windows_pythonw(python_exe: str) -> str:
    """Prefer sibling pythonw.exe without resolving Scoop/uv junctions (avoids WinError 448)."""
    p = Path(python_exe)
    if p.name.lower() == "pythonw.exe":
        return str(p)
    if p.name.lower() in ("python.exe", "python3.exe"):
        candidate = p.with_name("pythonw.exe")
        try:
            if candidate.is_file():
                return str(candidate)
        except OSError:
            pass
    return str(p)


def _proxy_cli_args(agents_home: Path, port: int) -> List[str]:
    script = proxy_script_path(agents_home)
    return [str(script), "--transport", "http", "--port", str(port), "--agents-home", str(agents_home)]


def build_macos_plist_dict(
    *,
    agents_home: Path,
    port: int,
    python_exe: str,
) -> Dict[str, Any]:
    log_path = str(log_file_path(agents_home))
    return {
        "Label": SERVICE_LABEL,
        "ProgramArguments": [str(python_exe), *_proxy_cli_args(agents_home, port)],
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": log_path,
        "StandardErrorPath": log_path,
        "WorkingDirectory": str(agents_home),
        "EnvironmentVariables": {
            "PYTHONUNBUFFERED": "1",
            "MEMORY_MCP_PROXY_PORT": str(port),
        },
    }


def windows_task_command(agents_home: Path, port: int, python_exe: str) -> str:
    py_bin = resolve_windows_pythonw(python_exe)
    parts = [py_bin, *_proxy_cli_args(agents_home, port)]
    return " ".join(f'"{part}"' for part in parts)


def _write_macos_restore_script(
    backup_dir: Path,
    plist_path: Path,
    backed_up_plist: Optional[Path],
) -> Path:
    backup_dir.mkdir(parents=True, exist_ok=True)
    rp = backup_dir / "restore.sh"
    uid = os.getuid() if hasattr(os, "getuid") else 501
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'launchctl bootout "gui/{uid}/{SERVICE_LABEL}" 2>/dev/null || launchctl unload "{plist_path}" 2>/dev/null || true',
    ]
    if backed_up_plist is not None:
        lines.extend([
            f'cp -p "{backed_up_plist}" "{plist_path}"',
            f'launchctl bootstrap "gui/{uid}" "{plist_path}" 2>/dev/null || launchctl load -w "{plist_path}"',
            f'echo "Restored {plist_path} from backup."',
        ])
    else:
        lines.extend([
            f'rm -f "{plist_path}"',
            f'echo "Removed newly installed {plist_path}."',
        ])
    _atomic_write_text(rp, "\n".join(lines) + "\n", mode=0o755)
    return rp


def _write_windows_restore_script(
    backup_dir: Path,
    backed_up_xml: Optional[Path],
) -> Path:
    backup_dir.mkdir(parents=True, exist_ok=True)
    rp = backup_dir / "restore.ps1"
    lines = ["$ErrorActionPreference = 'SilentlyContinue'"]
    lines.append(f"schtasks /End /TN '{WINDOWS_TASK_NAME}' | Out-Null")
    lines.append(f"schtasks /Delete /TN '{WINDOWS_TASK_NAME}' /F | Out-Null")
    if backed_up_xml is not None:
        lines.append("$ErrorActionPreference = 'Stop'")
        lines.append(f"schtasks /Create /TN '{WINDOWS_TASK_NAME}' /XML '{backed_up_xml}' /F | Out-Null")
        lines.append(f"Write-Output 'Restored scheduled task {WINDOWS_TASK_NAME} from backup.'")
    else:
        lines.append(f"Write-Output 'Removed newly installed scheduled task {WINDOWS_TASK_NAME}.'")
    _atomic_write_text(rp, "\n".join(lines) + "\n")
    return rp


def _read_pid(pid_path: Path) -> Optional[int]:
    if not pid_path.is_file() or pid_path.is_symlink():
        return None
    try:
        val = int(pid_path.read_text(encoding="utf-8").strip())
        return val if val > 0 else None
    except (OSError, ValueError):
        return None


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        proc = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        return f'"{pid}"' in (proc.stdout or "")
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _is_schtasks_missing(stderr: str, stdout: str) -> bool:
    msg = ((stderr or "") + "\n" + (stdout or "")).lower()
    return any(k in msg for k in ("cannot find", "does not exist", "找不到", "不存在"))


def cmd_install(
    *,
    home_dir: Path,
    agents_home: Path,
    port: int,
    python_exe: str,
    dry_run: bool,
    platform_override: Optional[str] = None,
    preserve_existing: bool = False,
) -> Dict[str, Any]:
    tok_res = ensure_token(agents_home, dry_run=dry_run)
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = agents_home / "memory" / "backups" / f"mcp_proxy_install_{ts}"

    if _is_windows(platform_override):
        task_cmd = windows_task_command(agents_home, port, python_exe)
        if preserve_existing:
            q_exist = subprocess.run(
                ["schtasks", "/Query", "/TN", WINDOWS_TASK_NAME, "/XML"],
                capture_output=True,
                text=True,
                check=False,
            )
            if q_exist.returncode == 0 and (q_exist.stdout or "").strip():
                return {
                    "ok": True,
                    "action": "install",
                    "platform": "win32",
                    "mode": "dry-run" if dry_run else "preserved",
                    "preserved": True,
                    "task_name": WINDOWS_TASK_NAME,
                    "token": tok_res,
                }
            if q_exist.returncode != 0 and not _is_schtasks_missing(q_exist.stderr, q_exist.stdout):
                return {
                    "ok": False,
                    "action": "install",
                    "platform": "win32",
                    "error": (q_exist.stderr or q_exist.stdout or tr("schtasks 查詢失敗", "schtasks query failed")).strip(),
                }
        if dry_run:
            return {
                "ok": True,
                "action": "install",
                "platform": "win32",
                "mode": "dry-run",
                "task_name": WINDOWS_TASK_NAME,
                "task_command": task_cmd,
                "token": tok_res,
            }
        (agents_home / "logs").mkdir(parents=True, exist_ok=True)
        backed_up_xml: Optional[Path] = None
        q = subprocess.run(
            ["schtasks", "/Query", "/TN", WINDOWS_TASK_NAME, "/XML"],
            capture_output=True,
            text=True,
            check=False,
        )
        if q.returncode == 0 and (q.stdout or "").strip():
            backed_up_xml = backup_dir / f"{WINDOWS_TASK_NAME}.xml"
            _atomic_write_text(backed_up_xml, q.stdout)
        restore_script = _write_windows_restore_script(backup_dir, backed_up_xml)

        create_proc = subprocess.run(
            [
                "schtasks",
                "/Create",
                "/TN",
                WINDOWS_TASK_NAME,
                "/SC",
                "ONLOGON",
                "/TR",
                task_cmd,
                "/F",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if create_proc.returncode != 0:
            return {
                "ok": False,
                "action": "install",
                "platform": "win32",
                "task_name": WINDOWS_TASK_NAME,
                "error": (create_proc.stderr or create_proc.stdout or "schtasks /Create failed").strip(),
                "restore_script": str(restore_script),
                "token": tok_res,
            }
        ps_settings_cmd = (
            "$s = New-ScheduledTaskSettingsSet "
            "-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
            "-ExecutionTimeLimit (New-TimeSpan -Seconds 0) "
            "-RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); "
            f"Set-ScheduledTask -TaskName '{WINDOWS_TASK_NAME}' -Settings $s | Out-Null"
        )
        settings_proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_settings_cmd],
            capture_output=True,
            text=True,
            check=False,
        )
        return {
            "ok": True,
            "action": "install",
            "platform": "win32",
            "task_name": WINDOWS_TASK_NAME,
            "task_command": task_cmd,
            "task_settings_updated": settings_proc.returncode == 0,
            "backup_dir": str(backup_dir),
            "restore_script": str(restore_script),
            "token": tok_res,
        }

    if _is_linux(platform_override):
        unit_path = linux_unit_path(home_dir)
        unit_dir = unit_path.parent
        if unit_dir.is_symlink() or unit_path.is_symlink():
            raise RuntimeError(f"Refusing symlink systemd unit path: {unit_path}")
        unit_text = build_linux_unit_text(agents_home=agents_home, port=port, python_exe=python_exe)
        if preserve_existing and unit_path.is_file():
            return {
                "ok": True,
                "action": "install",
                "platform": "linux",
                "mode": "dry-run" if dry_run else "preserved",
                "preserved": True,
                "unit_path": str(unit_path),
                "token": tok_res,
            }
        if dry_run:
            return {
                "ok": True,
                "action": "install",
                "platform": "linux",
                "mode": "dry-run",
                "unit_path": str(unit_path),
                "token": tok_res,
            }
        (agents_home / "logs").mkdir(parents=True, exist_ok=True)
        backed_up_unit: Optional[Path] = None
        if unit_path.is_file():
            backup_dir.mkdir(parents=True, exist_ok=True)
            backed_up_unit = backup_dir / unit_path.name
            shutil.copy2(str(unit_path), str(backed_up_unit))
        restore_script = _write_linux_restore_script(backup_dir, unit_path, backed_up_unit)
        _atomic_write_text(unit_path, unit_text, mode=0o644)
        return {
            "ok": True,
            "action": "install",
            "platform": "linux",
            "unit_path": str(unit_path),
            "backup_dir": str(backup_dir),
            "restore_script": str(restore_script),
            "token": tok_res,
        }

    # macOS LaunchAgent
    plist_path = macos_plist_path(home_dir)
    launch_dir = plist_path.parent
    if launch_dir.is_symlink() or plist_path.is_symlink():
        raise RuntimeError(f"Refusing symlink LaunchAgent path: {plist_path}")

    plist_dict = build_macos_plist_dict(agents_home=agents_home, port=port, python_exe=python_exe)
    plist_bytes = plistlib.dumps(plist_dict, fmt=plistlib.FMT_XML, sort_keys=False)

    if preserve_existing and plist_path.is_file():
        return {
            "ok": True,
            "action": "install",
            "platform": "darwin",
            "mode": "dry-run" if dry_run else "preserved",
            "preserved": True,
            "plist_path": str(plist_path),
            "token": tok_res,
        }

    if dry_run:
        return {
            "ok": True,
            "action": "install",
            "platform": "darwin",
            "mode": "dry-run",
            "plist_path": str(plist_path),
            "program_arguments": plist_dict["ProgramArguments"],
            "token": tok_res,
        }

    (agents_home / "logs").mkdir(parents=True, exist_ok=True)
    backed_up_plist: Optional[Path] = None
    if plist_path.is_file():
        backup_dir.mkdir(parents=True, exist_ok=True)
        backed_up_plist = backup_dir / plist_path.name
        shutil.copy2(str(plist_path), str(backed_up_plist))
    restore_script = _write_macos_restore_script(backup_dir, plist_path, backed_up_plist)

    _atomic_write_bytes(plist_path, plist_bytes, mode=0o644)
    return {
        "ok": True,
        "action": "install",
        "platform": "darwin",
        "plist_path": str(plist_path),
        "backup_dir": str(backup_dir),
        "restore_script": str(restore_script),
        "program_arguments": plist_dict["ProgramArguments"],
        "token": tok_res,
    }


def cmd_start(
    *,
    home_dir: Path,
    agents_home: Path,
    port: int,
    python_exe: str,
    dry_run: bool,
    wait_seconds: float,
    platform_override: Optional[str] = None,
    systemctl_runner: Optional[Callable[[List[str]], Any]] = None,
) -> Dict[str, Any]:
    tok_res = ensure_token(agents_home, dry_run=dry_run)
    if dry_run:
        return {
            "ok": True,
            "action": "start",
            "mode": "dry-run",
            "port": port,
            "token": tok_res,
        }

    existing_health = query_health(port, timeout=1.0)
    if existing_health.get("ok"):
        return {
            "ok": True,
            "action": "start",
            "status": "already_running",
            "port": port,
            "health": existing_health.get("health"),
            "token": tok_res,
        }

    (agents_home / "logs").mkdir(parents=True, exist_ok=True)
    log_path = log_file_path(agents_home)
    pid_path = pid_file_path(agents_home)

    if _is_windows(platform_override):
        q = subprocess.run(
            ["schtasks", "/Query", "/TN", WINDOWS_TASK_NAME],
            capture_output=True,
            text=True,
            check=False,
        )
        if q.returncode == 0:
            run_proc = subprocess.run(
                ["schtasks", "/Run", "/TN", WINDOWS_TASK_NAME],
                capture_output=True,
                text=True,
                check=False,
            )
            if run_proc.returncode == 0:
                health = _wait_for_health(port, timeout_sec=wait_seconds)
                if health.get("ok"):
                    return {
                        "ok": True,
                        "action": "start",
                        "platform": "win32",
                        "launch_method": "scheduled_task",
                        "task_name": WINDOWS_TASK_NAME,
                        # INST-05：排程工作不回傳 PID，改報實際監聽者供安裝器比對新舊行程
                        "pid": _find_listening_pid_by_port(port, platform_override=platform_override),
                        "log_file": str(log_path),
                        "health": health,
                        "token": tok_res,
                    }

        py_bin = resolve_windows_pythonw(python_exe)
        cmd = [py_bin, *_proxy_cli_args(agents_home, port)]
        creationflags = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
        )
        with open(log_path, "a", encoding="utf-8") as log_fh:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                cwd=str(agents_home),
                creationflags=creationflags,
                close_fds=True,
            )
        _atomic_write_text(pid_path, f"{proc.pid}\n")
        health = _wait_for_health(port, timeout_sec=wait_seconds)
        return {
            "ok": bool(health.get("ok")),
            "action": "start",
            "platform": "win32",
            "launch_method": "detached_popen",
            "pid": proc.pid,
            "pid_file": str(pid_path),
            "log_file": str(log_path),
            "health": health,
            "token": tok_res,
        }

    if _is_linux(platform_override):
        unit_path = linux_unit_path(home_dir)
        if not unit_path.is_file() or unit_path.is_symlink():
            return {
                "ok": False,
                "action": "start",
                "platform": "linux",
                "error": f"systemd unit not found: {unit_path}. Run install first.",
                "token": tok_res,
            }
        run_sc = systemctl_runner or _default_systemctl_runner
        unit_name = f"{SERVICE_LABEL}.service"
        for cmd in (
            ["systemctl", "--user", "daemon-reload"],
            ["systemctl", "--user", "enable", unit_name],
            ["systemctl", "--user", "restart", unit_name],
        ):
            r = run_sc(cmd)
            if getattr(r, "returncode", 1) != 0:
                return {
                    "ok": False,
                    "action": "start",
                    "platform": "linux",
                    "error": (getattr(r, "stderr", "") or tr(f"{' '.join(cmd)} 失敗", f"{' '.join(cmd)} failed")).strip(),
                    "token": tok_res,
                }
        health = _wait_for_health(port, timeout_sec=wait_seconds)
        pid_val: Optional[int] = None
        r = run_sc(["systemctl", "--user", "show", "-p", "MainPID", "--value", unit_name])
        try:
            pid_val = int((getattr(r, "stdout", "") or "").strip()) or None
        except ValueError:
            pid_val = None
        if pid_val is not None:
            _atomic_write_text(pid_path, f"{pid_val}\n", mode=0o644)
        return {
            "ok": bool(health.get("ok")),
            "action": "start",
            "platform": "linux",
            "unit_path": str(unit_path),
            "pid": pid_val,
            "pid_file": str(pid_path),
            "log_file": str(log_path),
            "health": health,
            "token": tok_res,
        }

    # macOS LaunchAgent
    plist_path = macos_plist_path(home_dir)
    if not plist_path.is_file():
        return {
            "ok": False,
            "action": "start",
            "platform": "darwin",
            "error": f"LaunchAgent plist not found: {plist_path}. Run install first.",
            "token": tok_res,
        }

    uid = os.getuid() if hasattr(os, "getuid") else 501
    domain = f"gui/{uid}"
    service_target = f"{domain}/{SERVICE_LABEL}"
    subprocess.run(["launchctl", "bootout", service_target], capture_output=True, text=True, check=False)
    boot = subprocess.run(["launchctl", "bootstrap", domain, str(plist_path)], capture_output=True, text=True, check=False)
    if boot.returncode == 0:
        subprocess.run(["launchctl", "kickstart", "-k", service_target], capture_output=True, text=True, check=False)
    else:
        load_res = subprocess.run(["launchctl", "load", "-w", str(plist_path)], capture_output=True, text=True, check=False)
        if load_res.returncode != 0:
            return {
                "ok": False,
                "action": "start",
                "platform": "darwin",
                "error": (boot.stderr or load_res.stderr or "launchctl bootstrap/load failed").strip(),
                "token": tok_res,
            }

    health = _wait_for_health(port, timeout_sec=wait_seconds)
    pid_val: Optional[int] = None
    pr = subprocess.run(["launchctl", "print", service_target], capture_output=True, text=True, check=False)
    if pr.returncode == 0:
        for line in (pr.stdout or "").splitlines():
            line_s = line.strip()
            if line_s.startswith("pid = "):
                try:
                    pid_val = int(line_s.split("=", 1)[1].strip())
                    _atomic_write_text(pid_path, f"{pid_val}\n", mode=0o644)
                except ValueError:
                    pass
                break

    return {
        "ok": bool(health.get("ok")),
        "action": "start",
        "platform": "darwin",
        "plist_path": str(plist_path),
        "pid": pid_val,
        "pid_file": str(pid_path),
        "log_file": str(log_path),
        "health": health,
        "token": tok_res,
    }


def _find_listening_pid_by_port(port: int, *, platform_override: Optional[str] = None) -> Optional[int]:
    if _is_windows(platform_override):
        r = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, check=False)
        if r.returncode != 0:
            return None
        target = f":{port}"
        for line in (r.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
                if parts[1].endswith(target):
                    try:
                        return int(parts[4])
                    except ValueError:
                        continue
        return None
    try:
        r = subprocess.run(
            ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t"],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        # 部分 Linux 未安裝 lsof：無法反查，視同找不到（仍有 PID 檔與 systemctl stop 路徑）
        return None
    if r.returncode != 0:
        return None
    for line in (r.stdout or "").splitlines():
        line = line.strip()
        if line.isdigit():
            return int(line)
    return None


def _get_process_cmdline(pid: int, *, platform_override: Optional[str] = None) -> str:
    if _is_windows(platform_override):
        r = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return (r.stdout or "").strip() if r.returncode == 0 else ""
    r = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, check=False)
    return (r.stdout or "").strip() if r.returncode == 0 else ""


def cmd_stop(
    *,
    home_dir: Path,
    agents_home: Path,
    port: int = DEFAULT_PORT,
    dry_run: bool,
    platform_override: Optional[str] = None,
    preserve_existing: bool = False,
    systemctl_runner: Optional[Callable[[List[str]], Any]] = None,
) -> Dict[str, Any]:
    pid_path = pid_file_path(agents_home)
    pid_val = _read_pid(pid_path)
    if pid_val is None or not _is_pid_running(pid_val):
        listen_pid = _find_listening_pid_by_port(port, platform_override=platform_override)
        if listen_pid is not None:
            cmdline = _get_process_cmdline(listen_pid, platform_override=platform_override)
            # 必須是「這個 agents_home 底下」的 proxy；只比對檔名會誤殺其他 HOME（例如測試隔離環境外的正式服務）
            expected_script = str(proxy_script_path(agents_home))
            if expected_script.lower() not in cmdline.lower():
                return {
                    "ok": False,
                    "action": "stop",
                    "error": tr(f"連接埠 {port} 被非本服務行程 (PID {listen_pid}) 占用，拒絕終止", f"Port {port} is held by another process (PID {listen_pid}); refusing to kill it"),
                }
            pid_val = listen_pid
    if dry_run:
        return {
            "ok": True,
            "action": "stop",
            "mode": "dry-run",
            "pid": pid_val,
        }

    if _is_windows(platform_override):
        subprocess.run(["schtasks", "/End", "/TN", WINDOWS_TASK_NAME], capture_output=True, text=True, check=False)
        if pid_val is not None:
            tk = subprocess.run(["taskkill", "/PID", str(pid_val), "/T", "/F"], capture_output=True, text=True, check=False)
            if tk.returncode != 0 and _is_pid_running(pid_val):
                return {"ok": False, "action": "stop", "platform": "win32", "error": tk.stderr.strip() or tr("taskkill 失敗", "taskkill failed")}
        if pid_path.is_file() and not pid_path.is_symlink():
            pid_path.unlink()
        return {"ok": True, "action": "stop", "platform": "win32", "stopped_pid": pid_val}

    if _is_linux(platform_override):
        unit_path = linux_unit_path(home_dir)
        if unit_path.is_file():
            # 與 macOS 相同：只有此 HOME 確實安裝了 unit 才呼叫 systemctl，避免隔離環境停掉本機正式服務
            run_sc = systemctl_runner or _default_systemctl_runner
            r = run_sc(["systemctl", "--user", "stop", f"{SERVICE_LABEL}.service"])
            if getattr(r, "returncode", 1) != 0:
                return {"ok": False, "action": "stop", "platform": "linux", "error": (getattr(r, "stderr", "") or tr("systemctl stop 失敗", "systemctl stop failed")).strip()}
        if pid_val is not None and _is_pid_running(pid_val):
            try:
                os.kill(pid_val, signal.SIGTERM)
            except OSError as exc:
                return {"ok": False, "action": "stop", "platform": "linux", "error": tr(f"終止行程失敗: {exc}", f"Failed to terminate the process: {exc}")}
        if pid_path.is_file() and not pid_path.is_symlink():
            pid_path.unlink()
        return {"ok": True, "action": "stop", "platform": "linux", "stopped_pid": pid_val}

    plist_path = macos_plist_path(home_dir)
    uid = os.getuid() if hasattr(os, "getuid") else 501
    service_target = f"gui/{uid}/{SERVICE_LABEL}"
    # launchd 服務名稱是整個使用者共用、不受 HOME 隔離；只有此 HOME 確實安裝了服務（plist 存在）才卸載，
    # 否則隔離 HOME（測試、其他安裝位置）會把本機正式服務卸載掉。
    if plist_path.is_file():
        subprocess.run(["launchctl", "bootout", service_target], capture_output=True, text=True, check=False)
        subprocess.run(["launchctl", "unload", str(plist_path)], capture_output=True, text=True, check=False)
    if pid_val is not None and _is_pid_running(pid_val):
        try:
            os.kill(pid_val, signal.SIGTERM)
        except OSError as exc:
            return {"ok": False, "action": "stop", "platform": "darwin", "error": tr(f"終止行程失敗: {exc}", f"Failed to terminate the process: {exc}")}
    if pid_path.is_file() and not pid_path.is_symlink():
        pid_path.unlink()
    return {"ok": True, "action": "stop", "platform": "darwin", "stopped_pid": pid_val}


def cmd_uninstall(
    *,
    home_dir: Path,
    agents_home: Path,
    dry_run: bool,
    port: int = DEFAULT_PORT,
    platform_override: Optional[str] = None,
    preserve_existing: bool = False,
    systemctl_runner: Optional[Callable[[List[str]], Any]] = None,
) -> Dict[str, Any]:
    if dry_run:
        plat = "win32" if _is_windows(platform_override) else ("linux" if _is_linux(platform_override) else "darwin")
        return {
            "ok": True,
            "action": "uninstall",
            "mode": "dry-run",
            "platform": plat,
        }
    stop_res = cmd_stop(
        home_dir=home_dir,
        agents_home=agents_home,
        port=port,
        dry_run=False,
        platform_override=platform_override,
        systemctl_runner=systemctl_runner,
    )
    if _is_windows(platform_override):
        del_proc = subprocess.run(
            ["schtasks", "/Delete", "/TN", WINDOWS_TASK_NAME, "/F"],
            capture_output=True,
            text=True,
            check=False,
        )
        return {
            "ok": True,
            "action": "uninstall",
            "platform": "win32",
            "task_deleted": del_proc.returncode == 0,
            "stop": stop_res,
        }
    if _is_linux(platform_override):
        unit_path = linux_unit_path(home_dir)
        removed = False
        if unit_path.is_file() and not unit_path.is_symlink():
            run_sc = systemctl_runner or _default_systemctl_runner
            run_sc(["systemctl", "--user", "disable", "--now", f"{SERVICE_LABEL}.service"])
            unit_path.unlink()
            run_sc(["systemctl", "--user", "daemon-reload"])
            removed = True
        return {
            "ok": True,
            "action": "uninstall",
            "platform": "linux",
            "unit_removed": removed,
            "stop": stop_res,
        }
    plist_path = macos_plist_path(home_dir)
    removed = False
    if plist_path.is_file() and not plist_path.is_symlink():
        plist_path.unlink()
        removed = True
    return {
        "ok": True,
        "action": "uninstall",
        "platform": "darwin",
        "plist_removed": removed,
        "plist_path": str(plist_path),
        "stop": stop_res,
    }


def cmd_status(
    *,
    home_dir: Path,
    agents_home: Path,
    port: int,
    platform_override: Optional[str] = None,
    systemctl_runner: Optional[Callable[[List[str]], Any]] = None,
) -> Dict[str, Any]:
    tok_path = token_file_path(agents_home)
    pid_path = pid_file_path(agents_home)
    pid_val = _read_pid(pid_path)
    health = query_health(port, timeout=1.5)

    token_exists = tok_path.is_file() and not tok_path.is_symlink() and bool(tok_path.read_text(encoding="utf-8").strip())
    token_mode: Optional[str] = None
    if token_exists and os.name != "nt":
        token_mode = oct(tok_path.stat().st_mode & 0o777)

    if _is_windows(platform_override):
        q = subprocess.run(["schtasks", "/Query", "/TN", WINDOWS_TASK_NAME], capture_output=True, text=True, check=False)
        if q.returncode != 0 and not _is_schtasks_missing(q.stderr, q.stdout):
            return {
                "ok": False,
                "platform": "win32",
                "error": (q.stderr or q.stdout or tr("schtasks 查詢失敗", "schtasks query failed")).strip(),
                "task_name": WINDOWS_TASK_NAME,
            }
        return {
            "ok": True,
            "platform": "win32",
            "installed": q.returncode == 0,
            "task_name": WINDOWS_TASK_NAME,
            "token_present": token_exists,
            "token_path": str(tok_path),
            "pid": pid_val,
            "pid_running": _is_pid_running(pid_val) if pid_val else False,
            "health": health,
        }

    if _is_linux(platform_override):
        unit_path = linux_unit_path(home_dir)
        installed = unit_path.is_file() and not unit_path.is_symlink()
        active: Optional[bool] = None
        if installed:
            run_sc = systemctl_runner or _default_systemctl_runner
            r = run_sc(["systemctl", "--user", "is-active", f"{SERVICE_LABEL}.service"])
            state = (getattr(r, "stdout", "") or "").strip()
            # is-active 非 0 時 stdout 仍為 inactive/failed 等狀態；無輸出代表查詢本身失敗
            if not state:
                return {"ok": False, "platform": "linux", "error": (getattr(r, "stderr", "") or tr("systemctl 查詢失敗", "systemctl query failed")).strip(), "unit_path": str(unit_path)}
            active = state == "active"
        return {
            "ok": True,
            "platform": "linux",
            "installed": installed,
            "unit_path": str(unit_path),
            "systemd_active": active,
            "token_present": token_exists,
            "token_mode": token_mode,
            "token_path": str(tok_path),
            "pid": pid_val,
            "pid_running": _is_pid_running(pid_val) if pid_val else False,
            "health": health,
        }

    plist_path = macos_plist_path(home_dir)
    uid = os.getuid() if hasattr(os, "getuid") else 501
    pr = subprocess.run(["launchctl", "print", f"gui/{uid}/{SERVICE_LABEL}"], capture_output=True, text=True, check=False)
    return {
        "ok": True,
        "platform": "darwin",
        "installed": plist_path.is_file() and not plist_path.is_symlink(),
        "plist_path": str(plist_path),
        "launchctl_loaded": pr.returncode == 0,
        "token_present": token_exists,
        "token_mode": token_mode,
        "token_path": str(tok_path),
        "pid": pid_val,
        "pid_running": _is_pid_running(pid_val) if pid_val else False,
        "health": health,
    }


def _pairing_manager(agents_home: Path):
    root = agents_home / "security"
    if not (root / "identity.pub").is_file():
        raise ValueError(tr("請先啟動服務以建立本機身分 identity.pub", "Start the service first to create the local identity (identity.pub)"))
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from security.pairing import DevicePairingManager
    return DevicePairingManager(root)


def _peer_fingerprint(peer: str) -> str:
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", peer):
        raise ValueError(tr("設備指紋必須是 8 位十六進位字元", "The device fingerprint must be 8 hexadecimal characters"))
    return peer.upper()


def cmd_pair_info(agents_home: Path, group: str, peer: Optional[str] = None) -> Dict[str, Any]:
    if peer is not None:
        peer = _peer_fingerprint(peer)
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from mesh.key_conf import load_key_groups
    groups = load_key_groups(agents_home / "conf", only_group=group)
    if len(groups) != 1:
        raise ValueError(tr("找不到有效的群組金鑰", "No valid group key found"))
    manager = _pairing_manager(agents_home)
    result = {"ok": True, "fingerprint": manager.local_fingerprint, "group": group, "key_id": groups[0].key_id}
    if peer:
        result["peer"] = peer
        result["sas"] = manager.calculate_sas(manager.local_fingerprint, peer)
    return result


def cmd_pair_approve(agents_home: Path, peer: str, sas: str, name: str, *, dry_run: bool = False) -> Dict[str, Any]:
    peer = _peer_fingerprint(peer)
    manager = _pairing_manager(agents_home)
    if peer == manager.local_fingerprint:
        raise ValueError(tr("不能核准本機指紋", "Cannot approve this device's own fingerprint"))
    supplied = sas.replace(" ", "")
    expected = manager.calculate_sas(manager.local_fingerprint, peer).replace(" ", "")
    if not re.fullmatch(r"[0-9]{6}", supplied) or not hmac.compare_digest(supplied, expected):
        raise ValueError(tr("SAS 不符；請勿核准", "SAS mismatch; do not approve"))
    if not dry_run:
        with redirect_stdout(io.StringIO()):
            manager.approve_device(peer, name)
    return {"ok": True, "peer": peer, "status": "would_approve" if dry_run else "approved"}


def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--agents-home", type=Path, default=None, help="Override .agents home directory (default ~/.agents)")
    common.add_argument("--home-dir", type=Path, default=None, help="Override user home directory (for isolated testing)")
    common.add_argument("--port", type=int, default=None, help=f"Loopback port (default {DEFAULT_PORT} or MEMORY_MCP_PROXY_PORT)")
    common.add_argument("--python", dest="python_exe", default=None, help="Python executable path for service invocation")
    common.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview changes without modifying disk/services")
    common.add_argument("--wait-seconds", type=float, default=10.0, help="Seconds to wait for /health after start")
    common.add_argument("--platform", choices=("auto", "darwin", "linux", "win32"), default="auto", help="Override target platform")
    common.add_argument("--preserve-existing", action="store_true", default=False, help="Preserve existing service/task definition if already present")

    parser = argparse.ArgumentParser(
        description="Manage local Memory MCP Proxy lifecycle (token, service install/start/stop/status/health).",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("ensure-token", "install", "uninstall", "start", "stop", "restart", "status", "health"):
        sub.add_parser(name, parents=[common])
    pair_info = sub.add_parser("pair-info", parents=[common])
    pair_info.add_argument("--group", required=True)
    pair_info.add_argument("--peer")
    pair_approve = sub.add_parser("pair-approve", parents=[common])
    pair_approve.add_argument("--peer", required=True)
    pair_approve.add_argument("--sas", required=True)
    pair_approve.add_argument("--name", required=True)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    platform_override = None if args.platform == "auto" else args.platform
    is_win = _is_windows(platform_override)
    home_dir = _norm_path(args.home_dir or Path.home(), is_windows=is_win)
    agents_home = _norm_path(args.agents_home or (home_dir / ".agents"), is_windows=is_win)

    port = args.port if args.port is not None else _default_port()
    if not (1 <= port <= 65535):
        print(json.dumps({"ok": False, "error": f"Invalid port: {port}"}))
        return 2
    python_exe = str(args.python_exe or sys.executable)
    dry_run = bool(getattr(args, "dry_run", False))
    wait_seconds = float(args.wait_seconds)

    cmd = args.command
    if cmd == "pair-info":
        res = cmd_pair_info(agents_home, args.group, args.peer)
    elif cmd == "pair-approve":
        res = cmd_pair_approve(agents_home, args.peer, args.sas, args.name, dry_run=dry_run)
    elif cmd == "ensure-token":
        res = ensure_token(agents_home, dry_run=dry_run)
    elif cmd == "install":
        res = cmd_install(
            home_dir=home_dir,
            agents_home=agents_home,
            port=port,
            python_exe=python_exe,
            dry_run=dry_run,
            platform_override=platform_override,
            preserve_existing=bool(getattr(args, "preserve_existing", False)),
        )
    elif cmd == "uninstall":
        res = cmd_uninstall(
            home_dir=home_dir,
            agents_home=agents_home,
            dry_run=dry_run,
            port=port,
            platform_override=platform_override,
        )
    elif cmd == "start":
        res = cmd_start(
            home_dir=home_dir,
            agents_home=agents_home,
            port=port,
            python_exe=python_exe,
            dry_run=dry_run,
            wait_seconds=wait_seconds,
            platform_override=platform_override,
        )
    elif cmd == "stop":
        res = cmd_stop(
            home_dir=home_dir,
            agents_home=agents_home,
            port=port,
            dry_run=dry_run,
            platform_override=platform_override,
        )
    elif cmd == "restart":
        stop_res = cmd_stop(
            home_dir=home_dir,
            agents_home=agents_home,
            dry_run=dry_run,
            platform_override=platform_override,
        )
        if not dry_run:
            time.sleep(0.3)
        start_res = cmd_start(
            home_dir=home_dir,
            agents_home=agents_home,
            port=port,
            python_exe=python_exe,
            dry_run=dry_run,
            wait_seconds=wait_seconds,
            platform_override=platform_override,
        )
        res = {"ok": bool(start_res.get("ok")), "action": "restart", "stop": stop_res, "start": start_res}
    elif cmd == "status":
        res = cmd_status(
            home_dir=home_dir,
            agents_home=agents_home,
            port=port,
            platform_override=platform_override,
        )
    elif cmd == "health":
        res = query_health(port, timeout=2.0)
    else:
        res = {"ok": False, "error": f"Unknown command: {cmd}"}

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
