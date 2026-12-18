#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42"]
# ///
"""Pure-stdlib local Memory MCP Proxy (Option B).

Provides Streamable HTTP (`POST /mcp`, `DELETE /mcp`, `GET /mcp` -> 405,
`GET /health`) and `stdio` transports with strict loopback binding,
Host/Origin DNS-rebinding defenses, Bearer token authentication,
Default-Deny MCP tool ACL, Layer 1 SQLite event-sourced writes under an
in-process lock, and an asynchronous durable SQLite outbox for Layer 2
Hindsight sync.
"""

from __future__ import annotations

import argparse
from contextlib import closing, redirect_stdout
from datetime import datetime, timezone
import hmac
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Optional
import urllib.parse

if sys.platform == "win32":
    for _stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            if hasattr(_stream, "reconfigure"):
                _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

import hashlib as _hashlib


def _load_i18n_tr() -> Callable[[str, str], str]:
    """載入同層 memory/i18n.py 的 tr()；找不到時一律回傳中文（與舊版行為相同）。"""
    try:
        path = Path(__file__).resolve().parent.parent / "memory" / "i18n.py"
        spec = importlib.util.spec_from_file_location("proxy_i18n", path)
        if spec is None or spec.loader is None:
            raise ImportError(str(path))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.tr  # type: ignore[no-any-return]
    except Exception:  # noqa: BLE001
        return lambda zh, en: zh


tr = _load_i18n_tr()

PROXY_VERSION = "1.7.2"
PROXY_CODE_SHA256 = _hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
PROXY_INSTRUCTIONS = (
    "Memory MCP Proxy (Option B v1.7.2) is the unified runtime for memory, cross-device P2P sync, "
    "project scaffolding, and .agentignore security checks (zero host PreToolUse hooks required). "
    "Use ONLY these 11 tools: "
    "(1) memory_recall / memory_reflect for Layer 1 memory.db and Layer 2 Hindsight reads; "
    "(2) memory_retain for durable memory persistence (Layer 1 privacy & .agentignore gate, SQLite commit, Hindsight outbox); "
    "(3) memory_sync for immediate single-sided cross-device P2P sync on '記憶同步' or 'sync memory' "
    "(background listener/auto-sync stay active automatically; pass background=true to return at once) "
    "and memory_sync_status to read the live sync progress bar; "
    "(4) project_scaffold / project_health when creating or onboarding a project missing init.sh, init.py, feature_list.json, or progress.md; "
    "(5) agentignore_check to verify whether file paths are protected by global ~/.agents/agentignore or project .agentignore; "
    "(6) memory_status for health, outbox, storage, and P2P diagnostics; "
    "(7) memory_verify / memory_consolidate for layered verifiable notes: retain with kind and evidence, "
    "treat unverified notes as leads not facts, and re-check stale or unverified notes against original records. "
    "Forbidden: writing memory as .md/Obsidian notes, or calling raw hindsight-memory retain/sync_retain/delete_* directly."
)
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 49210
DEFAULT_P2P_DISCOVERY_PORT = 49200
DEFAULT_P2P_SYNC_PORT = 49201
DEFAULT_P2P_AUTO_INTERVAL = 30.0  # 心跳間隔（秒）；長時間無在線設備時自動放慢到 HEARTBEAT_MAX_INTERVAL
HEARTBEAT_MAX_INTERVAL = 600.0
HEARTBEAT_WRITE_DEBOUNCE = 10.0  # 本機寫入後靜止多久才推送
HEARTBEAT_MEMORY_OP_GRACE = 3.0  # 記憶操作剛發生時自動同步先讓路
LOCAL_STATE_CACHE_TTL = 60.0
HEARTBEAT_FULL_RESYNC = 1800.0  # 安全網：每 30 分鐘不論摘要強制同步一次（類似 Syncthing 定期重新掃描）
MAX_REQUEST_BODY_BYTES = 1024 * 1024  # 1 MiB
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})

ALLOWED_TOOLS = frozenset({
    "memory_retain",
    "memory_forget",
    "memory_recall",
    "memory_reflect",
    "memory_status",
    "memory_sync",
    "memory_sync_status",
    "project_scaffold",
    "project_health",
    "agentignore_check",
    "memory_verify",
    "memory_consolidate",
})

VETOED_TOOLS = frozenset({
    "retain",
    "sync_retain",
    "delete_memory",
    "clear_memories",
    "delete_bank",
})

_URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+@)?([^\s]+)")
_BEARER_IN_TEXT_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_error_summary(exc: Exception) -> str:
    """Return a short error summary with URLs/credentials scrubbed."""
    msg = f"{type(exc).__name__}: {exc}"
    msg = _BEARER_IN_TEXT_RE.sub("Bearer [REDACTED]", msg)
    msg = _URL_CRED_RE.sub("[REDACTED_URL]", msg)
    return msg[:240]


def validate_loopback_host(host: str) -> str:
    """Allow only literal loopback addresses 127.0.0.1 or ::1."""
    normalized = (host or "").strip()
    if normalized not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback bind host {host!r}; only '127.0.0.1' or '::1' is allowed."
        )
    return normalized


def resolve_port(cli_port: Optional[int]) -> int:
    """Resolve bind port from CLI flag, env MEMORY_MCP_PROXY_PORT, or default 49210."""
    if cli_port is not None:
        port = cli_port
    else:
        raw_env = os.environ.get("MEMORY_MCP_PROXY_PORT", "").strip()
        if raw_env:
            try:
                port = int(raw_env)
            except ValueError as exc:
                raise ValueError(f"Invalid MEMORY_MCP_PROXY_PORT: {raw_env!r}") from exc
        else:
            port = DEFAULT_PORT
    if port < 0 or port > 65535:
        raise ValueError(f"Port out of range (0..65535): {port}")
    return port


def resolve_agents_home(agents_home: Optional[str | Path] = None) -> Path:
    raw = str(agents_home).strip() if agents_home is not None else ""
    base = Path(raw).expanduser() if raw else (Path.home() / ".agents")
    return base.resolve(strict=False)


def _candidate_code_roots(agents_home: Path) -> list[Path]:
    """Return candidate roots where shared ~/.agents modules may live."""
    candidates = [
        agents_home,
        Path(__file__).resolve().parent.parent,
        Path.home() / ".agents",
    ]
    deduped: list[Path] = []
    seen: set[str] = set()
    for c in candidates:
        resolved = str(c.resolve(strict=False))
        if resolved not in seen:
            seen.add(resolved)
            deduped.append(c)
    return deduped


def _load_module_from_path(module_name: str, file_path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load module spec from {file_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(module_name, None)
        raise
    return module


def _load_memory_modules(agents_home: Path) -> tuple[Any, Any, Any]:
    """Load privacy_guard, JournalManager, and ReplayEngine."""
    mem_root_parent: Optional[Path] = None
    for candidate in _candidate_code_roots(agents_home):
        mem_dir = candidate / "memory"
        if (
            (mem_dir / "privacy_guard.py").is_file()
            and (mem_dir / "journal.py").is_file()
            and (mem_dir / "replay.py").is_file()
        ):
            mem_root_parent = candidate
            break

    if mem_root_parent is None:
        raise FileNotFoundError(
            f"Could not locate memory/{{privacy_guard,journal,replay}}.py under {agents_home} or ~/.agents"
        )

    parent_str = str(mem_root_parent)
    if parent_str not in sys.path:
        sys.path.insert(0, parent_str)

    pg_mod = _load_module_from_path(
        "proxy_privacy_guard", mem_root_parent / "memory" / "privacy_guard.py"
    )
    from memory.journal import JournalManager  # type: ignore
    from memory.replay import ReplayEngine  # type: ignore

    return pg_mod, JournalManager, ReplayEngine


def _load_hindsight_support(
    agents_home: Path,
) -> tuple[Optional[Callable[[], dict[str, Any]]], Optional[type]]:
    """Load Hindsight config loader and HindsightClient scoped to agents_home.

    When running with an isolated --agents-home (different from ~/.agents),
    only read <agents_home>/hooks/hindsight-hooks/config.json unless a custom
    common.py inside <agents_home> defines its own loader.
    """
    hooks_dir = agents_home / "memory" / "hindsight_client"
    legacy_hooks_dir = agents_home / "hooks" / "hindsight-hooks"
    local_common = hooks_dir / "common.py"
    if not local_common.is_file():
        local_common = legacy_hooks_dir / "common.py"
    local_config = agents_home / "conf" / "hindsight.json"
    if not local_config.is_file():
        local_config = legacy_hooks_dir / "config.json"
    default_home = (Path.home() / ".agents").resolve(strict=False)
    is_isolated = agents_home.resolve(strict=False) != default_home

    common_path: Optional[Path] = None
    for candidate in _candidate_code_roots(agents_home):
        for rel_c in (
            Path("memory") / "hindsight_client" / "common.py",
            Path("hooks") / "hindsight-hooks" / "common.py",
        ):
            cand_common = candidate / rel_c
            if cand_common.is_file() and not cand_common.is_symlink():
                common_path = cand_common
                break
        if common_path is not None:
            break

    def _isolated_load_config() -> dict[str, Any]:
        cfg_path = agents_home / "conf" / "hindsight.json"
        if not cfg_path.is_file():
            cfg_path = legacy_hooks_dir / "config.json"
        if not cfg_path.is_file() or cfg_path.is_symlink():
            raise FileNotFoundError(
                f"Hindsight config not found in isolated agents_home: {cfg_path}"
            )
        with cfg_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("Hindsight config must be a JSON object")
        return data

    if common_path is None:
        return (_isolated_load_config if is_isolated else None), None

    try:
        common_mod = _load_module_from_path("proxy_hindsight_common", common_path)
    except Exception:
        return (_isolated_load_config if is_isolated else None), None

    client_cls = getattr(common_mod, "HindsightClient", None)
    if client_cls is None:
        return None, None

    if is_isolated and common_path != local_common:
        return _isolated_load_config, client_cls

    load_cfg = getattr(common_mod, "load_config", None)
    return load_cfg, client_cls


def ensure_bearer_token(agents_home: Path) -> str:
    """Load or create the per-machine 32-byte random Bearer token safely."""
    security_dir = agents_home / "security"
    if security_dir.is_symlink():
        raise RuntimeError(f"Refusing symlink security directory: {security_dir}")
    security_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(security_dir, 0o700)
        except OSError:
            pass

    token_path = security_dir / "mcp_proxy.token"
    if token_path.is_symlink():
        raise RuntimeError(f"Refusing symlink token file: {token_path}")

    if token_path.exists():
        if not token_path.is_file():
            raise RuntimeError(f"Token path exists and is not a regular file: {token_path}")
        if os.name != "nt":
            try:
                mode = token_path.stat().st_mode & 0o777
                if mode != 0o600:
                    os.chmod(token_path, 0o600)
            except OSError:
                pass
        existing = token_path.read_text(encoding="utf-8").strip()
        if len(existing) < 32:
            raise RuntimeError(f"Existing token file is invalid/too short: {token_path}")
        return existing

    token = secrets.token_hex(32)  # 32 random bytes (256-bit entropy)
    fd = -1
    tmp_path: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".mcp_proxy.token.", suffix=".tmp", dir=str(security_dir)
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            fd = -1
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(str(tmp_path), str(token_path))
        tmp_path = None
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()

    if os.name != "nt":
        try:
            os.chmod(token_path, 0o600)
        except OSError:
            pass
    return token


def _is_valid_hindsight_config(cfg: Any) -> bool:
    if not isinstance(cfg, dict):
        return False
    transport = cfg.get("transport")
    if not isinstance(transport, dict):
        return False
    api_mode = str(transport.get("api_mode") or "").strip().lower()
    if api_mode == "rest":
        base = str(transport.get("api_base_url") or "").strip()
        if not base or "example.com" in base:
            return False
    else:
        tmpl = str(transport.get("default_bank_url_template") or "").strip()
        if not tmpl or "example.com" in tmpl:
            return False
    return True


def _select_target_bank(cfg: Mapping[str, Any], project_id: Optional[str] = None) -> str:
    banks = cfg.get("banks")
    if not isinstance(banks, Mapping):
        return "shared"
    if project_id:
        project_map = banks.get("project_map")
        if isinstance(project_map, Mapping) and project_map.get(project_id):
            return str(project_map[project_id])
        prefix = str(banks.get("project_prefix") or "").strip()
        if prefix:
            return f"{prefix}_{project_id}"
    return str(banks.get("controller") or banks.get("shared") or "shared")


DEFAULT_RETAIN_WAIT_S = 2.5


def _retain_wait_seconds() -> float:
    """retain 等待 Layer 2 的上限秒數（OPT-03）：MEMORY_MCP_PROXY_RETAIN_WAIT_S，預設 2.5，0 表示不等待。"""
    raw = os.environ.get("MEMORY_MCP_PROXY_RETAIN_WAIT_S", "").strip()
    if not raw:
        return DEFAULT_RETAIN_WAIT_S
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_RETAIN_WAIT_S
    if value != value or value < 0:  # NaN 或負數
        return 0.0
    return min(value, 30.0)


# Herdr 多代理交接檔：固定為專案的 docs/handoff.md（與全域 AGENTS.md 第 8 節一致）。
# 僅在呼叫端傳 herdr=true（Herdr pane 內 HC_TERMINAL_ID 有值）時建立與檢查；僅在檔案不存在時建立，絕不覆寫。
HERDR_HANDOFF_REL = "docs/handoff.md"
# .gitignore 只忽略交接檔本身，不忽略整個 docs/（其他文件仍應納入版本控制）。
HERDR_GITIGNORE_ENTRY = "docs/handoff.md"
# 視為「已忽略交接檔」的等效規則（含整個 docs/）；比對時已去除空白與結尾的 \r。
_HERDR_GITIGNORE_EQUIVALENTS = frozenset({"docs/handoff.md", "/docs/handoff.md", "docs/", "/docs/", "docs", "/docs"})
HANDOFF_TEMPLATE = (
    "# Handoff / 交接\n\n"
    "<!-- 給下一個接手的 AI 助理：開始前先讀這份，結束前更新它。只寫重點與檔案路徑，不貼長篇程式或日誌。 -->\n"
    "<!-- For the next AI agent: read this before starting, update it before you stop. Keep it short; reference file paths. -->\n\n"
    "- **Current agent / 目前負責**: <claude | codex | gemini | antigravity | ...>\n"
    "- **Goal / 目標**: <one line>\n"
    "- **Status / 狀態**: <in progress | blocked | done>\n\n"
    "## Context & files / 背景與相關檔案\n"
    "- `<path/to/file>`: <why it matters>\n\n"
    "## Done so far / 已完成\n"
    "- <change + how it was verified>\n\n"
    "## Next steps / 下一步\n"
    "- <what to do next>\n\n"
    "## Notes / 注意事項\n"
    "- <risks, decisions, things not to touch>\n"
)

HERDR_HANDOFF_TEMPLATE = (
    "# Handoff State\n"
    "- **Current Owner**: claude\n"
    "- **Quota Exhausted**: none\n"
    "- **Task Goal**: <one-line objective>\n\n"
    "## 1. Context & Target Files\n"
    "<!-- Owner: gemini | Max 15 lines | Overwrite in place -->\n"
    "- `<path/to/file>`: <key logic / target lines>\n\n"
    "## 2. Execution & Diff Summary\n"
    "<!-- Owner: claude | Max 10 lines | Overwrite in place -->\n"
    "- <completed changes / notes>\n\n"
    "## 3. Review & Next Action\n"
    "<!-- Owner: codex | Max 10 lines | Overwrite in place -->\n"
    "- <PASS or file:line + issue to fix>\n"
)


def _ensure_herdr_handoff(project_dir: Path, *, dry_run: bool, template: Optional[str] = None) -> tuple[bool, bool, bool]:
    """建立 docs/handoff.md 並把它加進 .gitignore。回傳 (本次新建, 已存在, .gitignore 是否更新)。

    - 只在檔案不存在時建立，絕不覆寫；已存在（含符號連結）一律視為既有。
    - docs 是符號連結時拒絕（避免寫到專案外）；docs 是一般檔案時回報明確錯誤；兩者都在任何寫入之前檢查，
      因此拒絕時 .gitignore 也不會被改動。
    - .gitignore 只附加缺少的條目，不改動既有內容；符號連結則略過；已有等效規則（見 _HERDR_GITIGNORE_EQUIVALENTS）不重複。
    """
    docs_dir = project_dir / "docs"
    handoff = project_dir / HERDR_HANDOFF_REL
    exists = handoff.exists() or handoff.is_symlink()
    if not exists:
        if docs_dir.is_symlink():
            raise JSONRPCError(-32602, f"Refusing symlink directory: {docs_dir}")
        if docs_dir.exists() and not docs_dir.is_dir():
            raise JSONRPCError(-32602, f"Cannot create {HERDR_HANDOFF_REL}: {docs_dir} is not a directory")
    created = False
    if not exists:
        created = True
        if not dry_run:
            docs_dir.mkdir(exist_ok=True)
            tmp = handoff.with_name(".handoff.md.tmp")
            tmp.write_text(template or HERDR_HANDOFF_TEMPLATE, encoding="utf-8")
            os.replace(tmp, handoff)
    gitignore = project_dir / ".gitignore"
    updated = False
    if not gitignore.is_symlink():
        current = gitignore.read_text(encoding="utf-8") if gitignore.is_file() else ""
        rules = {ln.strip() for ln in current.splitlines()}
        if not rules & _HERDR_GITIGNORE_EQUIVALENTS:
            updated = True
            if not dry_run:
                sep = "" if (not current or current.endswith("\n")) else "\n"
                tmp = gitignore.with_name(".gitignore.tmp")
                tmp.write_text(current + sep + HERDR_GITIGNORE_ENTRY + "\n", encoding="utf-8")
                os.replace(tmp, gitignore)
    return created, exists, updated


_PROGRESS_WIDTH = 20


def _progress_bar(done: int, total: int) -> str:
    """ASCII 進度條，例如 [###############-----]  75%；total 為 0 視為無異動（100%）。"""
    pct = 100 if total <= 0 else max(0, min(100, int(done * 100 / total)))
    filled = _PROGRESS_WIDTH * pct // 100
    return f"[{'#' * filled}{'-' * (_PROGRESS_WIDTH - filled)}] {pct:3d}%"


def _as_int(value: Any) -> int:
    """不可信資料轉非負整數；無法轉換（含 inf、nan、布林）一律視為 0。"""
    if isinstance(value, bool):
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def _render_group_progress(report: Mapping[str, Any], lines: list[str]) -> None:
    peers = report.get("synced_peers") if isinstance(report.get("synced_peers"), list) else []
    failed = report.get("failed_peers") if isinstance(report.get("failed_peers"), list) else []
    peers = [x for x in peers if isinstance(x, dict)]
    failed = [x for x in failed if isinstance(x, dict)]
    if report.get("mode") == "dry-run":
        lines.append(tr("預覽（dry-run）：未執行任何同步，也未探測對端是否在線", "Preview (dry-run): no sync was performed and peers were not probed"))
        return
    if not peers and not failed:
        err = report.get("error")
        if err and err != "no_online_peers":
            # 群組不存在、mesh 模組不可用等是「同步沒有執行」，不能推斷成對端離線。
            lines.append(tr(f"{_progress_bar(0, 1)}  同步未執行（{err}）", f"{_progress_bar(0, 1)}  Sync not performed ({err})"))
        else:
            lines.append(tr(f"{_progress_bar(0, 1)}  沒有在線對端（{err or '無資料'}）", f"{_progress_bar(0, 1)}  No online peers ({err or 'no data'})"))
        return
    for item in peers:
        st = item.get("stats") if isinstance(item.get("stats"), dict) else {}
        source_unreadable = _as_int(st.get("source_unreadable"))
        state = tr("部分完成", "partially done") if source_unreadable else tr("完成", "done")
        lines.append(tr(f"{_progress_bar(99, 100) if source_unreadable else _progress_bar(1, 1)}  對端 {item.get('fingerprint', '?')} ({item.get('ip', '?')}) {state}", f"{_progress_bar(99, 100) if source_unreadable else _progress_bar(1, 1)}  Peer {item.get('fingerprint', '?')} ({item.get('ip', '?')}) {state}"))
        if source_unreadable:
            lines.append(tr(f"  注意：{source_unreadable} 個本機來源項目無法讀取，尚未同步", f"  Note: {source_unreadable} local item(s) could not be read and were not synced"))
        # outgoing_portable_failed 已包含尚未到期的 deferred，不可再加一次；
        # 舊版對端無法確認落地的檔案（unverified）要計入總數，避免誤報 100%。
        # failed 與 unverified 是兩個彙總數，同一檔可能同時被計入（先失敗、重試時遇舊版 ACK），
        # 無逐檔資訊無法分辨，所以兩者並存時取較大者當總數下限並明講，不宣稱精確。
        unverified = _as_int(st.get("outgoing_portable_unverified"))
        failed_out = _as_int(st.get("outgoing_portable_failed"))
        out_ok = _as_int(st.get("outgoing_portable_applied"))
        out_total = out_ok + max(failed_out, unverified)
        out_note = ""
        if failed_out and unverified:
            out_note = tr(f"（失敗 {failed_out}、未確認 {unverified}，可能重疊，總數為下限）", f" ({failed_out} failed, {unverified} unconfirmed; may overlap, totals are lower bounds)")
        elif unverified:
            out_note = tr(f"（{unverified} 個未確認）", f" ({unverified} unconfirmed)")
        in_ok = _as_int(st.get("incoming_portable"))
        in_total = in_ok + _as_int(st.get("incoming_portable_failed"))
        rows = (
            (tr("事件   傳入", "Events    in "), _as_int(st.get("incoming_events")), _as_int(st.get("incoming_events")), ""),
            (tr("事件   傳出", "Events    out"), _as_int(st.get("outgoing_events")), _as_int(st.get("outgoing_events")), ""),
            (tr("Skills 傳入", "Skills    in "), _as_int(st.get("incoming_skills")), _as_int(st.get("incoming_skills")), ""),
            (tr("Skills 傳出", "Skills    out"), _as_int(st.get("outgoing_skills")), _as_int(st.get("outgoing_skills")), ""),
            (tr("檔案   傳入", "Files     in "), in_ok, in_total, ""),
            (tr("檔案   傳出", "Files     out"), out_ok, out_total, out_note),
        )
        for label, done, total, note in rows:
            lines.append(f"  {label} {_progress_bar(done, total)}  {done}/{total}{note}")
        if item.get("warning"):
            lines.append(tr(f"  注意：{item['warning']}", f"  Note: {item['warning']}"))
    for item in failed:
        lines.append(tr(f"{_progress_bar(0, 1)}  對端 {item.get('fingerprint', '?')} ({item.get('ip', '?')}) 失敗", f"{_progress_bar(0, 1)}  Peer {item.get('fingerprint', '?')} ({item.get('ip', '?')}) failed"))


def render_sync_progress(report: Mapping[str, Any]) -> str:
    """把 memory_sync 的結果轉成 ASCII 進度摘要（純函式，不做任何 I/O，壞資料不拋例外）。

    - 每個對端一條總進度：同步成功 100%，失敗 0%。
    - 事件／Skills 沒有失敗概念，成功即 100%；檔案以「已落地 / (已落地+失敗+未確認)」計算。
    - multi_key 回報（含 groups 清單）會逐群組各顯示一段。
    """
    if not isinstance(report, Mapping):
        return tr("記憶同步進度：無資料", "Memory sync progress: no data")
    groups = report.get("groups")
    if isinstance(groups, list) and groups:
        lines: list[str] = []
        for g in groups:
            if not isinstance(g, Mapping):
                continue
            lines.append(tr(f"記憶同步進度（群組 {g.get('group', '-')}）", f"Memory sync progress (group {g.get('group', '-')})"))
            _render_group_progress(g, lines)
        return "\n".join(lines) if lines else tr("記憶同步進度：無資料", "Memory sync progress: no data")
    lines = [tr(f"記憶同步進度（群組 {report.get('group', '-')}）", f"Memory sync progress (group {report.get('group', '-')})")]
    _render_group_progress(report, lines)
    return "\n".join(lines)


class SyncProgress:
    """同步即時進度（執行緒安全，純記憶體，不含任何 IP／指紋）。

    階段加權：探測對端 10 → 每個對端（連線 10、交換清單 20、套用對端變更 25、傳送本機變更 20、
    等待對端確認 10、重放 5，合計 90）。百分比只增不減，執行中最多 99，結束成功才 100。
    """

    DISCOVER_WEIGHT = 10
    PEER_STAGES = (("connect", 10), ("exchange", 20), ("apply_in", 25),
                   ("send_out", 20), ("confirm", 10), ("replay", 5))
    LABELS = {"discover": tr("探測對端", "Discovering peers"), "connect": tr("建立連線", "Connecting"),
              "exchange": tr("交換清單", "Exchanging manifests"), "apply_in": tr("套用對端變更", "Applying peer changes"),
              "send_out": tr("傳送本機變更", "Sending local changes"), "confirm": tr("等待對端確認", "Waiting for peer"),
              "replay": tr("重放記憶", "Replaying memory")}
    _ORDER = ("discover",) + tuple(n for n, _ in PEER_STAGES)

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._run_id = 0
        self._state = "idle"
        self._reset_run()

    def _reset_run(self) -> None:
        self._stage_idx = 0
        self._frac = 0.0
        self._group = None
        self._peer_index = 0
        self._peer_total = 1
        self._percent = 0
        self._error = None
        self._history: list[str] = []
        self._t0 = time.monotonic()
        self._elapsed = 0.0
        self._updated_at = time.time()

    def _touch(self) -> None:
        self._updated_at = time.time()

    def _recompute(self) -> None:
        if self._stage_idx == 0:
            peer_frac = 0.0
        else:
            before = sum(w for _, w in self.PEER_STAGES[: self._stage_idx - 1])
            weight = self.PEER_STAGES[self._stage_idx - 1][1]
            peer_frac = (before + weight * self._frac) / 90.0
        pct = self.DISCOVER_WEIGHT + 90.0 * (self._peer_index + peer_frac) / self._peer_total
        if self._stage_idx == 0 and self._peer_index == 0:
            pct = 0.0
        self._percent = max(self._percent, min(99, int(pct)))

    def begin(self) -> bool:
        """開始新的一輪；已有進行中則回傳 False。"""
        with self._lock:
            if self._state == "running":
                return False
            self._run_id += 1
            self._state = "running"
            self._reset_run()
            self._history = ["discover"]
            return True

    def is_running(self) -> bool:
        with self._lock:
            return self._state == "running"

    def set_group(self, name: str) -> None:
        with self._lock:
            if self._state == "running":
                self._group = str(name)
                self._touch()

    def begin_peer(self, index: int, total: int) -> None:
        with self._lock:
            if self._state != "running":
                return
            self._peer_total = max(1, _as_int(total))
            self._peer_index = min(_as_int(index), self._peer_total - 1)
            self._stage_idx = 0
            self._frac = 0.0
            self._recompute()
            self._touch()

    def enter(self, stage: str, done: Any = None, total: Any = None) -> None:
        with self._lock:
            if self._state != "running" or stage not in self._ORDER:
                return
            idx = self._ORDER.index(stage)
            frac = 0.0
            tot = _as_int(total)
            if tot > 0:
                frac = min(1.0, _as_int(done) / tot)
            if idx < self._stage_idx or (idx == self._stage_idx and frac < self._frac):
                return
            if idx > self._stage_idx:
                self._stage_idx = idx
                if not self._history or self._history[-1] != stage:
                    self._history.append(stage)
                self._frac = frac
            else:
                self._frac = frac
            self._recompute()
            self._touch()

    @staticmethod
    def _safe_error(error: Any) -> str:
        """只保留固定格式的錯誤代碼（冒號後面的參數可能含呼叫者輸入或網路識別，一律丟棄）。"""
        code = str(error).split(":", 1)[0] if error else ""
        return code if re.fullmatch(r"[a-z][a-z0-9_]{0,39}", code) else "sync_failed"

    def finish(self, ok: bool, error: Optional[str] = None, partial: Optional[str] = None) -> None:
        """ok 且 partial 為 None → done(100%)；ok 但有 partial（部分對端或檔案未完成）→ partial（不到 100%）。"""
        with self._lock:
            if self._state != "running":
                return
            self._elapsed = time.monotonic() - self._t0
            if not ok:
                self._state = "failed"
                self._error = self._safe_error(error)
            elif partial:
                self._state = "partial"
                self._error = self._safe_error(partial)
                self._percent = min(self._percent, 99)
            else:
                self._state = "done"
                self._percent = 100
            self._touch()

    def history(self) -> list[str]:
        with self._lock:
            return list(self._history)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            stage = self._ORDER[self._stage_idx] if self._state != "idle" else None
            elapsed = (time.monotonic() - self._t0) if self._state == "running" else self._elapsed
            return {
                "state": self._state,
                "run_id": self._run_id,
                "group": self._group,
                "stage": stage,
                "stage_label": self.LABELS.get(stage or "", ""),
                "percent": self._percent,
                "peer_index": self._peer_index,
                "peer_total": self._peer_total,
                "elapsed_s": round(elapsed, 1),
                "error": self._error,
                "bar": _progress_bar(self._percent, 100),
                "updated_at": self._updated_at,
            }


def _report_partial(report: Mapping[str, Any]) -> Optional[str]:
    """頂層 ok 但仍有對端失敗、或檔案失敗／延後／未確認時，回傳固定代碼；否則 None。"""
    failed_peers = report.get("failed_peers")
    if isinstance(failed_peers, list) and failed_peers:
        return "peer_partial_failure"
    peers = report.get("synced_peers")
    for item in peers if isinstance(peers, list) else []:
        st = item.get("stats") if isinstance(item, dict) and isinstance(item.get("stats"), dict) else {}
        if any(_as_int(st.get(k)) for k in ("source_unreadable", "outgoing_portable_failed", "incoming_portable_failed",
                                            "outgoing_portable_unverified", "outgoing_portable_deferred")):
            return "files_incomplete"
    groups = report.get("groups")
    for g in groups if isinstance(groups, list) else []:
        if isinstance(g, Mapping) and (not g.get("ok") or _report_partial(g)):
            return "group_partial_failure"
    return None


class SyncJobRunner:
    """memory_sync 的前景／背景執行器：同一時間只允許一個同步，並維護即時進度。"""

    def __init__(self, p2p: Any) -> None:
        self._p2p = p2p
        self._thread: Optional[threading.Thread] = None
        self._last: Optional[dict[str, Any]] = None
        self._guard = threading.Lock()

    def run(self, kw: Mapping[str, Any], *, background: bool) -> dict[str, Any]:
        kw = dict(kw)
        if kw.get("dry_run"):
            try:
                return self._p2p.sync_now(**kw)  # 預覽不探測、不追蹤進度
            except Exception as exc:
                if getattr(exc, "code", None) not in ("vector_clock_corrupt", "manifest_unstable"):
                    raise
                self._p2p.last_error = exc.code
                return {"ok": False, "via": "memory_mcp_proxy", "error": exc.code}
        progress = self._p2p.progress
        with self._guard:
            if not progress.begin():
                snap = progress.snapshot()
                if background:
                    return {"ok": True, "started": False, "reason": "already_running", "status": snap}
                return {"ok": False, "error": "sync_already_running", "status": snap,
                        "hint": tr("已有同步進行中，請改用 memory_sync_status 查看進度。", "A sync is already running; use memory_sync_status to check progress.")}
            if background:
                t = threading.Thread(target=self._execute, args=(kw,), name="memory-sync-bg", daemon=True)
                self._thread = t
                try:
                    t.start()
                except Exception:
                    progress.finish(False, "thread_start_failed")
                    return {"ok": False, "error": "thread_start_failed", "status": progress.snapshot()}
                return {"ok": True, "started": True, "status": progress.snapshot(),
                        "hint": tr("同步已在背景開始，請用 memory_sync_status 或 scripts/sync_watch.py 查看進度。", "Sync started in the background; use memory_sync_status or scripts/sync_watch.py to check progress.")}
        return self._execute(kw)

    def _execute(self, kw: Mapping[str, Any]) -> dict[str, Any]:
        progress = self._p2p.progress
        run_id = progress.snapshot()["run_id"]
        ok, error, partial = False, "sync_crashed", None
        report: dict[str, Any] = {"ok": False, "error": "sync_crashed", "via": "memory_mcp_proxy"}
        text = tr("同步發生內部錯誤（sync_crashed）", "Internal sync error (sync_crashed)")
        try:
            try:
                report = self._p2p.sync_now(**kw)
                ok = bool(report.get("ok"))
                error = report.get("error")
                partial = _report_partial(report) if ok else None
            except Exception as exc:
                error = getattr(exc, "code", None)
                if error not in ("vector_clock_corrupt", "manifest_unstable"):
                    error = "sync_crashed"
                if error in ("vector_clock_corrupt", "manifest_unstable"):
                    self._p2p.last_error = error
                report = {"ok": False, "error": error, "via": "memory_mcp_proxy"}
                ok, partial = False, None
            try:
                text = render_sync_progress(report)
            except Exception:
                text = tr("（進度摘要產生失敗，請改看 JSON 結果）", "(Failed to build the progress summary; see the JSON result)")
            # 先寫入本回合結果、最後才 finish：finish 之前不會有新回合，舊回合不可能覆寫新回合的結果。
            self._last = {"run_id": run_id, "ok": ok, "error": error, "progress_text": text}
        finally:
            # 無論上面發生什麼例外都必須釋放「進行中」，否則之後所有同步都會被擋住。
            progress.finish(ok, error, partial)
        return {**report, "progress": text}

    def join(self, timeout: float = 5.0) -> None:
        t = self._thread
        if t is not None:
            t.join(timeout)

    def status(self) -> dict[str, Any]:
        return {"progress": self._p2p.progress.snapshot(), "last_report": self._last}


class OutboxStore:
    """Durable SQLite outbox for Layer 2 Hindsight sync retries."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS outbox (
                    event_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_retry_at REAL NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    operation_id TEXT,
                    last_error TEXT
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_outbox_status_retry ON outbox(status, next_retry_at);"
            )
            conn.commit()

    def enqueue(
        self,
        *,
        event_id: str,
        project_id: str,
        session_id: str,
        content: str,
        tags: list[str],
    ) -> bool:
        """Idempotently enqueue an event keyed by event_id. Returns True if newly inserted."""
        now_iso = _utc_now()
        now_ts = time.time()
        tags_json = json.dumps(tags, ensure_ascii=False)
        with self._lock, closing(self._connect()) as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO outbox (
                    event_id, project_id, session_id, content, tags_json,
                    status, attempts, next_retry_at, created_at, updated_at,
                    operation_id, last_error
                ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?, NULL, NULL);
                """,
                (event_id, project_id, session_id, content, tags_json, now_ts, now_iso, now_iso),
            )
            conn.commit()
            return cur.rowcount > 0

    def fetch_due(self, now_ts: Optional[float] = None, limit: int = 20) -> list[dict[str, Any]]:
        ts = time.time() if now_ts is None else now_ts
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT * FROM outbox
                WHERE status = 'pending' AND next_retry_at <= ?
                ORDER BY created_at ASC
                LIMIT ?;
                """,
                (ts, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def next_due_timestamp(self) -> Optional[float]:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT MIN(next_retry_at) AS next_ts FROM outbox WHERE status = 'pending';"
            ).fetchone()
            if row and row["next_ts"] is not None:
                return float(row["next_ts"])
            return None

    def mark_synced(self, event_id: str, operation_id: Optional[str] = None) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                UPDATE outbox
                SET status = 'synced', operation_id = ?, last_error = NULL, updated_at = ?
                WHERE event_id = ?;
                """,
                (operation_id, _utc_now(), event_id),
            )
            conn.commit()

    def get_status(self, event_id: str) -> Optional[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT status, operation_id, attempts, last_error FROM outbox WHERE event_id = ?;",
                (event_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "status": str(row["status"]),
                "operation_id": row["operation_id"],
                "attempts": int(row["attempts"] or 0),
                "last_error": row["last_error"],
            }

    def mark_retry(
        self,
        event_id: str,
        *,
        attempts: int,
        next_retry_at: float,
        error: str,
        permanent_fail: bool = False,
    ) -> None:
        status = "failed" if permanent_fail else "pending"
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                UPDATE outbox
                SET status = ?, attempts = ?, next_retry_at = ?, last_error = ?, updated_at = ?
                WHERE event_id = ?;
                """,
                (status, attempts, next_retry_at, error[:240], _utc_now(), event_id),
            )
            conn.commit()

    def counts(self) -> dict[str, int]:
        result = {"pending": 0, "synced": 0, "failed": 0}
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM outbox GROUP BY status;"
            ).fetchall()
            for r in rows:
                st = str(r["status"])
                if st in result:
                    result[st] = int(r["cnt"])
        return result


class JSONRPCError(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "memory_forget",
        "description": "Forget one event in a specified project via a synchronized tombstone; does not delete remote Hindsight data.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "event_id": {"type": "string"},
                "project_id": {"type": "string"},
                "actor": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["event_id", "project_id", "actor", "reason"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memory_retain",
        "description": (
            "Retain memory into local Layer 1 Machine Core SQLite (always) and "
            "asynchronously enqueue for Layer 2 Hindsight sync when permitted by privacy policy."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Memory content to store."},
                "project_id": {"type": "string", "description": "Optional project namespace."},
                "session_id": {"type": "string", "description": "Optional session identifier."},
                "trigger": {"type": "string", "description": "Optional trigger label."},
                "tags": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional tags list.",
                },
                "local_only": {
                    "type": "boolean",
                    "description": "If true, keep strictly local and skip Hindsight outbox.",
                },
                "source_path": {
                    "type": "string",
                    "description": "Optional source file path checked against global and project .agentignore before retain.",
                },
                "project_root": {
                    "type": "string",
                    "description": "Optional project root directory used to resolve project .agentignore rules and relative evidence paths.",
                },
                "kind": {
                    "type": "string",
                    "enum": ["fact", "decision", "failure", "rule", "note"],
                    "description": "Note type. Prefer failure lessons and verified rules; non-note kinds are capped at 2048 characters.",
                },
                "evidence": {
                    "type": "array",
                    "description": "Evidence checked mechanically: {type:'file', path, quote?, sha256?} or {type:'event', event_id}. Without evidence the note stays unverified and is never injected into the project index.",
                    "items": {"type": "object"},
                },
                "owner": {"type": "string", "description": "Agent that owns this note."},
                "volatility": {"type": "string", "enum": ["stable", "volatile"], "description": "volatile notes are re-checked first."},
            },
            "required": ["content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memory_recall",
        "description": "Recall memories from local Layer 1 SQLite and optionally read-only Hindsight.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query."},
                "project_id": {"type": "string", "description": "Optional project filter."},
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Max local results.",
                },
                "include_remote": {
                    "type": "boolean",
                    "description": "If true, also query Hindsight read-only recall with graceful degradation.",
                },
                "include_archived": {
                    "type": "boolean",
                    "description": "Include archived notes (unverified, untouched for 30 days).",
                },
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memory_reflect",
        "description": "Read-only Hindsight reflect query with graceful fallback when offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Reflection question/query."},
                "project_id": {"type": "string", "description": "Optional project filter."},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memory_status",
        "description": "Return local memory counts, outbox counts, P2P listener status, and Hindsight config availability.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "memory_sync",
        "description": (
            "Trigger immediate single-sided P2P incremental sync (memory.db, skills, rules) "
            "with online peers in the same key group without requiring the peer to run sync manually."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "key_group": {
                    "type": "string",
                    "description": "Optional ~/.agents/conf/<group>.key name to sync.",
                },
                "peer": {
                    "type": "string",
                    "description": "Optional target peer IP, IP:port, or 8-hex fingerprint.",
                },
                "dry_run": {
                    "type": "boolean",
                    "description": "If true, report group inventory and trusted devices without syncing.",
                },
                "timeout": {
                    "type": "number",
                    "minimum": 0.2,
                    "maximum": 30.0,
                    "description": "Discovery timeout in seconds (default 3.0).",
                },
                "full_rescan": {
                    "type": "boolean",
                    "description": "Discard this device’s manifest cache before syncing; run separately on the peer to rescan it.",
                },
                "background": {
                    "type": "boolean",
                    "description": "If true, start the sync in the background and return at once; poll memory_sync_status for the live progress bar.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "memory_sync_status",
        "description": "Read the live progress (state, stage, percent, ASCII bar) of the current or most recent memory_sync.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "project_scaffold",
        "description": (
            "Initialize missing Harness foundation files (init.sh, init.py, feature_list.json, progress.md) "
            "in a project directory without overwriting existing files. With herdr=true also creates docs/handoff.md and adds it (only that file) to .gitignore."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_root": {
                    "type": "string",
                    "description": "Existing non-symlink project directory path.",
                },
                "dry_run": {
                    "type": "boolean",
                    "description": "If true, report missing vs existing files without writing.",
                },
                "herdr": {
                    "type": "boolean",
                    "description": "Set true only when the caller runs inside a Herdr pane (HC_TERMINAL_ID set, or HERDR_ENV=1); enables docs/handoff.md and .gitignore handling.",
                },
            },
            "required": ["project_root"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memory_verify",
        "description": "Set a note's status (verified/wrong/stale/unverified) after checking it against original records. verified with evidence is re-checked mechanically first. Written as a synced journal event.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "event_id": {"type": "string"},
                "status": {"type": "string", "enum": ["verified", "wrong", "stale", "unverified"]},
                "evidence": {"type": "array", "items": {"type": "object"}},
                "reason": {"type": "string"},
                "actor": {"type": "string"},
                "project_root": {"type": "string", "description": "Base directory for relative evidence paths."},
            },
            "required": ["event_id", "status"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memory_consolidate",
        "description": "Read-only review list for 'dreaming': unverified, stale, or failing-recheck notes with their evidence, volatile and frequently used first. Writes nothing.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                "recheck": {"type": "boolean"},
                "project_root": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "project_health",
        "description": "Inspect project scaffold files and .agentignore rule availability without modifying disk.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_root": {
                    "type": "string",
                    "description": "Project directory path to inspect.",
                },
                "project_id": {
                    "type": "string",
                    "description": "Memory project namespace for memory_index (defaults to the directory name).",
                },
                "herdr": {
                    "type": "boolean",
                    "description": "Set true only when the caller runs inside a Herdr pane (HC_TERMINAL_ID set, or HERDR_ENV=1); also requires docs/handoff.md.",
                },
            },
            "required": ["project_root"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agentignore_check",
        "description": (
            "Check paths against global ~/.agents/agentignore and optional project .agentignore rules "
            "(including '!' whitelist overrides)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of file or directory paths to evaluate.",
                },
                "project_root": {
                    "type": "string",
                    "description": "Optional project root directory containing a local .agentignore file.",
                },
            },
            "required": ["paths"],
            "additionalProperties": False,
        },
    },
]


class AgentIgnoreMatcher:
    """Evaluate global ~/.agents/agentignore and project .agentignore patterns with '!' whitelist support."""

    def __init__(self, agents_home: Path, project_root: Optional[Path] = None) -> None:
        self.rules: list[tuple[bool, str, str]] = []
        self.global_rule_count = 0
        self.project_rule_count = 0

        global_file = agents_home / "agentignore"
        if global_file.is_file() and not global_file.is_symlink():
            g_rules = self._parse_file(global_file)
            self.global_rule_count = len(g_rules)
            self.rules.extend(g_rules)

        if project_root is not None:
            proj_file = project_root / ".agentignore"
            if proj_file.is_file() and not proj_file.is_symlink():
                p_rules = self._parse_file(proj_file)
                self.project_rule_count = len(p_rules)
                self.rules.extend(p_rules)

    @staticmethod
    def _parse_file(file_path: Path) -> list[tuple[bool, str, str]]:
        parsed: list[tuple[bool, str, str]] = []
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return parsed
        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            negated = stripped.startswith("!")
            pat = stripped[1:].strip() if negated else stripped
            pat = pat.replace("\\", "/")
            if pat:
                parsed.append((negated, pat, stripped))
        return parsed

    @staticmethod
    def _match_pattern(norm_path: str, pattern: str) -> bool:
        import fnmatch

        clean_path = norm_path.strip("/")
        if not clean_path:
            return False
        pat = pattern.lstrip("/")
        dir_only = pat.endswith("/")
        pat_core = pat.rstrip("/")
        if not pat_core:
            return False

        parts = [p for p in clean_path.split("/") if p]
        base = parts[-1] if parts else clean_path

        variants = {pat_core}
        if pat_core.startswith("**/"):
            variants.add(pat_core[3:])
        if "/**/" in pat_core:
            variants.add(pat_core.replace("/**/", "/"))

        for var in variants:
            if fnmatch.fnmatchcase(clean_path, var) or fnmatch.fnmatchcase(clean_path, f"{var}/**"):
                return True
            if "/" not in var:
                if fnmatch.fnmatchcase(base, var):
                    return True
                if any(fnmatch.fnmatchcase(seg, var) for seg in parts[:-1]):
                    return True
            if dir_only and any(fnmatch.fnmatchcase(seg, var) for seg in parts):
                return True
        return False

    def check_path(self, raw_path: str) -> tuple[bool, Optional[str]]:
        norm_path = raw_path.replace("\\", "/").strip()
        if not norm_path:
            return False, None
        ignored = False
        matched_rule: Optional[str] = None
        for negated, pattern, raw_rule in self.rules:
            if self._match_pattern(norm_path, pattern):
                ignored = not negated
                matched_rule = raw_rule
        return ignored, matched_rule


def _load_mesh_support(agents_home: Path) -> Optional[dict[str, Any]]:
    """Load mesh/discovery, mesh/key_conf, mesh/daemon, and security/pairing helpers."""
    mesh_root: Optional[Path] = None
    for candidate in _candidate_code_roots(agents_home):
        if (
            (candidate / "mesh" / "daemon.py").is_file()
            and (candidate / "mesh" / "discovery.py").is_file()
            and (candidate / "mesh" / "key_conf.py").is_file()
            and (candidate / "security" / "pairing.py").is_file()
        ):
            mesh_root = candidate
            break
    if mesh_root is None:
        return None

    parent_str = str(mesh_root)
    if parent_str not in sys.path:
        sys.path.insert(0, parent_str)

    try:
        from mesh.daemon import MeshDaemon, send_framed_msg, recv_framed_msg, _perf_call, _perf_start, _perf_end, invalidate_manifest_cache  # type: ignore
        from mesh.discovery import (  # type: ignore
            MIN_PROTO_VERSION,
            PROTO_VERSION,
            create_discovery_packet,
            verify_discovery_packet,
            verify_packet_for_tokens,
        )
        from mesh.key_conf import load_key_groups  # type: ignore
        from security.pairing import DevicePairingManager  # type: ignore
    except Exception:
        return None

    return {
        "MeshDaemon": MeshDaemon,
        "invalidate_manifest_cache": invalidate_manifest_cache,
        "_perf_call": _perf_call, "_perf_start": _perf_start, "_perf_end": _perf_end,
        "send_framed_msg": send_framed_msg,
        "recv_framed_msg": recv_framed_msg,
        "create_discovery_packet": create_discovery_packet,
        "verify_discovery_packet": verify_discovery_packet,
        "verify_packet_for_tokens": verify_packet_for_tokens,
        "PROTO_VERSION": PROTO_VERSION,
        "MIN_PROTO_VERSION": MIN_PROTO_VERSION,
        "load_key_groups": load_key_groups,
        "DevicePairingManager": DevicePairingManager,
    }


class BackgroundP2PSyncManager:
    """Passive multi-key LAN P2P listener + single-sided immediate sync engine."""

    def __init__(
        self,
        agents_home: Path,
        *,
        layer1_lock: threading.Lock,
        discovery_port: int = DEFAULT_P2P_DISCOVERY_PORT,
        sync_port: int = DEFAULT_P2P_SYNC_PORT,
        auto_interval: float = DEFAULT_P2P_AUTO_INTERVAL,
    ) -> None:
        self.agents_home = agents_home
        self.security_root = agents_home / "security"
        self.memory_root = agents_home / "memory"
        self.skills_root = agents_home / "skills"
        self.conf_dir = agents_home / "conf"
        self._layer1_lock = layer1_lock
        self._sync_lock = threading.Lock()
        self.progress = SyncProgress()
        self.discovery_port = int(discovery_port)
        self.sync_port = int(sync_port)
        self.auto_interval = float(auto_interval)
        # 心跳同步狀態
        self._wake = threading.Event()
        self._dirty_at = 0.0
        self._last_memory_op = 0.0
        self._local_state_cache: tuple[str, float] = ("", 0.0)
        self._synced_states: dict[str, tuple[str, str]] = {}  # key -> (對端狀態, 本機狀態) 於上次成功同步時
        self._peer_states: dict[str, str] = {}  # key -> 最近一次心跳看到的對端狀態
        self._outdated_peers: dict[str, float] = {}
        self._outdated_lock = threading.Lock()
        self._peers_seen_at = 0.0
        self._change_gen = 0  # 本機變更世代：同步期間又有新寫入時不清除待推送旗標

        self._mesh = _load_mesh_support(agents_home)
        self._stop_event = threading.Event()
        self._udp_sock: Optional[socket.socket] = None
        self._tcp_sock: Optional[socket.socket] = None
        self._threads: list[threading.Thread] = []
        self._listening = False
        self._seen_nonces: set[str] = set()
        self._last_sync_times: dict[str, float] = {}
        self.last_sync_at: Optional[str] = None
        self.last_error: Optional[str] = None
        self.source_unreadable: dict[str, Any] = {"count": 0, "files": [], "truncated": False, "last_scan_at": None}

    def _update_source_status(self, stats: Mapping[str, Any]) -> None:
        """只以已完成的掃描取代狀態，避免連線失敗誤清舊結果。"""
        scanned_at = stats.get("source_scan_at")
        if scanned_at is None:
            return
        self.source_unreadable = {"count": stats.get("source_unreadable", 0),
                                  "files": list(stats.get("source_unreadable_files", [])),
                                  "truncated": bool(stats.get("source_unreadable_truncated", False)),
                                  "last_scan_at": scanned_at}

    @property
    def is_listening(self) -> bool:
        return self._listening and not self._stop_event.is_set()

    def _load_group_specs(self, only_group: Optional[str] = None) -> tuple[list[dict[str, Any]], Optional[str]]:
        if self._mesh is None:
            return [], "mesh_modules_unavailable"
        groups = self._mesh["load_key_groups"](self.conf_dir, only_group=only_group)
        if only_group and not groups:
            return [], f"key_group_not_found:{only_group}"
        if not groups:
            return [{
                "name": "legacy_default",
                "cluster_token": None,
                "key_id": None,
                "hosts": (),
                "auto_approve_same_key": False,
            }], None
        return [
            {
                "name": g.name,
                "cluster_token": g.cluster_token,
                "key_id": g.key_id,
                "hosts": tuple(g.hosts),
                # 同金鑰只代表能驗證封包，不代表使用者已核准配對。
                "auto_approve_same_key": False,
            }
            for g in groups
        ], None

    def groups_count(self) -> int:
        specs, err = self._load_group_specs()
        return 0 if err else len(specs)

    def _make_daemon(self, spec: Mapping[str, Any], *, discovery_port: Optional[int] = None) -> Any:
        assert self._mesh is not None
        MeshDaemon = self._mesh["MeshDaemon"]
        kwargs: dict[str, Any] = {
            "security_root": self.security_root,
            "memory_root": self.memory_root,
            "skills_root": self.skills_root,
            "agents_root": self.agents_home,
            "key_id": spec.get("key_id"),
            "auto_approve_same_key": bool(spec.get("auto_approve_same_key", False)),
            "discovery_port": discovery_port if discovery_port is not None else self.discovery_port,
            "sync_port": self.sync_port,
        }
        if spec.get("cluster_token") is not None:
            kwargs["cluster_token"] = spec["cluster_token"]
        daemon = MeshDaemon(**kwargs)
        daemon.local_state = self.compute_local_state()
        return daemon

    def start(self) -> None:
        if self._mesh is None or self._listening:
            return
        self._stop_event.clear()

        udp_ok = False
        tcp_ok = False
        try:
            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp_sock.bind(("0.0.0.0", self.discovery_port))
            udp_sock.settimeout(0.8)
            self._udp_sock = udp_sock
            udp_ok = True
        except OSError as exc:
            self.last_error = f"udp_bind:{type(exc).__name__}"

        try:
            tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp_sock.bind(("0.0.0.0", self.sync_port))
            tcp_sock.listen(8)
            tcp_sock.settimeout(0.8)
            self._tcp_sock = tcp_sock
            tcp_ok = True
        except OSError as exc:
            self.last_error = f"tcp_bind:{type(exc).__name__}"

        if not tcp_ok:
            if self._udp_sock is not None:
                try:
                    self._udp_sock.close()
                except OSError:
                    pass
                self._udp_sock = None
            return

        self._listening = True
        if udp_ok:
            t_udp = threading.Thread(
                target=self._udp_listener_loop,
                name="memory-mcp-p2p-udp",
                daemon=True,
            )
            t_udp.start()
            self._threads.append(t_udp)

        t_tcp = threading.Thread(
            target=self._tcp_listener_loop,
            name="memory-mcp-p2p-tcp",
            daemon=True,
        )
        t_tcp.start()
        self._threads.append(t_tcp)

        if self.auto_interval > 0:
            t_auto = threading.Thread(
                target=self._auto_sync_loop,
                name="memory-mcp-p2p-auto",
                daemon=True,
            )
            t_auto.start()
            self._threads.append(t_auto)

    def stop(self) -> None:
        self._stop_event.set()
        self._listening = False
        for sock in (self._udp_sock, self._tcp_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        self._udp_sock = None
        self._tcp_sock = None
        for t in self._threads:
            if t.is_alive():
                t.join(timeout=1.5)
        self._threads.clear()

    def _udp_listener_loop(self) -> None:
        assert self._mesh is not None
        create_pkt = self._mesh["create_discovery_packet"]
        verify_pkt = self._mesh["verify_discovery_packet"]
        verify_multi = self._mesh["verify_packet_for_tokens"]
        PairingMgr = self._mesh["DevicePairingManager"]

        while not self._stop_event.is_set() and self._udp_sock is not None:
            try:
                data, addr = self._udp_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                if len(self._seen_nonces) > 4096:
                    self._seen_nonces.clear()
                specs, err = self._load_group_specs()
                if err or not specs:
                    continue

                matched_spec: Optional[dict[str, Any]] = None
                verified_pkt: Optional[dict[str, Any]] = None
                tokens_by_key = {
                    str(s["key_id"]): s["cluster_token"]
                    for s in specs
                    if s.get("key_id") and s.get("cluster_token") is not None
                }
                if tokens_by_key:
                    ok, matched_kid, pkt, verr = verify_multi(
                        data, tokens_by_key, seen_nonces=self._seen_nonces
                    )
                    if not ok and verr == "outdated_protocol":
                        self._mark_outdated(addr[0])
                    if ok and pkt and matched_kid:
                        verified_pkt = pkt
                        matched_spec = next(
                            (s for s in specs if s.get("key_id") == matched_kid), None
                        )
                else:
                    legacy_spec = specs[0]
                    daemon_tmp = self._make_daemon(legacy_spec)
                    ok, pkt, verr = verify_pkt(
                        data,
                        daemon_tmp.cluster_token,
                        seen_nonces=self._seen_nonces,
                        expected_key_id=None,
                    )
                    if not ok and verr == "outdated_protocol":
                        self._mark_outdated(addr[0])
                    if ok and pkt:
                        verified_pkt = pkt
                        matched_spec = legacy_spec

                if not matched_spec or not verified_pkt:
                    continue

                with redirect_stdout(io.StringIO()):
                    pm = PairingMgr(security_root=self.security_root)
                    local_fp = pm.local_fingerprint.upper()
                    peer_fp = str(verified_pkt.get("device_id") or "").upper()
                    if not peer_fp or peer_fp == local_fp:
                        continue
                    pkt_type = str(verified_pkt.get("type") or "hello")
                    peer_ip = addr[0]
                    # 有金鑰即群組成員：封包已以該群組金鑰通過 HMAC 驗證
                    if hasattr(pm, "auto_trust_key_holder") and matched_spec.get("key_id"):
                        # 只對明確設定的群組金鑰自動信任；舊版預設金鑰（legacy_default）維持人工核准
                        pm.auto_trust_key_holder(peer_fp, peer_ip, group=str(matched_spec.get("key_id")))
                    if pm.is_trusted(peer_fp):
                        pm.update_device_ip(peer_fp, peer_ip)
                    self._note_peer_state(f"{matched_spec.get('key_id') or 'default'}:{peer_fp}", str(verified_pkt.get("state") or ""))

                    if pkt_type in ("hello", "probe") and self._udp_sock is not None:
                        tok = matched_spec.get("cluster_token")
                        if tok is None:
                            tok = self._make_daemon(matched_spec).cluster_token
                        reply_pkt = create_pkt(
                            device_id=local_fp,
                            token=tok,
                            sync_port=self.sync_port,
                            pkt_type="probe_reply",
                            key_id=matched_spec.get("key_id"),
                            state=self._local_state_cache[0],  # 只用快取，避免在 UDP 執行緒走訪檔案
                        )
                        self._udp_sock.sendto(reply_pkt, addr)
            except Exception:
                continue

    def _tcp_listener_loop(self) -> None:
        while not self._stop_event.is_set() and self._tcp_sock is not None:
            try:
                conn, addr = self._tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=self._handle_incoming_sync,
                args=(conn, addr),
                daemon=True,
            )
            t.start()

    def _handle_incoming_sync(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        assert self._mesh is not None
        recv_framed_msg = self._mesh["recv_framed_msg"]
        send_framed_msg = self._mesh["send_framed_msg"]

        _perf_call, _perf_start, _perf_end = (self._mesh[k] for k in ("_perf_call", "_perf_start", "_perf_end"))
        _perf_total = _perf_start()
        try:
            raw = _perf_call(self.agents_home, "server", "recv_query", recv_framed_msg, conn, timeout=10.0)
            if not raw:
                return
            specs, err = self._load_group_specs()
            if err or not specs:
                return

            with self._sync_lock, self._layer1_lock, redirect_stdout(io.StringIO()):
                daemon = None
                sender_fp = ""
                query: Optional[dict[str, Any]] = None
                for spec in specs:
                    cand = self._make_daemon(spec)
                    try:
                        cand._auto_trust_sender_if_same_key(raw, addr[0])
                        fp, dec = _perf_call(self.agents_home, "server", "decrypt_query", cand.transport.decrypt_payload, raw)
                        if dec.get("type") != "watermark_query":
                            continue
                        if cand.key_id and dec.get("key_id") != cand.key_id:
                            continue
                        daemon = cand
                        sender_fp = fp
                        query = dec
                        break
                    except Exception:
                        continue

                if daemon is None or query is None:
                    return
                # FIX-170A：TCP 同步版本檢查；缺少或低於 MIN_PROTO_VERSION 一律中止並列入 outdated
                min_proto = int(self._mesh.get("MIN_PROTO_VERSION", 5))
                proto_ver = int(self._mesh.get("PROTO_VERSION", 5))
                q_proto = query.get("proto")
                if not isinstance(q_proto, int) or isinstance(q_proto, bool) or q_proto < min_proto:
                    self._mark_outdated(addr[0])
                    return
                # FIX-170A：已壓縮集合讀取失敗即封閉，中止本輪不送也不收
                try:
                    local_compacted = daemon.compacted.load()
                except Exception as exc:
                    print(f"❌ [P2P] 已壓縮集合讀取失敗，中止同步: {exc}", file=sys.stderr)
                    return
                if daemon._refresh_sync_exclude_and_tombstones() is False:
                    return

                _perf_call(self.agents_home, "server", "export_observations", daemon.ensure_observations_exported)
                peer_checkpoints = query.get("checkpoints", {})
                peer_event_ids_map = query.get("journal_event_ids") or {}
                peer_compacted = set(query.get("compacted_event_hashes") or [])
                peer_skills = query.get("skills_manifest", {})
                peer_portable = query.get("portable_manifest")

                _deltas_start = _perf_start()
                deltas_for_peer = []
                for j_file in daemon.journal_mgr.list_all_journals():
                    peer_line = peer_checkpoints.get(j_file.name, 0)
                    peer_ids = (
                        set(peer_event_ids_map[j_file.name])
                        if j_file.name in peer_event_ids_map
                        else None
                    )
                    new_lines = daemon._read_journal_lines_for_peer(j_file.name, peer_line, peer_ids, peer_compacted)
                    if new_lines:
                        deltas_for_peer.append({"journal": j_file.name, "lines": new_lines})

                _perf_end(self.agents_home, "server", "compute_deltas", _deltas_start)
                my_skills = _perf_call(self.agents_home, "server", "own_mf_skills", daemon._get_local_skills_manifest, )
                server_skills_packages = {}
                skills_needed_from_peer = []
                for s_name, s_hash in my_skills.items():
                    if peer_skills.get(s_name) != s_hash and peer_portable is None:
                        pkg = daemon._package_skill(s_name)
                        if pkg:
                            server_skills_packages[s_name] = pkg
                for s_name in peer_skills:
                    if (
                        s_name not in my_skills
                        and s_name not in daemon.EXCLUDED_SKILLS
                        and peer_portable is None
                    ):
                        skills_needed_from_peer.append(s_name)

                my_portable = _perf_call(self.agents_home, "server", "own_mf_portable", daemon._get_local_portable_manifest, include_skills=True)
                self._update_source_status(daemon.last_sync_stats)
                _perf_call(self.agents_home, "server", "seed_bases", daemon._seed_identical_bases, my_portable, peer_portable)
                _select_start = _perf_start()
                to_send_portable = daemon._select_server_portable_paths(my_portable, peer_portable)
                server_portable_pkg = daemon._package_portable_files(to_send_portable)
                self._update_source_status(daemon.last_sync_stats)
                _perf_end(self.agents_home, "server", "select_package_portable", _select_start)

                my_status = _perf_call(self.agents_home, "server", "own_mf_checkpoints", daemon._get_local_journal_checkpoints, )
                my_event_ids = _perf_call(self.agents_home, "server", "own_mf_event_ids", daemon._get_all_journal_event_ids, )
                resp_payload: dict[str, Any] = {
                    "type": "sync_response",
                    "proto": proto_ver,
                    "key_id": daemon.key_id,
                    "deltas": deltas_for_peer,
                    "my_checkpoints": my_status,
                    "my_journal_event_ids": my_event_ids,
                    "compacted_event_hashes": sorted(local_compacted),
                    "skills_packages": server_skills_packages,
                    "skills_requested": skills_needed_from_peer,
                    "portable_manifest": my_portable,
                    "portable_packages": server_portable_pkg,
                }
                encrypted_response = _perf_call(self.agents_home, "server", "encrypt_response", daemon.transport.encrypt_payload, sender_fp, resp_payload)
                _perf_call(self.agents_home, "server", "send_response", send_framed_msg, conn, encrypted_response)

                portable_result = {"applied": 0, "skipped": 0, "failed_count": 0, "failed": []}
                raw_push = _perf_call(self.agents_home, "server", "wait_push", recv_framed_msg, conn, timeout=20.0)
                _apply_start = _perf_start()
                if raw_push:
                    _, push_payload = daemon.transport.decrypt_payload(raw_push)
                    if push_payload.get("type") == "delta_push":
                        incoming_deltas = push_payload.get("deltas", [])
                        total_incoming = 0
                        for d in incoming_deltas:
                            total_incoming += daemon._append_journal_lines(
                                d.get("journal"), d.get("lines", [])
                            )
                        if total_incoming > 0:
                            daemon.replay_engine.replay_all_journals()

                        incoming_skills = push_payload.get("skills_packages", {})
                        for s_name, s_b64 in incoming_skills.items():
                            daemon._unpack_skill(s_name, s_b64)

                        portable_result = daemon._unpack_portable_files_server(
                            push_payload.get("portable_packages"),
                            push_payload.get("updated_vcs"),
                            return_details=True, expected_manifest=my_portable,
                        )

                _perf_end(self.agents_home, "server", "apply_push", _apply_start)
                _perf_call(self.agents_home, "server", "send_ack", send_framed_msg, conn, daemon.transport.encrypt_payload(sender_fp, {"type": "ack", "portable_result": portable_result}))
                self.last_sync_at = _utc_now()
                self._last_sync_times[f"{daemon.key_id or 'default'}:{sender_fp}"] = time.time()
        except Exception as exc:
            if getattr(exc, "code", None) in ("vector_clock_corrupt", "manifest_unstable"):
                self.last_error = exc.code
        finally:
            _perf_end(self.agents_home, "server", "total", _perf_total)
            try:
                conn.close()
            except OSError:
                pass

    # ------------------------------------------------------------------ 心跳同步

    def note_memory_op(self) -> None:
        """記憶讀寫開始時呼叫：自動同步短暫讓路，避免干擾記憶工作。"""
        self._last_memory_op = time.time()

    def note_local_change(self) -> None:
        """本機記憶有新寫入：標記狀態已變並喚醒心跳迴圈（防抖後推送）。"""
        now = time.time()
        self._change_gen += 1
        self._dirty_at = now
        self._last_memory_op = now
        self._local_state_cache = ("", 0.0)
        self._wake.set()

    def compute_local_state(self, force: bool = False) -> str:
        """本機可同步資料的狀態摘要（16 位十六進位）：日誌與可攜檔案的大小與修改時間；快取 60 秒。"""
        cached, at = self._local_state_cache
        if cached and not force and time.time() - at < LOCAL_STATE_CACHE_TTL:
            return cached
        h = _hashlib.sha256()
        try:
            from mesh.daemon import _is_portable_rel_path  # type: ignore
        except Exception:  # noqa: BLE001
            _is_portable_rel_path = None  # type: ignore
        roots: list[tuple[Path, str]] = [(self.memory_root / "journals", "memory/journals")]
        for root, prefix in roots:
            if root.is_dir():
                for e in sorted(os.scandir(root), key=lambda x: x.name):
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    h.update(f"{prefix}/{e.name}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8", "surrogateescape"))
        if _is_portable_rel_path is not None and self.agents_home.is_dir():
            try:
                from mesh.daemon import _PORTABLE_PREFIX_DIRS, _PORTABLE_TOP_FILES, _PORTABLE_MEMORY_FILES  # type: ignore
            except Exception:  # noqa: BLE001
                _PORTABLE_PREFIX_DIRS, _PORTABLE_TOP_FILES, _PORTABLE_MEMORY_FILES = (), frozenset(), frozenset()
            # 只走訪實際同步的位置：頂層規範檔、記憶模組檔、可攜目錄與 skills
            singles = sorted(set(_PORTABLE_TOP_FILES) | set(_PORTABLE_MEMORY_FILES))
            for rel in singles:
                try:
                    st = os.stat(self.agents_home / rel, follow_symlinks=False)
                except OSError:
                    continue
                h.update(f"{rel}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8", "surrogateescape"))
            for top in sorted(set(_PORTABLE_PREFIX_DIRS) | {"skills"}):
                base = self.agents_home / top
                if not base.is_dir():
                    continue
                for dirpath, dirnames, filenames in os.walk(base):
                    dirnames.sort()
                    rel_dir = os.path.relpath(dirpath, self.agents_home).replace(os.sep, "/")
                    for f in sorted(filenames):
                        rel = f"{rel_dir}/{f}"
                        try:
                            if not _is_portable_rel_path(rel, include_skills=True):
                                continue
                            st = os.stat(os.path.join(dirpath, f), follow_symlinks=False)
                        except (OSError, ValueError):
                            continue
                        h.update(f"{rel}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8", "surrogateescape"))
        state = h.hexdigest()[:16]
        self._local_state_cache = (state, time.time())
        return state

    def _note_peer_state(self, key: str, state: str) -> None:
        if not state:
            return
        self._peers_seen_at = time.time()
        prev = self._peer_states.get(key)
        self._peer_states[key] = state
        synced = self._synced_states.get(key)
        if prev != state and (synced is None or synced[0] != state):
            self._wake.set()

    def _mark_outdated(self, ip: str, at: Optional[float] = None) -> None:
        with self._outdated_lock:
            t = time.time() if at is None else float(at)
            if t > self._outdated_peers.get(ip, 0.0):
                self._outdated_peers[ip] = t

    def outdated_peers(self) -> list[str]:
        """最近一小時偵測到、仍使用舊協定的設備 IP（封包未經驗證，僅供更新提示）。"""
        now = time.time()
        with self._outdated_lock:
            snap = list(self._outdated_peers.items())
        return sorted(ip for ip, t in snap if now - t < 3600)

    def _auto_sync_loop(self) -> None:
        """心跳迴圈：定期交換狀態摘要，有變更才同步；本機寫入防抖後推送；記憶操作進行中先讓路；
        長時間沒有在線設備時逐步放慢（最多 HEARTBEAT_MAX_INTERVAL 秒）。"""
        if self._stop_event.wait(timeout=min(15.0, max(1.0, self.auto_interval / 4.0))):
            return
        idle_rounds = 0
        while not self._stop_event.is_set():
            # 本機剛寫入：等待靜止 HEARTBEAT_WRITE_DEBOUNCE 秒後才推送
            while self._dirty_at and time.time() - self._dirty_at < HEARTBEAT_WRITE_DEBOUNCE:
                if self._stop_event.wait(timeout=1.0):
                    return
            # 記憶操作剛發生：讓路
            while time.time() - self._last_memory_op < HEARTBEAT_MEMORY_OP_GRACE:
                if self._stop_event.wait(timeout=1.0):
                    return
            gen = self._change_gen
            self._wake.clear()
            try:
                synced_any = self._run_auto_sync_pass()
            except Exception:
                synced_any = False
            if self._change_gen == gen:
                self._dirty_at = 0.0  # 同步期間沒有新寫入才清除待推送旗標
            recently_seen = time.time() - self._peers_seen_at < max(120.0, self.auto_interval * 4)
            idle_rounds = 0 if (recently_seen or synced_any) else min(idle_rounds + 1, 6)
            interval = min(HEARTBEAT_MAX_INTERVAL, self.auto_interval * (2 ** idle_rounds))
            if self._dirty_at:
                continue  # 同步期間又有新寫入：立即進入下一輪（仍會先防抖）
            if self._wake.wait(timeout=interval):
                continue
            if self._stop_event.is_set():
                break

    def _run_auto_sync_pass(self) -> bool:
        specs, err = self._load_group_specs()
        if err or not specs:
            return False
        synced_any = False
        for spec in specs:
            if self._stop_event.is_set():
                return synced_any
            with redirect_stdout(io.StringIO()):
                daemon = self._make_daemon(spec)
                local_fp = daemon.pairing_mgr.local_fingerprint.upper()
                hosts = list(spec.get("hosts") or ())
                discovered = daemon.discover_peers(timeout=1.0, direct_ips=hosts or None)
                _od = getattr(daemon, "outdated_peers", None)
                if isinstance(_od, dict):
                    for _ip, _t in list(_od.items()):
                        self._mark_outdated(_ip, _t)
                for fp, info in discovered.items():
                    fp_u = fp.upper()
                    cache_key = f"{spec.get('key_id') or 'default'}:{fp_u}"
                    peer_state = str(info.get("state") or "")
                    self._note_peer_state(cache_key, peer_state)
                    if local_fp <= fp_u:
                        continue  # 由指紋較大的一方發起（沿用原規則），避免雙向重複；另一方的變更由心跳狀態摘要喚醒對方發起
                    local_state = self.compute_local_state()
                    stale = time.time() - self._last_sync_times.get(cache_key, 0.0) > HEARTBEAT_FULL_RESYNC
                    if self._synced_states.get(cache_key) == (peer_state, local_state) and not stale:
                        continue  # 雙方狀態自上次同步後都沒變：不同步（每 30 分鐘仍強制同步一次作為安全網）
                    # 記憶操作優先：鎖被占用就留待下一次心跳
                    if not self._sync_lock.acquire(blocking=False):
                        continue
                    try:
                        if not self._layer1_lock.acquire(blocking=False):
                            continue
                        try:
                            sync_ok = daemon.sync_with_peer(info["ip"], int(info["sync_port"]), fp_u)
                            self._update_source_status(daemon.last_sync_stats)
                            if sync_ok:
                                daemon.pairing_mgr.update_device_ip(fp_u, info["ip"])
                                daemon.replay_engine.replay_all_journals()
                                self._last_sync_times[cache_key] = time.time()
                                self.last_sync_at = _utc_now()
                                st = daemon.last_sync_stats if isinstance(getattr(daemon, "last_sync_stats", None), dict) else {}
                                incomplete = any(_as_int(st.get(k)) for k in (
                                    "outgoing_portable_failed", "outgoing_portable_deferred", "outgoing_portable_unverified",
                                    "incoming_portable_failed", "source_unreadable"))
                                if incomplete:
                                    self._synced_states.pop(cache_key, None)  # 有未完成項目：下次心跳重試
                                else:
                                    # 記錄同步前的對端摘要；對端套用後摘要會再變一次，下次心跳多一輪後即穩定
                                    self._synced_states[cache_key] = (peer_state, self.compute_local_state(force=True))
                                synced_any = True
                            elif getattr(daemon, "last_sync_error", None) in ("vector_clock_corrupt", "manifest_unstable"):
                                self.last_error = daemon.last_sync_error
                        finally:
                            self._layer1_lock.release()
                    finally:
                        self._sync_lock.release()
        return synced_any

    def _sync_single_group(
        self,
        spec: Mapping[str, Any],
        *,
        dry_run: bool,
        timeout: float,
        peer: Optional[str],
        discovery_port_override: Optional[int],
        full_rescan: bool = False,
    ) -> dict[str, Any]:
        group_name = str(spec["name"])
        key_id = spec.get("key_id")
        hosts = tuple(spec.get("hosts") or ())

        with redirect_stdout(io.StringIO()):
            _perf_call = self._mesh["_perf_call"]
            daemon = _perf_call(self.agents_home, "client", "make_daemon", self._make_daemon, spec, discovery_port=discovery_port_override)
            trusted = daemon.pairing_mgr.load_trusted_devices()
            local_fp = daemon.pairing_mgr.local_fingerprint.upper()

            if dry_run:
                with self._sync_lock, self._layer1_lock:
                    if full_rescan:
                        self._mesh["invalidate_manifest_cache"](self.agents_home)
                    daemon._force_manifest_rescan = full_rescan
                    portable = daemon._get_local_portable_manifest()
                    self._update_source_status(daemon.last_sync_stats)
                    return {
                        "ok": True,
                        "via": "memory_mcp_proxy",
                        "group": group_name,
                        "key_id": key_id,
                        "mode": "dry-run",
                        "passive_listener_active": self.is_listening,
                        "local_fingerprint": local_fp,
                        "configured_hosts": list(hosts),
                        "trusted_devices": {
                            fp: {
                                "device_name": info.get("device_name"),
                                "ip": info.get("ip"),
                                "status": info.get("status"),
                            }
                            for fp, info in trusted.items()
                        },
                        "local_inventory": {
                            "skills_count": len(daemon._get_local_skills_manifest()),
                            "portable_files_count": len(portable),
                        },
                    }
            self.progress.set_group(group_name)  # dry-run 已在上面返回，不會改寫進行中同步的顯示

            direct_ips: list[str] = list(hosts)
            target_ip: Optional[str] = None
            target_port: Optional[int] = None
            target_fp: Optional[str] = None
            ip_re = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
            ip_port_re = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$")
            fp_re = re.compile(r"^[0-9A-Fa-f]{8}$")

            if peer:
                p_clean = peer.strip()
                m_ip_port = ip_port_re.fullmatch(p_clean)
                if m_ip_port:
                    target_ip = m_ip_port.group(1)
                    target_port = int(m_ip_port.group(2))
                    if target_ip not in direct_ips:
                        direct_ips.append(target_ip)
                elif ip_re.fullmatch(p_clean):
                    target_ip = p_clean
                    if target_ip not in direct_ips:
                        direct_ips.append(target_ip)
                elif fp_re.fullmatch(p_clean):
                    target_fp = p_clean.upper()

            with self._sync_lock, self._layer1_lock:
                if full_rescan:
                    self._mesh["invalidate_manifest_cache"](self.agents_home)
                daemon._force_manifest_rescan = full_rescan
                exported = _perf_call(self.agents_home, "client", "export_observations", daemon.ensure_observations_exported)
                discovered = _perf_call(self.agents_home, "client", "discover", daemon.discover_peers,
                    timeout=min(max(timeout, 0.2), 10.0),
                    direct_ips=direct_ips or None,
                )

                candidates: list[tuple[str, str, int]] = []
                if target_fp:
                    info = trusted.get(target_fp, {})
                    if target_fp in discovered:
                        candidates.append((
                            target_fp,
                            discovered[target_fp]["ip"],
                            int(discovered[target_fp]["sync_port"]),
                        ))
                    elif target_ip:
                        candidates.append((target_fp, target_ip, target_port or self.sync_port))
                    elif info.get("ip"):
                        candidates.append((target_fp, str(info["ip"]), self.sync_port))
                elif target_ip:
                    matched_fp = next(
                        (fp.upper() for fp, info in discovered.items() if info.get("ip") == target_ip),
                        None,
                    )
                    if not matched_fp:
                        matched_fp = next(
                            (fp.upper() for fp, info in trusted.items() if info.get("ip") == target_ip),
                            None,
                        )
                    if not matched_fp and len(trusted) == 1:
                        matched_fp = next(iter(trusted.keys())).upper()
                    if matched_fp:
                        port = target_port or int(
                            discovered.get(matched_fp, {}).get("sync_port", self.sync_port)
                        )
                        candidates.append((matched_fp, target_ip, port))
                else:
                    seen_fps: set[str] = set()
                    for fp, info in discovered.items():
                        fp_u = fp.upper()
                        candidates.append((fp_u, info["ip"], int(info["sync_port"])))
                        seen_fps.add(fp_u)
                    for fp, info in trusted.items():
                        fp_u = fp.upper()
                        ip_val = str(info.get("ip") or "")
                        if info.get("status") == "approved" and fp_u not in seen_fps and ip_val:
                            if not key_id or ip_val in direct_ips:
                                candidates.append((fp_u, ip_val, self.sync_port))
                                seen_fps.add(fp_u)

                if not candidates:
                    return {
                        "ok": False,
                        "via": "memory_mcp_proxy",
                        "group": group_name,
                        "key_id": key_id,
                        "mode": "single_sided_immediate",
                        "passive_listener_active": self.is_listening,
                        "local_fingerprint": local_fp,
                        "exported_observations": exported,
                        "synced_peers": [],
                        "failed_peers": [],
                        "error": "no_online_peers",
                        "hint": tr(
                            "目前未發現同 Key 在線設備；本機被動監聽持續開啟中，"
                            "對端上線後背景將自動收斂，或可隨時再次單邊呼叫「記憶同步」。",
                            "No online devices with the same key were found; this device keeps listening, "
                            "peers will converge automatically once online, or trigger \"sync memory\" again anytime.",
                        ),
                    }

                synced_peers: list[dict[str, Any]] = []
                failed_peers: list[dict[str, Any]] = []
                vector_corrupt_this_run = None
                daemon.progress_cb = self.progress.enter
                for peer_idx, (fp, ip, port) in enumerate(candidates):
                    self.progress.begin_peer(peer_idx, len(candidates))
                    sync_ok = daemon.sync_with_peer(ip, port, fp)
                    self._update_source_status(daemon.last_sync_stats)
                    if sync_ok:
                        self.progress.enter("replay")
                        daemon.pairing_mgr.update_device_ip(fp, ip)
                        replayed = sum(_perf_call(self.agents_home, "client", "replay", daemon.replay_engine.replay_all_journals).values())
                        cache_key = f"{key_id or 'default'}:{fp}"
                        self._last_sync_times[cache_key] = time.time()
                        self.last_sync_at = _utc_now()
                        stats = dict(daemon.last_sync_stats)
                        peer_result = {
                            "fingerprint": fp,
                            "ip": ip,
                            "port": port,
                            "replayed_total": replayed,
                            "stats": stats,
                        }
                        denied = int(stats.get("outgoing_access_denied", 0)) + int(stats.get("incoming_access_denied", 0))
                        failed = int(stats.get("outgoing_portable_failed", 0)) + int(stats.get("incoming_portable_failed", 0))
                        if denied:
                            peer_result["warning"] = tr(f"{denied} 個檔案因存取被拒未同步，將稍後重試", f"{denied} file(s) not synced due to access denied; will retry later")
                        elif failed:
                            peer_result["warning"] = tr(f"{failed} 個檔案尚未同步，將稍後重試", f"{failed} file(s) not synced yet; will retry later")
                        elif stats.get("outgoing_portable_unverified"):
                            peer_result["warning"] = tr(f"舊版對端未確認 {stats['outgoing_portable_unverified']} 個檔案是否落地", f"Older peer did not confirm whether {stats['outgoing_portable_unverified']} file(s) were written")
                        synced_peers.append(peer_result)
                    else:
                        if getattr(daemon, "last_sync_error", None) in ("vector_clock_corrupt", "manifest_unstable"):
                            self.last_error = daemon.last_sync_error
                            vector_corrupt_this_run = daemon.last_sync_error
                        failed_peers.append({"fingerprint": fp, "ip": ip, "port": port})

                if vector_corrupt_this_run:
                    return {"ok": False, "via": "memory_mcp_proxy", "error": vector_corrupt_this_run,
                            "synced_peers": synced_peers, "failed_peers": failed_peers}
                if synced_peers:
                    return {
                        "ok": True,
                        "via": "memory_mcp_proxy",
                        "group": group_name,
                        "key_id": key_id,
                        "mode": "single_sided_immediate",
                        "passive_listener_active": self.is_listening,
                        "local_fingerprint": local_fp,
                        "exported_observations": exported,
                        "synced_peers": synced_peers,
                        "failed_peers": failed_peers,
                    }

                return {
                    "ok": False,
                    "via": "memory_mcp_proxy",
                    "group": group_name,
                    "key_id": key_id,
                    "mode": "single_sided_immediate",
                    "passive_listener_active": self.is_listening,
                    "local_fingerprint": local_fp,
                    "exported_observations": exported,
                    "synced_peers": [],
                    "failed_peers": failed_peers,
                    "error": "peer_unreachable",
                    "hint": tr("探測到目標但無法建立 TCP 同步連線，請確認對端 Proxy 已啟動及防火牆設定。", "Target found but a TCP sync connection could not be made; check that the peer proxy is running and the firewall allows it."),
                }

    def sync_now(
        self,
        *,
        key_group: Optional[str] = None,
        peer: Optional[str] = None,
        dry_run: bool = False,
        timeout: float = 3.0,
        discovery_port_override: Optional[int] = None,
        full_rescan: bool = False,
    ) -> dict[str, Any]:
        specs, err = self._load_group_specs(only_group=key_group)
        if err:
            return {
                "ok": False,
                "via": "memory_mcp_proxy",
                "error": err,
                "passive_listener_active": self.is_listening,
            }
        if len(specs) == 1:
            return self._sync_single_group(
                specs[0],
                dry_run=dry_run,
                timeout=timeout,
                peer=peer,
                discovery_port_override=discovery_port_override,
                full_rescan=full_rescan,
            )
        results = [
            self._sync_single_group(
                s,
                dry_run=dry_run,
                timeout=timeout,
                peer=peer,
                discovery_port_override=discovery_port_override,
                full_rescan=full_rescan,
            )
            for s in specs
        ]
        corrupt = next((r.get("error") for r in results if r.get("error") in ("vector_clock_corrupt", "manifest_unstable")), None)
        report = {
            "ok": not corrupt and any(r.get("ok") for r in results),
            "via": "memory_mcp_proxy",
            "mode": "multi_key",
            "passive_listener_active": self.is_listening,
            "groups": results,
        }
        if corrupt:
            report["error"] = corrupt
        return report


class _DuplicateMemory(Exception):
    """retain 去重：內容與同專案既有記憶相同，不再寫入。"""

    def __init__(self, event_id: str):
        super().__init__(event_id)
        self.event_id = event_id


class MemoryProxyService:
    """Core MCP request dispatcher, Layer 1 gateway, and Layer 2 async outbox worker."""

    def __init__(
        self,
        agents_home: Path,
        *,
        bind_label: str = "127.0.0.1:49210",
        start_worker: bool = True,
        start_p2p: bool = False,
        p2p_discovery_port: int = DEFAULT_P2P_DISCOVERY_PORT,
        p2p_sync_port: int = DEFAULT_P2P_SYNC_PORT,
        p2p_auto_interval: float = DEFAULT_P2P_AUTO_INTERVAL,
    ) -> None:
        self.agents_home = agents_home
        self.memory_root = agents_home / "memory"
        self.memory_db_path = self.memory_root / "memory.db"
        self.outbox_db_path = self.memory_root / "proxy_outbox.db"
        self.policy_path = self.memory_root / "privacy_policy.json"
        self.bind_label = bind_label

        self._layer1_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._worker_wakeup = threading.Event()
        # OPT-03：outbox worker 處理完事件時通知等待中的 retain（取代輪詢），並記錄遠端連續失敗數
        self._outbox_cond = threading.Condition()
        self._remote_consecutive_failures = 0
        self._replay_engine: Optional[Any] = None
        self._replay_engine_cls: Optional[Any] = None

        self._privacy_guard, self._journal_cls, self._replay_cls = _load_memory_modules(agents_home)
        import importlib
        self._notes = importlib.import_module("memory.notes")
        # 存取統計：記憶體累積、合併寫入本機檔，不進 journal、不同步
        self._access = self._notes.AccessTracker(self.memory_root / "note_access.json")
        self._load_hindsight_config, self._hindsight_client_cls = _load_hindsight_support(agents_home)

        self.memory_root.mkdir(parents=True, exist_ok=True)
        self.outbox = OutboxStore(self.outbox_db_path)

        # Initialize Layer 1 DB schema up front so /health and recall work on empty homes.
        with self._layer1_lock:
            try:
                self._replay_engine = self._replay_cls(memory_root=self.memory_root)
                self._replay_engine_cls = self._replay_cls
            except Exception:
                self._replay_engine = None

        self.p2p = BackgroundP2PSyncManager(
            agents_home,
            layer1_lock=self._layer1_lock,
            discovery_port=p2p_discovery_port,
            sync_port=p2p_sync_port,
            auto_interval=p2p_auto_interval,
        )
        self.sync_jobs = SyncJobRunner(self.p2p)
        if start_p2p:
            self.p2p.start()

        self._worker_thread: Optional[threading.Thread] = None
        if start_worker:
            # 空頁比例超過門檻才回收；平常不做任何額外寫入
            try:
                self._notes.maybe_reclaim(self.memory_db_path)
            except Exception:
                pass
            self._worker_thread = threading.Thread(
                target=self._outbox_worker_loop,
                name="memory-mcp-outbox-worker",
                daemon=True,
            )
            self._worker_thread.start()

    def close(self) -> None:
        self._stop_event.set()
        self._worker_wakeup.set()
        with self._outbox_cond:  # 喚醒等待 Layer 2 的 retain（OPT-03）
            self._outbox_cond.notify_all()
        self.p2p.stop()
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)
        try:
            self._access.maybe_flush(force=True)
        except Exception:
            pass

    def get_hindsight_mode(self) -> tuple[str, str, Optional[dict[str, Any]], Optional[Any]]:
        """FEAT-06：單一函式判斷 Hindsight 模式（remote / local_only / error），每次呼叫即時重判免重啟。"""
        if self._load_hindsight_config is None or self._hindsight_client_cls is None:
            return "error", "hindsight_module_unavailable", None, None
        try:
            cfg = self._load_hindsight_config()
        except FileNotFoundError:
            return "local_only", "hindsight_config_missing", None, None
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            return "local_only", f"hindsight_config_invalid:{type(exc).__name__}", None, None
        except Exception as exc:
            return "error", f"hindsight_config_error:{type(exc).__name__}", None, None
        if not isinstance(cfg, dict):
            return "local_only", "hindsight_config_invalid:not_dict", None, None
        if cfg.get("enabled") is False:
            return "local_only", "hindsight_disabled", cfg, None
        if not _is_valid_hindsight_config(cfg):
            return "local_only", "hindsight_config_placeholder_or_incomplete", cfg, None
        try:
            client = self._hindsight_client_cls(cfg)
            return "remote", "ok", cfg, client
        except Exception as exc:
            return "error", f"hindsight_client_error:{type(exc).__name__}", cfg, None

    def _get_hindsight_client(self) -> tuple[Optional[dict[str, Any]], Optional[Any], str]:
        _mode, reason, cfg, client = self.get_hindsight_mode()
        return cfg, client, reason

    def health_summary(self) -> dict[str, Any]:
        db_ready = False
        outbox_pending = 0
        try:
            if self.memory_db_path.is_file():
                with closing(sqlite3.connect(str(self.memory_db_path), timeout=2.0)) as conn:
                    conn.execute("SELECT 1;").fetchone()
                db_ready = True
        except sqlite3.Error:
            db_ready = False
        try:
            outbox_pending = self.outbox.counts().get("pending", 0)
        except sqlite3.Error:
            db_ready = False
        return {
            "status": "ok" if db_ready else "degraded",
            "version": PROXY_VERSION,
            "code_sha256": PROXY_CODE_SHA256,
            "db_ready": db_ready,
            "outbox_pending": outbox_pending,
            "bind": self.bind_label,
            "p2p_listening": self.p2p.is_listening,
            "p2p_sync_port": self.p2p.sync_port,
            "p2p_groups_count": self.p2p.groups_count(),
            "last_sync_at": self.p2p.last_sync_at,
        }

    # --- Outbox Background Worker ---

    def process_outbox_once(self) -> int:
        """Process currently due outbox entries once. Returns number of synced items."""
        hs_mode, cfg_status, cfg, client = self.get_hindsight_mode()
        if hs_mode == "local_only":
            return 0
        due = self.outbox.fetch_due(limit=20)
        if not due:
            return 0
        synced = 0
        for row in due:
            if self._stop_event.is_set():
                break
            event_id = str(row["event_id"])
            attempts = int(row["attempts"]) + 1
            if client is None or cfg is None:
                delay = min(60.0, 2.0 * (2 ** min(attempts - 1, 4)))
                self.outbox.mark_retry(
                    event_id,
                    attempts=attempts,
                    next_retry_at=time.time() + delay,
                    error=cfg_status,
                    permanent_fail=False,
                )
                self._notify_outbox_result(success=False)
                continue

            # Defense-in-depth: never emit unredacted credentials from outbox.
            content = str(row["content"])
            if self._privacy_guard.contains_secret_pattern(content):
                self.outbox.mark_retry(
                    event_id,
                    attempts=attempts,
                    next_retry_at=time.time() + 3600.0,
                    error="blocked_secret_in_outbox",
                    permanent_fail=True,
                )
                # 本機政策擋下，不計入遠端失敗；仍須喚醒等待此事件的 retain（OPT-03）
                self._notify_outbox_result(success=None)
                continue

            try:
                tags = json.loads(row["tags_json"])
                if not isinstance(tags, list):
                    tags = []
            except Exception:
                tags = []

            target_bank = _select_target_bank(cfg, str(row["project_id"]))
            try:
                res = client.call_tool_result(
                    target_bank,
                    "sync_retain",
                    {
                        "content": content,
                        "context": "general",
                        "async": True,
                        "document_id": f"proxy-{event_id}",
                        "tags": tags,
                    },
                )
                op_id: Optional[str] = None
                # MCP 工具層失敗（result.isError）不是頂層 JSON-RPC 錯誤，必須自行判斷，否則會誤標為已同步
                if isinstance(res, dict) and isinstance(res.get("result"), dict) and res["result"].get("isError"):
                    raise RuntimeError("remote_tool_error")
                raw_text = (
                    res.get("result", {})
                    .get("content", [{}])[0]
                    .get("text", "")
                    if isinstance(res, dict)
                    else ""
                )
                # 只有遠端明確表示接受（附操作 ID 或 success=true）才標為已同步；
                # 空回應、非 JSON 或缺少證據一律保留重試，避免收執聯錯誤宣稱同步成功
                accepted = False
                if raw_text:
                    try:
                        parsed = json.loads(raw_text)
                    except json.JSONDecodeError:
                        parsed = None
                    if isinstance(parsed, dict):
                        if parsed.get("success") is False:
                            raise RuntimeError("remote_rejected")
                        if parsed.get("operation_id"):
                            op_id = str(parsed["operation_id"])
                        accepted = bool(op_id) or parsed.get("success") is True
                if not accepted:
                    raise RuntimeError("remote_unconfirmed")
                self.outbox.mark_synced(event_id, operation_id=op_id)
                synced += 1
                self._notify_outbox_result(success=True)
            except Exception as exc:
                delay = min(300.0, 2.0 * (2 ** min(attempts - 1, 7)))
                self.outbox.mark_retry(
                    event_id,
                    attempts=attempts,
                    next_retry_at=time.time() + delay,
                    error=_safe_error_summary(exc),
                    permanent_fail=False,
                )
                self._notify_outbox_result(success=False)
        return synced

    def _wait_for_outbox_attempt(self, event_id: str) -> None:
        """等待 outbox worker 對此事件完成第一次嘗試（OPT-03）。

        - 以 Condition 等待 worker 通知，不輪詢。
        - 上限為 MEMORY_MCP_PROXY_RETAIN_WAIT_S（預設 2.5 秒，0 表示不等待）。
        - 已知遠端離線（連續失敗中）時不等待，收據直接回報「已排入背景重試佇列」。
        """
        wait_s = _retain_wait_seconds()
        if wait_s <= 0:
            return

        def attempted() -> bool:
            st = self.outbox.get_status(event_id)
            return bool(st) and (st.get("status") in ("synced", "failed") or int(st.get("attempts") or 0) >= 1)

        with self._outbox_cond:
            if self._remote_consecutive_failures > 0:
                return
            self._outbox_cond.wait_for(
                # 遠端在等待期間被判定離線（其他事件失敗）時也立即結束，不等滿上限
                lambda: attempted() or self._remote_consecutive_failures > 0 or self._stop_event.is_set(),
                timeout=wait_s,
            )

    def _notify_outbox_result(self, *, success: Optional[bool]) -> None:
        """記錄遠端成功／失敗並喚醒等待中的 retain（OPT-03）。success=None 表示非遠端因素，只喚醒不計數。"""
        with self._outbox_cond:
            if success is True:
                self._remote_consecutive_failures = 0
            elif success is False:
                self._remote_consecutive_failures += 1
            self._outbox_cond.notify_all()

    def _outbox_worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.process_outbox_once()
            except Exception:
                pass
            wait_seconds = 10.0
            try:
                next_due = self.outbox.next_due_timestamp()
                if next_due is not None:
                    delta = max(0.05, next_due - time.time())
                    wait_seconds = min(wait_seconds, delta)
            except Exception:
                pass
            self._worker_wakeup.wait(timeout=wait_seconds)
            self._worker_wakeup.clear()

    # --- MCP Tool Implementations ---

    @staticmethod
    def _gateway_receipt(layer1: str, layer2: str) -> str:
        """組出記憶收執聯；content 文字與 structuredContent.receipt 共用同一份，避免客戶端只顯示其一時看不到。"""
        return ("```text\n🧠 [Memory Gateway Receipt]\n"
                f"├─ 💾 Layer 1 (Machine Core) : {layer1}\n"
                f"└─ 🌐 Layer 2 (Hindsight Index): {layer2}\n```")

    def _tool_memory_forget(self, args: Mapping[str, Any]) -> dict[str, Any]:
        if set(args) != {"event_id", "project_id", "actor", "reason"}:
            raise JSONRPCError(-32602, "event_id, project_id, actor and reason are required")
        if any(not isinstance(args[k], str) or not args[k].strip() or len(args[k]) > 512 for k in args):
            raise JSONRPCError(-32602, "forget arguments must be non-empty strings of at most 512 characters")
        target, project, actor, reason = (args[k].strip() for k in ("event_id", "project_id", "actor", "reason"))
        with self._layer1_lock:
            if self._replay_engine is None or self._replay_engine_cls is not self._replay_cls:
                self._replay_engine = self._replay_cls(memory_root=self.memory_root)
                self._replay_engine_cls = self._replay_cls
            self._replay_engine.replay_all_journals()
            with closing(sqlite3.connect(str(self.memory_db_path), timeout=5.0)) as conn:
                exists = conn.execute("SELECT 1 FROM memory_events WHERE event_id = ? AND project_namespace = ?", (target, project)).fetchone()
                forgotten = conn.execute("SELECT 1 FROM memory_tombstones WHERE target_event_id = ? AND project_namespace = ?", (target, project)).fetchone()
            if not exists and not forgotten:
                raise JSONRPCError(-32602, "event_id not found in specified project")
            event = self._journal_cls(memory_root=self.memory_root).append_event(
                project_namespace=project, action="memory_forget",
                payload={"target_event_id": target, "actor": actor, "reason": reason})
            self._replay_engine.replay_all_journals()
            with closing(sqlite3.connect(str(self.memory_db_path), timeout=5.0)) as conn:
                done = conn.execute("SELECT 1 FROM memory_tombstones WHERE target_event_id = ? AND project_namespace = ?", (target, project)).fetchone()
                remaining = conn.execute("SELECT 1 FROM memory_events WHERE event_id = ? AND project_namespace = ?", (target, project)).fetchone()
                if not done or remaining:
                    raise RuntimeError("tombstone replay verification failed")
        receipt = self._gateway_receipt(
            tr(f"已標記刪除 {target}，標記事件 {event['event_id']}，將經 journal 同步",
               f"marked {target} as deleted, tombstone event {event['event_id']}, synced via journal"),
            tr("未執行遠端刪除；既有及待傳送資料可能仍存在",
               "no remote deletion performed; existing or queued data may remain"))
        info = {"ok": True, "event_id": target, "tombstone_event_id": event["event_id"], "project_id": project,
                "layer2": {"status": "not_queued", "operation_id": None, "scope": project}, "receipt": receipt}
        return {"content": [{"type": "text", "text": receipt}], "structuredContent": info, "isError": False}

    def _tool_memory_retain(self, args: Mapping[str, Any]) -> dict[str, Any]:
        raw_content = args.get("content")
        if not isinstance(raw_content, str) or not raw_content.strip():
            raise JSONRPCError(-32602, "'content' must be a non-empty string")

        raw_project = args.get("project_id")
        project_id = (
            str(raw_project).strip()
            if isinstance(raw_project, str) and raw_project.strip()
            else "global"
        )

        raw_session = args.get("session_id")
        session_id = (
            str(raw_session).strip()
            if isinstance(raw_session, str) and raw_session.strip()
            else f"mcp_{time.strftime('%Y%m%d_%H%M%S')}"
        )

        raw_trigger = args.get("trigger")
        trigger = (
            str(raw_trigger).strip()
            if isinstance(raw_trigger, str) and raw_trigger.strip()
            else "mcp_retain"
        )

        raw_tags = args.get("tags")
        tags: list[str] = []
        if raw_tags is not None:
            if not isinstance(raw_tags, list):
                raise JSONRPCError(-32602, "'tags' must be a list of strings")
            tags = [str(t).strip() for t in raw_tags if isinstance(t, str) and str(t).strip()]

        local_only_arg = bool(args.get("local_only", False))

        # v1.6.0 結構化筆記：類型、證據、負責者、易變度（全部未提供時維持舊行為）
        try:
            note_args = self._notes.parse_note_args(args)
        except self._notes.NoteError as exc:
            raise JSONRPCError(-32602, f"{exc.code}: {exc}") from exc
        if note_args and note_args["kind"] != "note" and len(raw_content.strip()) > self._notes.NOTE_MAX_CHARS:
            raise JSONRPCError(
                -32602,
                f"note_too_large: '{note_args['kind']}' notes are limited to {self._notes.NOTE_MAX_CHARS} characters; keep notes short and link details as evidence",
            )

        raw_source_path = args.get("source_path")
        raw_proj_root = args.get("project_root")
        proj_root_path: Optional[Path] = None
        if isinstance(raw_proj_root, str) and raw_proj_root.strip():
            cand_root = Path(raw_proj_root.strip()).expanduser()
            if cand_root.is_dir() and not cand_root.is_symlink():
                proj_root_path = cand_root.resolve()

        if isinstance(raw_source_path, str) and raw_source_path.strip():
            matcher = AgentIgnoreMatcher(self.agents_home, project_root=proj_root_path)
            is_ign, matched_rule = matcher.check_path(raw_source_path.strip())
            if is_ign:
                err_payload = {
                    "ok": False,
                    "error": "blocked_by_agentignore",
                    "blocked_by": "agentignore",
                    "source_path": raw_source_path.strip(),
                    "matched_rule": matched_rule,
                }
                return {
                    "content": [
                        {"type": "text", "text": json.dumps(err_payload, ensure_ascii=False, indent=2)}
                    ],
                    "isError": True,
                }

        policy = self._privacy_guard.load_privacy_policy(self.policy_path)
        decision = self._privacy_guard.evaluate_privacy_policy(
            raw_content.strip(),
            tags=tags,
            project_id=project_id,
            policy=policy,
        )
        sanitized_text = decision.sanitized_text
        allow_remote = bool(decision.allow_remote)
        isolation_layer = decision.layer
        isolation_reason = decision.reason

        if local_only_arg:
            allow_remote = False
            if isolation_layer == "allow":
                isolation_layer = "layer2_local_only"
                isolation_reason = "explicit_local_only"

        # Layer 1 write under in-process threading.Lock
        event_id = ""
        # 證據檢查與檔案讀取在鎖外進行（只讀），避免拖慢其他記憶操作與同步
        note_meta: Optional[dict[str, Any]] = None
        if note_args is not None:
            note_meta = self._check_note_evidence(note_args, proj_root_path)
        # 附證據的寫入不去重（新證據需要保存）；內容被隱私遮罩過也不去重（避免遮罩後碰撞）
        allow_dedup = (note_args is None or not note_args["evidence"]) and sanitized_text == raw_content.strip()
        try:
            with self._layer1_lock:
                if allow_dedup and self.memory_db_path.is_file():
                    with closing(sqlite3.connect(str(self.memory_db_path), timeout=5.0)) as conn:
                        try:
                            duplicate_of = self._notes.find_duplicate(
                                conn, project_id, sanitized_text,
                                local_only=not allow_remote, privacy_layer=isolation_layer,
                                note_key=self._notes.note_meta_key(note_args),
                            )
                        except sqlite3.Error:
                            duplicate_of = None
                    if duplicate_of is not None:
                        raise _DuplicateMemory(duplicate_of)
                retain_payload: dict[str, Any] = {
                    "content": sanitized_text,
                    "content_hash": self._notes.content_hash(sanitized_text),
                    "session_id": session_id,
                    "trigger": trigger,
                    "tags": tags,
                    "local_only": not allow_remote,
                    "privacy_layer": isolation_layer,
                    "timestamp": _utc_now(),
                }
                if note_meta is not None:
                    retain_payload["note"] = note_meta
                jm = self._journal_cls(memory_root=self.memory_root)
                event = jm.append_event(
                    project_namespace=project_id,
                    action="memory_retain",
                    payload=retain_payload,
                )
                event_id = str(event.get("event_id") or "")
                if not event_id:
                    raise RuntimeError("JournalManager.append_event returned empty event_id")

                # OPT-03：共用服務層的 ReplayEngine（受 _layer1_lock 保護），不再每次重建與初始化 schema；
                # _replay_cls 被替換（例如模組重新載入）時重建，確保使用目前的實作
                if self._replay_engine is None or self._replay_engine_cls is not self._replay_cls:
                    self._replay_engine = self._replay_cls(memory_root=self.memory_root)
                    self._replay_engine_cls = self._replay_cls
                self._replay_engine.replay_all_journals()

                with closing(sqlite3.connect(str(self.memory_db_path), timeout=5.0)) as conn:
                    row = conn.execute(
                        "SELECT 1 FROM memory_events WHERE event_id = ?;",
                        (event_id,),
                    ).fetchone()
                    if row is None:
                        raise RuntimeError(
                            f"Layer 1 verification failed: {event_id} not persisted in memory.db"
                        )
        except _DuplicateMemory as dup:
            receipt = self._gateway_receipt(
                tr(f"既有記憶，未重複寫入（{self.memory_db_path}，事件 ID: {dup.event_id}）",
                   f"Existing memory; not written again ({self.memory_db_path}, event ID: {dup.event_id})"),
                tr("未排入（內容與既有記憶相同）", "not queued (same content already stored)"))
            info = {"ok": True, "deduplicated": True, "event_id": dup.event_id, "project_id": project_id,
                    "layer2": {"status": "not_queued", "operation_id": None, "scope": project_id}, "receipt": receipt}
            return {
                "content": [{"type": "text", "text": receipt}],
                "structuredContent": info,
                "isError": False,
            }
        except Exception as exc:
            err_msg = _safe_error_summary(exc)
            receipt_text = (
                "```text\n"
                "🧠 [Memory Gateway Receipt]\n"
                + tr(f"├─ 💾 Layer 1 (Machine Core) : 寫入失敗（{err_msg}）\n", f"├─ 💾 Layer 1 (Machine Core) : write failed ({err_msg})\n")
                + tr("└─ 🌐 Layer 2 (Hindsight Index): 未排入（因 Layer 1 寫入失敗而中止）\n",
                     "└─ 🌐 Layer 2 (Hindsight Index): not queued (aborted because Layer 1 failed)\n")
                + 
                "```"
            )
            return {
                "content": [{"type": "text", "text": receipt_text}],
                "structuredContent": {
                    "ok": False, "project_id": project_id, "error": err_msg,
                    "layer2": {"status": "not_queued", "operation_id": None, "scope": project_id},
                    "receipt": receipt_text},
                "isError": True,
            }

        # Layer 2 outbox enqueue (only if privacy guard + local_only permit)
        l2_status, l2_op = "local_only", None
        if not allow_remote:
            if isolation_layer == "layer1_secret_blocked":
                layer2_msg = tr("已略過遠端同步（僅本機保存：已套用第 1 層機密遮罩）", "Remote sync skipped (stored locally only: Layer 1 secret masking applied)")
            else:
                layer2_msg = tr(f"已略過遠端同步（僅本機保存：{isolation_reason}）", f"Remote sync skipped (stored locally only: {isolation_reason})")
        elif self._privacy_guard.contains_secret_pattern(sanitized_text):
            layer2_msg = tr("已略過遠端同步（僅本機保存：第 1 層機密檢查保護）", "Remote sync skipped (stored locally only: protected by Layer 1 secret check)")
        else:
            hs_mode, _hs_reason, _hs_cfg, _hs_client = self.get_hindsight_mode()
            if hs_mode == "local_only":
                layer2_msg = tr("已略過（Hindsight 未啟用，僅本機保存）", "Skipped (Hindsight not enabled; stored locally only)")
            else:
                outbox_tags = list(
                    dict.fromkeys(
                        [f"project:{project_id}", f"session:{session_id}", "source:memory_mcp_proxy", *tags]
                    )
                )
                self.outbox.enqueue(
                    event_id=event_id,
                    project_id=project_id,
                    session_id=session_id,
                    content=sanitized_text,
                    tags=outbox_tags,
                )
                self._worker_wakeup.set()
                if self._worker_thread is not None and self._worker_thread.is_alive():
                    self._wait_for_outbox_attempt(event_id)
                else:
                    try:
                        self.process_outbox_once()
                    except Exception:
                        pass

            st_after = self.outbox.get_status(event_id) if hs_mode != "local_only" else None
            if hs_mode == "local_only":
                pass
            elif st_after and st_after.get("status") == "synced":
                op_id = st_after.get("operation_id")
                l2_status, l2_op = "synced", (op_id or None)
                id_info = tr(f"操作 ID: {op_id}", f"operation ID: {op_id}") if op_id else tr(f"事件 ID: {event_id}", f"event ID: {event_id}")
                layer2_msg = tr(f"同步成功（範疇: {project_id}，{id_info}）", f"Synced (scope: {project_id}, {id_info})")
            else:
                l2_status = "queued"
                pending_cnt = self.outbox.counts().get("pending", 1)
                layer2_msg = tr(f"遠端暫時離線，已排入背景重試佇列（待傳送: {pending_cnt} 筆，事件 ID: {event_id}）", f"Remote temporarily offline; queued for background retry (pending: {pending_cnt}, event ID: {event_id})")

        layer1_msg = tr(f"成功寫入（{self.memory_db_path}，事件 ID: {event_id}）", f"Written ({self.memory_db_path}, event ID: {event_id})")
        receipt_text = (
            "```text\n"
            "🧠 [Memory Gateway Receipt]\n"
            f"├─ 💾 Layer 1 (Machine Core) : {layer1_msg}\n"
            f"└─ 🌐 Layer 2 (Hindsight Index): {layer2_msg}\n"
            "```"
        )
        structured: dict[str, Any] = {"ok": True, "deduplicated": False, "event_id": event_id, "project_id": project_id,
                                      "layer2": {"status": l2_status, "operation_id": l2_op, "scope": project_id}}
        if note_meta is not None:
            structured["note"] = {k: note_meta[k] for k in ("kind", "status", "volatility", "owner", "problems")}
            if note_meta["status"] != "verified":
                receipt_text += tr(
                    f"\n筆記狀態：{note_meta['status']}（未驗證筆記只作為線索，不會放進專案索引）",
                    f"\nNote status: {note_meta['status']} (unverified notes are leads only and are never put in the project index)")
        structured["receipt"] = receipt_text
        return {
            "content": [{"type": "text", "text": receipt_text}],
            "structuredContent": structured,
            "isError": False,
        }

    @staticmethod
    def _fts_event_candidates(
        conn: sqlite3.Connection, tokens: list[str], project_id: Optional[str], cap: int
    ) -> list[sqlite3.Row]:
        """從 memory_events_fts 取出候選事件列；評分仍由呼叫端統一計算。

        trigram 只能 MATCH 長度 >= 3 的詞；較短的詞（例如兩字中文）改用 LIKE。
        """
        long_toks = [t for t in tokens[:8] if len(t) >= 3]
        short_toks = [t for t in tokens[:8] if len(t) < 3]
        scope_sql = " AND f.project_namespace = ?" if project_id else ""
        base = (
            "SELECT e.event_id, e.project_namespace, e.action, e.timestamp, e.payload_json "
            "FROM memory_events_fts f JOIN memory_events e ON e.event_id = f.event_id WHERE "
        )
        found: list[sqlite3.Row] = []
        try:
            if long_toks:
                match_expr = " OR ".join('"' + t.replace('"', '""') + '"' for t in long_toks)
                params: list[Any] = [match_expr]
                if project_id:
                    params.append(project_id)
                params.append(cap)
                found.extend(
                    conn.execute(
                        base + "memory_events_fts MATCH ?" + scope_sql + " ORDER BY e.timestamp DESC LIMIT ?;",
                        params,
                    ).fetchall()
                )
            if short_toks:
                esc = [t.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") for t in short_toks]
                like_sql = " OR ".join(
                    "f.content LIKE ? ESCAPE '\\' OR f.tags LIKE ? ESCAPE '\\'" for _ in esc
                )
                params = [p for t in esc for p in (f"%{t}%", f"%{t}%")]
                if project_id:
                    params.append(project_id)
                params.append(cap)
                found.extend(
                    conn.execute(
                        base + "(" + like_sql + ")" + scope_sql + " ORDER BY e.timestamp DESC LIMIT ?;",
                        params,
                    ).fetchall()
                )
        except sqlite3.Error:
            return []
        return found

    def _search_local_db(
        self, query: str, project_id: Optional[str], limit: int
    ) -> list[dict[str, Any]]:
        if not self.memory_db_path.is_file():
            return []

        tokens = [
            tok.casefold()
            for tok in re.findall(r"[A-Za-z0-9_.\-]+|[\u4e00-\u9fff]+", query)
            if tok
        ]
        q_lower = query.strip().casefold()
        results: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        with closing(sqlite3.connect(str(self.memory_db_path), timeout=5.0)) as conn:
            conn.row_factory = sqlite3.Row
            tables = {
                str(r["name"])
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type IN ('table', 'view');"
                ).fetchall()
            }

            if "observations_fts" in tables and "observations" in tables and tokens:
                fts_query = " OR ".join('"' + tok.replace('"', '""') + '"' for tok in tokens[:8])
                try:
                    sql = (
                        "SELECT o.observation_id, o.project_id, o.session_id, o.created_at, "
                        "o.kind, o.title, o.summary, o.decision, o.tags_json "
                        "FROM observations_fts f "
                        "JOIN observations o ON f.observation_id = o.observation_id "
                        "WHERE observations_fts MATCH ?"
                    )
                    params: list[Any] = [fts_query]
                    if project_id:
                        sql += " AND o.project_id = ?"
                        params.append(project_id)
                    sql += " ORDER BY o.created_at DESC LIMIT ?;"
                    params.append(limit)
                    for row in conn.execute(sql, params).fetchall():
                        obs_id = str(row["observation_id"])
                        seen_ids.add(obs_id)
                        results.append(
                            {
                                "id": obs_id,
                                "source": "observations_fts",
                                "project_id": row["project_id"],
                                "created_at": row["created_at"],
                                "title": row["title"],
                                "content": row["summary"] or row["decision"] or row["title"],
                                "tags": _safe_json_list(row["tags_json"]),
                                "_score": 100,
                            }
                        )
                except sqlite3.Error:
                    pass

            if "observations" in tables and len(results) < limit:
                like_pattern = f"%{query.strip()}%"
                sql = (
                    "SELECT observation_id, project_id, session_id, created_at, "
                    "kind, title, summary, decision, tags_json "
                    "FROM observations "
                    "WHERE (title LIKE ? OR summary LIKE ? OR decision LIKE ? OR tags_json LIKE ?)"
                )
                params = [like_pattern, like_pattern, like_pattern, like_pattern]
                if project_id:
                    sql += " AND project_id = ?"
                    params.append(project_id)
                sql += " ORDER BY created_at DESC LIMIT ?;"
                params.append(limit)
                for row in conn.execute(sql, params).fetchall():
                    obs_id = str(row["observation_id"])
                    if obs_id in seen_ids:
                        continue
                    seen_ids.add(obs_id)
                    results.append(
                        {
                            "id": obs_id,
                            "source": "observations",
                            "project_id": row["project_id"],
                            "created_at": row["created_at"],
                            "title": row["title"],
                            "content": row["summary"] or row["decision"] or row["title"],
                            "tags": _safe_json_list(row["tags_json"]),
                            "_score": 80,
                        }
                    )

            if "memory_events" in tables:
                event_rows: list[sqlite3.Row] = []
                # 1) 全文索引：涵蓋全部歷史事件，不受「最近 500 筆」限制
                if "memory_events_fts" in tables and tokens:
                    event_rows.extend(
                        self._fts_event_candidates(conn, tokens, project_id, max(limit * 10, 100))
                    )
                # 2) 最近事件掃描：相容沒有 trigram 索引的舊環境
                sql = (
                    "SELECT event_id, project_namespace, action, timestamp, payload_json "
                    "FROM memory_events"
                )
                params = []
                if project_id:
                    sql += " WHERE project_namespace = ?"
                    params.append(project_id)
                sql += " ORDER BY timestamp DESC LIMIT 500;"
                event_rows.extend(conn.execute(sql, params).fetchall())
                for row in event_rows:
                    event_id = str(row["event_id"])
                    if row["action"] == "memory_note_status":
                        continue
                    if event_id in seen_ids:
                        continue
                    try:
                        payload = json.loads(row["payload_json"])
                        if not isinstance(payload, dict):
                            payload = {}
                    except Exception:
                        payload = {}
                    content_text = str(
                        payload.get("content")
                        or payload.get("summary")
                        or payload.get("title")
                        or payload.get("decision")
                        or ""
                    )
                    searchable = " ".join(
                        [
                            content_text,
                            str(payload.get("tags") or ""),
                            str(row["project_namespace"] or ""),
                        ]
                    ).casefold()
                    score = 0
                    if q_lower and q_lower in searchable:
                        score += 100
                    elif tokens:
                        hits = sum(1 for tok in tokens if tok in searchable)
                        if hits > 0:
                            score += hits * 20
                    if score <= 0:
                        continue
                    seen_ids.add(event_id)
                    results.append(
                        {
                            "id": event_id,
                            "event_id": event_id,
                            "source": "memory_events",
                            "project_id": row["project_namespace"],
                            "created_at": row["timestamp"],
                            "action": row["action"],
                            "content": content_text,
                            "tags": payload.get("tags") if isinstance(payload.get("tags"), list) else [],
                            "_score": score,
                        }
                    )

        results.sort(
            key=lambda item: (int(item.get("_score", 0)), str(item.get("created_at", ""))),
            reverse=True,
        )
        trimmed = results[:limit]
        for item in trimmed:
            item.pop("_score", None)
        return trimmed

    def _tool_memory_recall(self, args: Mapping[str, Any]) -> dict[str, Any]:
        raw_query = args.get("query")
        if not isinstance(raw_query, str) or not raw_query.strip():
            raise JSONRPCError(-32602, "'query' must be a non-empty string")
        query = raw_query.strip()

        raw_project = args.get("project_id")
        project_id = (
            str(raw_project).strip()
            if isinstance(raw_project, str) and raw_project.strip()
            else None
        )

        raw_limit = args.get("limit", 10)
        if isinstance(raw_limit, bool):
            raise JSONRPCError(-32602, "'limit' must be an integer")
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError) as exc:
            raise JSONRPCError(-32602, "'limit' must be an integer") from exc
        limit = max(1, min(limit, 100))

        include_remote = bool(args.get("include_remote", False))
        include_archived = bool(args.get("include_archived", False))

        # 多取一些候選，排除封存後仍盡量湊滿 limit
        local_results = self._annotate_notes(
            self._search_local_db(query, project_id, min(limit * 3, 300)), include_archived
        )[:limit]
        self._access.touch(r["event_id"] for r in local_results if r.get("event_id"))
        remote_results: list[Any] = []
        remote_status = "skipped"

        if include_remote:
            cfg, client, cfg_status = self._get_hindsight_client()
            if client is None or cfg is None:
                remote_status = f"unavailable:{cfg_status}"
            else:
                target_bank = _select_target_bank(cfg, project_id)
                try:
                    raw_text = client.call_tool(
                        target_bank,
                        "recall",
                        {"query": query},
                    )
                    try:
                        parsed = json.loads(raw_text)
                        if isinstance(parsed, dict) and isinstance(parsed.get("results"), list):
                            remote_results = parsed["results"][:limit]
                        elif raw_text.strip():
                            remote_results = [{"text": raw_text.strip()}]
                    except json.JSONDecodeError:
                        if raw_text.strip():
                            remote_results = [{"text": raw_text.strip()}]
                    remote_status = "ok"
                except Exception as exc:
                    remote_status = f"degraded:{_safe_error_summary(exc)}"

        payload = {
            "query": query,
            "project_id": project_id,
            "local_results": local_results,
            "remote_results": remote_results,
            "remote_status": remote_status,
            "total_local": len(local_results),
            "total_remote": len(remote_results),
        }
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
            "isError": False,
        }

    def _check_note_evidence(self, note_args: dict[str, Any], project_root: Optional[Path]) -> dict[str, Any]:
        """淨化並機械驗證證據（鎖外、唯讀）；不合規的證據以參數錯誤回報。"""
        matcher = AgentIgnoreMatcher(self.agents_home, project_root=project_root)
        try:
            evidence = self._notes.sanitize_evidence(
                note_args["evidence"],
                project_root=project_root,
                is_ignored=lambda path: matcher.check_path(path)[0],
                has_secret=self._privacy_guard.contains_secret_pattern,
            )
        except self._notes.NoteError as exc:
            raise JSONRPCError(-32602, f"{exc.code}: {exc}") from exc
        conn_ctx = None
        if self.memory_db_path.is_file():
            conn_ctx = closing(sqlite3.connect(f"file:{self.memory_db_path}?mode=ro", uri=True, timeout=5.0))
        if conn_ctx is not None:
            with conn_ctx as conn:
                ok, problems = self._notes.check_evidence(evidence, project_root=project_root, conn=conn)
        else:
            ok, problems = self._notes.check_evidence(evidence, project_root=project_root, conn=None)
        return dict(note_args, evidence=evidence, status=self._notes.initial_status(evidence, ok),
                    checked_at=_utc_now(), problems=problems)

    def _annotate_notes(self, results: list[dict[str, Any]], include_archived: bool) -> list[dict[str, Any]]:
        """為 retain 結果附上筆記狀態；預設排除封存，非 verified 附上「未驗證」提醒。"""
        ids = [r["event_id"] for r in results if r.get("action") == "memory_retain" and r.get("event_id")]
        if not ids or not self.memory_db_path.is_file():
            return results
        with closing(sqlite3.connect(str(self.memory_db_path), timeout=5.0)) as conn:
            statuses = self._notes.latest_status_events(conn)
            marks = ",".join("?" * len(ids))
            rows = {
                str(r[0]): (r[1], r[2])
                for r in conn.execute(
                    f"SELECT event_id, timestamp, payload_json FROM memory_events WHERE event_id IN ({marks});", ids
                ).fetchall()
            }
        out: list[dict[str, Any]] = []
        for item in results:
            row = rows.get(str(item.get("event_id"))) if item.get("action") == "memory_retain" else None
            if row is None:
                out.append(item)
                continue
            try:
                payload = json.loads(row[1])
            except Exception:
                payload = {}
            view = self._notes.note_view(str(item["event_id"]), row[0], payload if isinstance(payload, dict) else {}, statuses, self._access)
            if view["status"] == "archived" and not include_archived:
                continue
            item["note_status"] = view["status"]
            item["kind"] = view["kind"]
            if view["status"] != "verified":
                item["unverified_notice"] = tr(
                    "未驗證或已失效：只能當線索，使用前請先對照原始檔案或紀錄確認",
                    "Not verified or no longer valid: treat as a lead and confirm against the original files or records first")
            out.append(item)
        return out

    def _tool_memory_verify(self, args: Mapping[str, Any]) -> dict[str, Any]:
        event_id = args.get("event_id")
        status = args.get("status")
        if not isinstance(event_id, str) or not event_id.strip():
            raise JSONRPCError(-32602, "'event_id' must be a non-empty string")
        if status not in self._notes.STATUSES:
            raise JSONRPCError(-32602, "'status' must be verified, wrong, stale, or unverified")
        event_id = event_id.strip()
        try:
            evidence = self._notes.normalize_evidence(args.get("evidence"))
        except self._notes.NoteError as exc:
            raise JSONRPCError(-32602, f"{exc.code}: {exc}") from exc
        reason = str(args.get("reason") or "")[:500]
        actor = str(args.get("actor") or "")[:64]
        # 會同步的自由文字欄位同樣經過密鑰檢查
        if self._privacy_guard.contains_secret_pattern(reason) or self._privacy_guard.contains_secret_pattern(actor):
            raise JSONRPCError(-32602, "reason_secret: 'reason' or 'actor' looks like a secret; remove it")
        proj_root = None
        raw_root = args.get("project_root")
        if isinstance(raw_root, str) and raw_root.strip():
            cand = Path(raw_root.strip()).expanduser()
            if cand.is_dir():
                proj_root = cand.resolve()
        if not self.memory_db_path.is_file():
            raise JSONRPCError(-32602, "event_not_found")
        if evidence:
            checked = self._check_note_evidence({"evidence": evidence}, proj_root)
            evidence = checked["evidence"]
            if status == "verified" and checked["status"] != "verified":
                raise JSONRPCError(-32602, "evidence_failed: " + "; ".join(checked["problems"]))
        with self._layer1_lock:
            with closing(sqlite3.connect(str(self.memory_db_path), timeout=5.0)) as conn:
                row = conn.execute(
                    "SELECT project_namespace FROM memory_events WHERE event_id = ? AND action = 'memory_retain';",
                    (event_id,),
                ).fetchone()
                if row is None:
                    raise JSONRPCError(-32602, "event_not_found")
                project_id = str(row[0])
                # 因果鏈：記下此刻看到的最新狀態事件，跨設備排序不依賴時鐘
                current = self._notes.latest_status_events(conn, project_id, target=event_id).get(event_id)
                prev = current["heads"] if current else []
                if not evidence and current and current.get("evidence"):
                    evidence = current["evidence"]  # 未附新證據時沿用目前有效的證據
            jm = self._journal_cls(memory_root=self.memory_root)
            ev = jm.append_event(
                project_namespace=project_id,
                action="memory_note_status",
                payload={
                    "target_event_id": event_id,
                    "prev": prev,
                    "status": status,
                    "evidence": evidence,
                    "reason": reason,
                    "actor": actor,
                    "timestamp": _utc_now(),
                },
            )
            if self._replay_engine is None or self._replay_engine_cls is not self._replay_cls:
                self._replay_engine = self._replay_cls(memory_root=self.memory_root)
                self._replay_engine_cls = self._replay_cls
            self._replay_engine.replay_all_journals()
        receipt = self._gateway_receipt(
            tr(f"已標記 {event_id} 為 {status}，狀態事件 {ev.get('event_id')}，將經 journal 同步",
               f"marked {event_id} as {status}, status event {ev.get('event_id')}, synced via journal"),
            tr("未送遠端（狀態變更僅寫入本機 journal，經 P2P 同步）",
               "not sent to remote (status change is local journal only, synced via P2P)"))
        info = {"ok": True, "event_id": event_id, "status": status, "status_event_id": ev.get("event_id"),
                "layer2": {"status": "not_queued", "operation_id": None, "scope": None}, "receipt": receipt}
        return {
            "content": [{"type": "text", "text": receipt}],
            "structuredContent": info,
            "isError": False,
        }

    def _tool_memory_consolidate(self, args: Mapping[str, Any]) -> dict[str, Any]:
        raw_project = args.get("project_id")
        project_id = raw_project.strip() if isinstance(raw_project, str) and raw_project.strip() else None
        raw_limit = args.get("limit", 20)
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
            raise JSONRPCError(-32602, "'limit' must be an integer")
        recheck = bool(args.get("recheck", True))
        proj_root = None
        raw_root = args.get("project_root")
        if isinstance(raw_root, str) and raw_root.strip():
            cand = Path(raw_root.strip()).expanduser()
            if cand.is_dir():
                proj_root = cand.resolve()
        items: list[dict[str, Any]] = []
        if self.memory_db_path.is_file():
            with closing(sqlite3.connect(f"file:{self.memory_db_path}?mode=ro", uri=True, timeout=5.0)) as conn:
                matcher = AgentIgnoreMatcher(self.agents_home, project_root=proj_root)
                items = self._notes.consolidate_candidates(
                    conn, project_id, self._access, limit=raw_limit, recheck=recheck, project_root=proj_root,
                    is_ignored=lambda path: matcher.check_path(path)[0],
                )
        info = {
            "project_id": project_id,
            "items": items,
            "total": len(items),
            "guide": tr(
                "逐筆對照原始檔案或紀錄：正確就用 memory_verify 標 verified 並附證據；錯誤標 wrong；過時標 stale。此工具不寫入任何資料。",
                "Check each item against original files or records: mark correct ones verified with evidence via memory_verify, wrong ones wrong, outdated ones stale. This tool writes nothing."),
        }
        return {
            "content": [{"type": "text", "text": json.dumps(info, ensure_ascii=False, indent=2)}],
            "structuredContent": info,
            "isError": False,
        }

    def _tool_memory_reflect(self, args: Mapping[str, Any]) -> dict[str, Any]:
        raw_query = args.get("query")
        if not isinstance(raw_query, str) or not raw_query.strip():
            raise JSONRPCError(-32602, "'query' must be a non-empty string")
        query = raw_query.strip()

        raw_project = args.get("project_id")
        project_id = (
            str(raw_project).strip()
            if isinstance(raw_project, str) and raw_project.strip()
            else None
        )

        cfg, client, cfg_status = self._get_hindsight_client()
        if client is None or cfg is None:
            local_hits = self._search_local_db(query, project_id, 5)
            payload = {
                "query": query,
                "project_id": project_id,
                "status": "fallback_local",
                "remote_status": f"unavailable:{cfg_status}",
                "reflection": "",
                "local_context": local_hits,
            }
            return {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                "isError": False,
            }

        target_bank = _select_target_bank(cfg, project_id)
        try:
            reflection_text = client.call_tool(target_bank, "reflect", {"query": query})
            payload = {
                "query": query,
                "project_id": project_id,
                "status": "ok",
                "remote_status": "ok",
                "reflection": reflection_text,
            }
        except Exception as exc:
            local_hits = self._search_local_db(query, project_id, 5)
            payload = {
                "query": query,
                "project_id": project_id,
                "status": "fallback_local",
                "remote_status": f"degraded:{_safe_error_summary(exc)}",
                "reflection": "",
                "local_context": local_hits,
            }
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
            "isError": False,
        }

    def _tool_memory_status(self, args: Mapping[str, Any]) -> dict[str, Any]:
        del args
        events_count = 0
        observations_count = 0
        db_ready = False
        if self.memory_db_path.is_file():
            try:
                with closing(sqlite3.connect(str(self.memory_db_path), timeout=3.0)) as conn:
                    tables = {
                        str(r[0])
                        for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table';"
                        ).fetchall()
                    }
                    if "memory_events" in tables:
                        events_count = int(
                            conn.execute("SELECT COUNT(*) FROM memory_events;").fetchone()[0]
                        )
                    if "observations" in tables:
                        observations_count = int(
                            conn.execute("SELECT COUNT(*) FROM observations;").fetchone()[0]
                        )
                    db_ready = True
            except sqlite3.Error:
                db_ready = False

        outbox_counts = self.outbox.counts()
        hs_mode, hs_reason, cfg, client = self.get_hindsight_mode()
        try:
            from memory.compaction import compaction_status as _compaction_status  # type: ignore
            compaction_info = _compaction_status(self.memory_db_path.parent)
        except Exception as exc:
            compaction_info = {
                "count": None,
                "limit": 100_000,
                "error": str(exc),
                "recovery_hint": "請執行 scripts/journal_compact.py --repair-set --confirm repair-set 以從壓縮紀錄（compaction_ledger.jsonl）重建已壓縮集合",
                "ledger_entries": None,
                "ledger_valid": False,
                "ledger_error": str(exc),
            }
        status_payload = {
            "version": PROXY_VERSION,
            "db_ready": db_ready,
            "local_events_count": events_count,
            "local_observations_count": observations_count,
            "outbox_pending": outbox_counts["pending"],
            "outbox_synced": outbox_counts["synced"],
            "outbox_failed": outbox_counts["failed"],
            "hindsight_mode": hs_mode,
            "hindsight_reason": hs_reason,
            "hindsight_configured": client is not None and cfg is not None,
            "hindsight_status": hs_reason,
            "p2p_error": self.p2p.last_error if self.p2p.last_error in ("vector_clock_corrupt", "manifest_unstable") else None,
            "p2p_source_unreadable": getattr(self.p2p, "source_unreadable", {"count": 0, "files": [], "truncated": False, "last_scan_at": None}),
            "p2p_listening": self.p2p.is_listening,
            "p2p_outdated_peers": self.p2p.outdated_peers(),
            "p2p_sync_port": self.p2p.sync_port,
            "p2p_groups_count": self.p2p.groups_count(),
            "last_sync_at": self.p2p.last_sync_at,
            "storage": self._notes.storage_stats(self.memory_db_path),
            "compaction": compaction_info,
        }
        return {
            "content": [
                {"type": "text", "text": json.dumps(status_payload, ensure_ascii=False, indent=2)}
            ],
            "isError": False,
        }

    def _tool_memory_sync(self, args: Mapping[str, Any]) -> dict[str, Any]:
        raw_group = args.get("key_group")
        key_group: Optional[str] = None
        if raw_group is not None:
            if not isinstance(raw_group, str):
                raise JSONRPCError(-32602, "'key_group' must be a string")
            key_group = raw_group.strip() or None

        raw_peer = args.get("peer")
        peer: Optional[str] = None
        if raw_peer is not None:
            if not isinstance(raw_peer, str):
                raise JSONRPCError(-32602, "'peer' must be a string")
            peer = raw_peer.strip() or None

        dry_run = bool(args.get("dry_run", False))
        full_rescan = args.get("full_rescan", False)
        if not isinstance(full_rescan, bool):
            raise JSONRPCError(-32602, "'full_rescan' must be a boolean")
        raw_bg = args.get("background", False)
        if not isinstance(raw_bg, bool):
            raise JSONRPCError(-32602, "'background' must be a boolean")
        raw_timeout = args.get("timeout", 3.0)
        if isinstance(raw_timeout, bool):
            raise JSONRPCError(-32602, "'timeout' must be a number")
        try:
            timeout = float(raw_timeout)
        except (TypeError, ValueError) as exc:
            raise JSONRPCError(-32602, "'timeout' must be a number") from exc
        timeout = max(0.2, min(timeout, 30.0))

        report = self.sync_jobs.run(
            {"key_group": key_group, "peer": peer, "dry_run": dry_run, "timeout": timeout, "full_rescan": full_rescan},
            background=raw_bg,
        )
        # content[0] 維持完整 JSON（既有客戶端相容，另含 progress 欄位）；content[1] 為給人看的 ASCII 進度摘要。
        if raw_bg or "progress" not in report:
            progress = render_sync_progress(report) if not raw_bg else self._background_notice(report)
        else:
            progress = report["progress"]
        report = {**report, "progress": progress}
        return {
            "content": [
                {"type": "text", "text": json.dumps(report, ensure_ascii=False, indent=2)},
                {"type": "text", "text": progress},
            ],
            "isError": False,
        }

    @staticmethod
    def _background_notice(report: Mapping[str, Any]) -> str:
        snap = report.get("status") if isinstance(report.get("status"), dict) else {}
        if report.get("ok") is False:
            return tr(f"背景同步未啟動（{snap.get('error') or report.get('error') or 'unknown'}）", f"Background sync not started ({snap.get('error') or report.get('error') or 'unknown'})")
        head = tr("背景同步已開始", "Background sync started") if report.get("started") else tr("已有同步進行中（未重複啟動）", "A sync is already running (not started again)")
        return f"{head}\n{snap.get('bar', '')}  {snap.get('stage_label', '')}\n" + tr("用 memory_sync_status 或 scripts/sync_watch.py 查看即時進度", "Use memory_sync_status or scripts/sync_watch.py for live progress")

    def _tool_memory_sync_status(self, args: Mapping[str, Any]) -> dict[str, Any]:
        st = self.sync_jobs.status()
        snap = st["progress"]
        if snap["state"] == "idle":
            human = tr("目前沒有進行中的同步，也沒有最近的同步紀錄", "No sync is running and there is no recent sync record")
        else:
            tail = {"running": tr("進行中", "running"), "done": tr("完成", "done"), "failed": tr(f"失敗（{snap['error']}）", f"failed ({snap['error']})"),
                    "partial": tr(f"部分未完成（{snap['error']}）", f"partially incomplete ({snap['error']})")}[snap["state"]]
            human = f"{snap['bar']}  {snap['stage_label']}  {tail}  {snap['elapsed_s']}s"
            last = st.get("last_report")
            if snap["state"] != "running" and last:
                human += "\n" + last["progress_text"]
        return {
            "content": [
                {"type": "text", "text": json.dumps(st, ensure_ascii=False, indent=2)},
                {"type": "text", "text": human},
            ],
            "isError": False,
        }

    @staticmethod
    def _resolve_project_dir(raw_root: Any) -> Path:
        if not isinstance(raw_root, str) or not raw_root.strip():
            raise JSONRPCError(-32602, "'project_root' must be a non-empty string")
        p = Path(raw_root.strip()).expanduser()
        if p.is_symlink():
            raise JSONRPCError(-32602, f"Refusing symlink project_root: {p}")
        if not p.is_dir():
            raise JSONRPCError(-32602, f"project_root directory does not exist: {p}")
        return p.resolve()

    def _tool_project_health(self, args: Mapping[str, Any]) -> dict[str, Any]:
        project_dir = self._resolve_project_dir(args.get("project_root"))
        required = ("init.sh", "init.py", "feature_list.json", "progress.md", HERDR_HANDOFF_REL)
        present = [name for name in required if (project_dir / name).exists()]
        missing = [name for name in required if not (project_dir / name).exists()]
        matcher = AgentIgnoreMatcher(self.agents_home, project_root=project_dir)
        payload = {
            "ok": True,
            "project_root": str(project_dir),
            "present": present,
            "missing": missing,
            "has_project_agentignore": (project_dir / ".agentignore").is_file(),
            "global_agentignore_rules": matcher.global_rule_count,
            "project_agentignore_rules": matcher.project_rule_count,
        }
        raw_pid = args.get("project_id")
        index_project = raw_pid.strip() if isinstance(raw_pid, str) and raw_pid.strip() else project_dir.name
        notes_mod = getattr(self, "_notes", None)
        db_path = getattr(self, "memory_db_path", None)
        if notes_mod is not None:
            payload["memory_project_id"] = index_project
            payload["memory_index"] = ""
        if notes_mod is not None and db_path is not None and db_path.is_file():
            try:
                with closing(sqlite3.connect(f"file:{self.memory_db_path}?mode=ro", uri=True, timeout=5.0)) as conn:
                    idx = notes_mod.build_memory_index(conn, index_project, getattr(self, "_access", None))
                payload["memory_index"] = "\n".join(idx["lines"])
                payload["memory_index_meta"] = {k: idx[k] for k in ("bytes", "verified_total", "truncated", "hint")}
            except sqlite3.Error:
                pass
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
            "isError": False,
        }

    def _tool_project_scaffold(self, args: Mapping[str, Any]) -> dict[str, Any]:
        project_dir = self._resolve_project_dir(args.get("project_root"))
        dry_run = bool(args.get("dry_run", False))
        templates: dict[str, tuple[str, bool]] = {
            "init.sh": (
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "echo \"[init] Verifying project scaffold in $(pwd)\"\n"
                "for f in progress.md feature_list.json init.py; do\n"
                "  test -f \"$f\" || { echo \"Missing $f\" >&2; exit 1; }\n"
                "done\n"
                "echo \"[init] OK\"\n",
                True,
            ),
            "init.py": (
                "#!/usr/bin/env python3\n"
                "from pathlib import Path\n\n"
                "root = Path(__file__).resolve().parent\n"
                "missing = [f for f in ('progress.md', 'feature_list.json') if not (root / f).is_file()]\n"
                "if missing:\n"
                "    raise SystemExit(f'Missing scaffold files: {missing}')\n"
                "print('[init.py] OK')\n",
                False,
            ),
            "feature_list.json": (
                json.dumps({"features": []}, indent=2) + "\n",
                False,
            ),
            "progress.md": (
                "# Project Progress\n\n- Status: initialized\n",
                False,
            ),
        }
        created: list[str] = []
        existing: list[str] = []
        for fname, (content, is_exec) in templates.items():
            target = project_dir / fname
            if target.exists() or target.is_symlink():
                existing.append(fname)
                continue
            created.append(fname)
            if not dry_run:
                tmp = target.with_name(f".{fname}.tmp")
                tmp.write_text(content, encoding="utf-8")
                os.replace(tmp, target)
                if is_exec and os.name != "nt":
                    os.chmod(target, 0o755)
        # 交接檔 docs/handoff.md：預設建立通用範本，讓不同 AI 助理互相接手；herdr=true 時改用 Herdr 多代理範本。
        made, had, gitignore_updated = _ensure_herdr_handoff(
            project_dir, dry_run=dry_run,
            template=None if args.get("herdr") is True else HANDOFF_TEMPLATE,
        )
        if made:
            created.append(HERDR_HANDOFF_REL)
        elif had:
            existing.append(HERDR_HANDOFF_REL)
        payload = {
            "ok": True,
            "project_root": str(project_dir),
            "dry_run": dry_run,
            "created": created,
            "existing": existing,
            "gitignore_updated": gitignore_updated,
        }
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
            "isError": False,
        }

    def _tool_agentignore_check(self, args: Mapping[str, Any]) -> dict[str, Any]:
        raw_paths = args.get("paths")
        if not isinstance(raw_paths, list) or not all(isinstance(x, str) for x in raw_paths):
            raise JSONRPCError(-32602, "'paths' must be a list of strings")
        raw_root = args.get("project_root")
        proj_dir: Optional[Path] = None
        if raw_root is not None:
            proj_dir = self._resolve_project_dir(raw_root)
        matcher = AgentIgnoreMatcher(self.agents_home, project_root=proj_dir)
        results = []
        for p in raw_paths:
            ignored, matched_rule = matcher.check_path(p)
            results.append({"path": p, "ignored": ignored, "matched_rule": matched_rule})
        payload = {
            "ok": True,
            "global_rules": matcher.global_rule_count,
            "project_rules": matcher.project_rule_count,
            "results": results,
        }
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
            "isError": False,
        }

    # --- JSON-RPC 2.0 Dispatcher ---

    def handle_jsonrpc_message(self, msg: Any) -> Optional[dict[str, Any]]:
        """Process one JSON-RPC 2.0 object. Returns None for notifications."""
        if not isinstance(msg, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }

        req_id = msg.get("id")
        is_notification = "id" not in msg
        method = msg.get("method")
        if msg.get("jsonrpc") != "2.0" or not isinstance(method, str) or not method:
            if is_notification:
                return None
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 Request"},
            }

        params = msg.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            if is_notification:
                return None
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }

        if method == "notifications/initialized" or (
            is_notification and method.startswith("notifications/")
        ):
            return None

        try:
            if method == "initialize":
                requested_ver = params.get("protocolVersion")
                protocol_ver = (
                    requested_ver
                    if isinstance(requested_ver, str) and requested_ver in SUPPORTED_PROTOCOL_VERSIONS
                    else DEFAULT_PROTOCOL_VERSION
                )
                result: dict[str, Any] = {
                    "protocolVersion": protocol_ver,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "memory-mcp-proxy", "version": PROXY_VERSION},
                    "instructions": PROXY_INSTRUCTIONS,
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOL_DEFINITIONS}
            elif method == "tools/call":
                tool_name = params.get("name")
                if not isinstance(tool_name, str) or not tool_name:
                    raise JSONRPCError(-32602, "Missing or invalid tool name")
                if tool_name in VETOED_TOOLS:
                    raise JSONRPCError(
                        -32601,
                        f"Autonomous Local Veto: tool '{tool_name}' is forbidden on this proxy.",
                    )
                if tool_name not in ALLOWED_TOOLS:
                    raise JSONRPCError(
                        -32601,
                        f"Unknown or disallowed tool '{tool_name}'.",
                    )
                tool_args = params.get("arguments")
                if tool_args is None:
                    tool_args = {}
                elif not isinstance(tool_args, dict):
                    raise JSONRPCError(-32602, "Tool 'arguments' must be an object")

                _hb = getattr(self, "p2p", None)
                if _hb is not None and tool_name in ("memory_retain", "memory_forget", "memory_recall", "memory_reflect"):
                    _hb.note_memory_op()  # 心跳同步讓路，避免干擾記憶工作
                if tool_name == "memory_retain":
                    result = self._tool_memory_retain(tool_args)
                    if _hb is not None and not result.get("isError"):
                        _hb.note_local_change()  # 新寫入：防抖後推送給其他設備
                elif tool_name == "memory_forget":
                    result = self._tool_memory_forget(tool_args)
                    if _hb is not None and not result.get("isError"):
                        _hb.note_local_change()
                elif tool_name == "memory_recall":
                    result = self._tool_memory_recall(tool_args)
                elif tool_name == "memory_reflect":
                    result = self._tool_memory_reflect(tool_args)
                elif tool_name == "memory_sync_status":
                    result = self._tool_memory_sync_status(tool_args)
                elif tool_name == "memory_sync":
                    result = self._tool_memory_sync(tool_args)
                elif tool_name == "project_scaffold":
                    result = self._tool_project_scaffold(tool_args)
                elif tool_name == "project_health":
                    result = self._tool_project_health(tool_args)
                elif tool_name == "agentignore_check":
                    result = self._tool_agentignore_check(tool_args)
                elif tool_name == "memory_verify":
                    result = self._tool_memory_verify(tool_args)
                    if _hb is not None and not result.get("isError"):
                        _hb.note_local_change()
                elif tool_name == "memory_consolidate":
                    result = self._tool_memory_consolidate(tool_args)
                else:
                    result = self._tool_memory_status(tool_args)
            else:
                raise JSONRPCError(-32601, f"Method not found: {method}")
        except JSONRPCError as exc:
            if is_notification:
                return None
            err_obj: dict[str, Any] = {"code": exc.code, "message": exc.message}
            if exc.data is not None:
                err_obj["data"] = exc.data
            return {"jsonrpc": "2.0", "id": req_id, "error": err_obj}
        except Exception as exc:
            if is_notification:
                return None
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": _safe_error_summary(exc)},
            }

        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _safe_json_list(raw: Any) -> list[str]:
    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(x) for x in parsed]
    except Exception:
        pass
    return []


class MCPProxyHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[http.server.BaseHTTPRequestHandler],
        *,
        service: MemoryProxyService,
        bearer_token: str,
        bind_host: str,
    ) -> None:
        self.address_family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
        super().__init__(server_address, RequestHandlerClass)
        self.service = service
        self.bearer_token = bearer_token
        self.bind_host = bind_host
        actual_port = self.server_address[1]
        self.service.bind_label = (
            f"[{bind_host}]:{actual_port}" if ":" in bind_host else f"{bind_host}:{actual_port}"
        )


class MCPProxyRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: MCPProxyHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Never log request lines, headers, or tokens.
        return

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        extra_headers: Optional[dict[str, str]] = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status: int, *, extra_headers: Optional[dict[str, str]] = None) -> None:
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _check_security_gates(self) -> bool:
        """Enforce Host allowlist and reject any Origin header (DNS rebinding guard)."""
        if "Origin" in self.headers:
            self._send_json(403, {"error": "forbidden_origin"})
            return False

        host_header = self.headers.get("Host")
        if not host_header:
            self._send_json(403, {"error": "forbidden_host"})
            return False

        port = self.server.server_address[1]
        allowed_hosts = {
            "127.0.0.1",
            f"127.0.0.1:{port}",
            "localhost",
            f"localhost:{port}",
        }
        if self.server.bind_host == "::1":
            allowed_hosts.add("[::1]")
            allowed_hosts.add(f"[::1]:{port}")

        if host_header.strip().lower() not in allowed_hosts:
            self._send_json(403, {"error": "forbidden_host"})
            return False
        return True

    def _check_bearer_auth(self) -> bool:
        auth = self.headers.get("Authorization")
        if not isinstance(auth, str) or " " not in auth:
            self._send_json(
                401,
                {"error": "unauthorized"},
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
            return False
        scheme, token = auth.split(" ", 1)
        if scheme.lower() != "bearer" or not hmac.compare_digest(token, self.server.bearer_token):
            self._send_json(
                401,
                {"error": "unauthorized"},
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
            return False
        return True

    def do_GET(self) -> None:
        if not self._check_security_gates():
            return
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            self._send_json(200, self.server.service.health_summary())
            return
        if path == "/sync-status":
            public = dict(self.server.service.sync_jobs.status()["progress"])
            public.pop("group", None)  # 無權杖路由不回群組名；錯誤碼已在 SyncProgress 內去敏
            self._send_json(200, public)
            return
        if path == "/mcp":
            if not self._check_bearer_auth():
                return
            self._send_json(
                405,
                {"error": "method_not_allowed"},
                extra_headers={"Allow": "POST, DELETE"},
            )
            return
        self._send_json(404, {"error": "not_found"})

    def do_DELETE(self) -> None:
        if not self._check_security_gates():
            return
        path = urllib.parse.urlsplit(self.path).path
        if path != "/mcp":
            self._send_json(404, {"error": "not_found"})
            return
        if not self._check_bearer_auth():
            return
        self._send_empty(204)

    def do_POST(self) -> None:
        if not self._check_security_gates():
            return
        path = urllib.parse.urlsplit(self.path).path
        if path != "/mcp":
            self._send_json(404, {"error": "not_found"})
            return
        if not self._check_bearer_auth():
            return

        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            self.close_connection = True
            self._send_json(
                400,
                {"error": "chunked_encoding_not_supported"},
                extra_headers={"Connection": "close"},
            )
            return

        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self.close_connection = True
            self._send_json(
                400,
                {"error": "content_length_required"},
                extra_headers={"Connection": "close"},
            )
            return
        try:
            content_length = int(raw_len.strip())
        except ValueError:
            self.close_connection = True
            self._send_json(
                400,
                {"error": "invalid_content_length"},
                extra_headers={"Connection": "close"},
            )
            return
        if content_length < 0:
            self.close_connection = True
            self._send_json(
                400,
                {"error": "invalid_content_length"},
                extra_headers={"Connection": "close"},
            )
            return
        if content_length > MAX_REQUEST_BODY_BYTES:
            self.close_connection = True
            self._send_json(
                413,
                {"error": "payload_too_large"},
                extra_headers={"Connection": "close"},
            )
            return

        raw_body = self.rfile.read(content_length)
        if len(raw_body) != content_length:
            self._send_json(400, {"error": "incomplete_body"})
            return

        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                },
            )
            return

        if isinstance(parsed, list):
            if not parsed:
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Invalid Request"},
                    },
                )
                return
            responses = []
            for item in parsed:
                resp = self.server.service.handle_jsonrpc_message(item)
                if resp is not None:
                    responses.append(resp)
            if not responses:
                self._send_empty(202)
                return
            self._send_json(200, responses)
            return

        resp = self.server.service.handle_jsonrpc_message(parsed)
        if resp is None:
            self._send_empty(202)
            return
        self._send_json(200, resp)

    def do_PUT(self) -> None:
        if not self._check_security_gates():
            return
        self._send_json(405, {"error": "method_not_allowed"})


def create_http_server(
    *,
    host: str,
    port: int,
    agents_home: Path,
    start_worker: bool = True,
    start_p2p: bool = False,
    p2p_discovery_port: int = DEFAULT_P2P_DISCOVERY_PORT,
    p2p_sync_port: int = DEFAULT_P2P_SYNC_PORT,
    p2p_auto_interval: float = DEFAULT_P2P_AUTO_INTERVAL,
) -> MCPProxyHTTPServer:
    validated_host = validate_loopback_host(host)
    token = ensure_bearer_token(agents_home)
    bind_label = f"[{validated_host}]:{port}" if ":" in validated_host else f"{validated_host}:{port}"
    service = MemoryProxyService(
        agents_home,
        bind_label=bind_label,
        start_worker=start_worker,
        start_p2p=start_p2p,
        p2p_discovery_port=p2p_discovery_port,
        p2p_sync_port=p2p_sync_port,
        p2p_auto_interval=p2p_auto_interval,
    )
    try:
        return MCPProxyHTTPServer(
            (validated_host, port),
            MCPProxyRequestHandler,
            service=service,
            bearer_token=token,
            bind_host=validated_host,
        )
    except Exception:
        service.close()
        raise


def run_stdio_loop(service: MemoryProxyService) -> int:
    try:
        for line in sys.stdin:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
                sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                continue
            resp = service.handle_jsonrpc_message(parsed)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    finally:
        service.close()
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Pure-stdlib local Memory MCP Proxy")
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help="Loopback bind host (127.0.0.1 or ::1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (default: MEMORY_MCP_PROXY_PORT or 49210)",
    )
    parser.add_argument("--agents-home", default=None, help="Override ~/.agents directory")
    parser.add_argument(
        "--transport",
        choices=("http", "stdio"),
        default="http",
        help="Transport mode",
    )
    parser.add_argument(
        "--p2p-discovery-port",
        type=int,
        default=DEFAULT_P2P_DISCOVERY_PORT,
        help="Passive LAN P2P UDP discovery port (default 49200)",
    )
    parser.add_argument(
        "--p2p-sync-port",
        type=int,
        default=DEFAULT_P2P_SYNC_PORT,
        help="Passive LAN P2P TCP sync port (default 49201)",
    )
    parser.add_argument(
        "--p2p-auto-interval",
        type=float,
        default=DEFAULT_P2P_AUTO_INTERVAL,
        help="Background P2P auto-sync interval seconds (default 120, 0 disables auto loop)",
    )
    parser.add_argument(
        "--disable-p2p",
        action="store_true",
        help="Disable background P2P UDP/TCP listener",
    )
    parser.add_argument("--version", action="store_true", help="Print proxy version and exit")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.version:
        print(PROXY_VERSION)
        return 0

    try:
        host = validate_loopback_host(args.host)
        port = resolve_port(args.port)
        agents_home = resolve_agents_home(args.agents_home)
    except Exception as exc:
        print(f"[memory-mcp-proxy] Startup error: {exc}", file=sys.stderr)
        return 2

    if args.transport == "stdio":
        try:
            service = MemoryProxyService(
                agents_home,
                bind_label="stdio",
                start_worker=True,
                start_p2p=False,
                p2p_discovery_port=args.p2p_discovery_port,
                p2p_sync_port=args.p2p_sync_port,
                p2p_auto_interval=args.p2p_auto_interval,
            )
        except Exception as exc:
            print(f"[memory-mcp-proxy] Startup error: {exc}", file=sys.stderr)
            return 2
        return run_stdio_loop(service)

    try:
        httpd = create_http_server(
            host=host,
            port=port,
            agents_home=agents_home,
            start_worker=True,
            start_p2p=not args.disable_p2p,
            p2p_discovery_port=args.p2p_discovery_port,
            p2p_sync_port=args.p2p_sync_port,
            p2p_auto_interval=args.p2p_auto_interval,
        )
    except Exception as exc:
        print(f"[memory-mcp-proxy] Startup error: {exc}", file=sys.stderr)
        return 2

    def _handle_signal(signum: int, frame: Any) -> None:
        del signum, frame
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    try:
        httpd.serve_forever(poll_interval=0.25)
    finally:
        httpd.server_close()
        httpd.service.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
