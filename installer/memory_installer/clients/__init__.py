"""四個客戶端接線與全域政策匯入 adapter（INST-02：D37、D38、D39）。"""

from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..fs_ops import atomic_write_bytes, atomic_write_text, mkdir_safe, read_file_once, resolve_checked_path
from ..policy import PolicyViolationError, assert_no_symlink_components, is_link_or_reparse

KNOWN_CLIENTS = ("claude", "codex", "gemini", "antigravity")
CLIENT_INSTRUCTION_MAP = (
    ("claude", ".claude", "CLAUDE.md"),
    ("codex", ".codex", "AGENTS.md"),
    ("gemini", ".gemini", "GEMINI.md"),
)

POLICY_IMPORT_BEGIN = "<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->"
POLICY_IMPORT_END = "<!-- END MEMORY_MCP_POLICY_IMPORT -->"
MCP_SERVER_NAME = "memory-mcp-proxy"
CODEX_TABLE_NAME = "memory_mcp_proxy"

_CODEX_TABLE_HEADER_RE = re.compile(r"(?m)^\[mcp_servers\.memory_mcp_proxy(?:\.[^\]]+)?\]\s*$")
_TOKEN_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _format_agents_import_path(agents_home: Path) -> str:
    target = agents_home / "AGENTS.md"
    if os.name == "nt":
        return str(target).replace("/", "\\")
    return str(target)


def _upsert_policy_import_block(raw_text: str, agents_home: Path) -> Tuple[str, str]:
    import_ref = _format_agents_import_path(agents_home)
    block = (
        f"{POLICY_IMPORT_BEGIN}\n"
        f"@{import_ref}\n"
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
    if f"@{import_ref}" in normalized or "@~/.agents/AGENTS.md" in normalized:
        return normalized, "unchanged"
    sep = "" if (not normalized or normalized.endswith("\n\n")) else ("\n" if normalized.endswith("\n") else "\n\n")
    return normalized + sep + block + "\n", "appended"


def _resolve_in_home_target(path: Path, *, home_dir: Path) -> Path:
    """D37/D38：將符號連結／重解析點解析到實檔；若指向家目錄外則拒絕。"""
    home_resolved = home_dir.resolve()
    if is_link_or_reparse(path):
        resolved = path.resolve()
        try:
            resolved.relative_to(home_resolved)
        except ValueError as exc:
            raise PolicyViolationError(f"符號連結／重解析點指向家目錄外，拒絕存取: {path} -> {resolved}") from exc
        if is_link_or_reparse(resolved):
            raise PolicyViolationError(f"解析後仍為連結，拒絕存取: {resolved}")
        return resolved
    assert_no_symlink_components(path, anchor=home_dir)
    return path


def resolve_skills_targets(home_dir: Path) -> List[Path]:
    """D39：解析各客戶端 skills 目錄連結並去重（實檔必須位於家目錄內）。"""
    home_dir = resolve_checked_path(home_dir)
    candidates = (
        home_dir / ".claude" / "skills",
        home_dir / ".codex" / "skills",
        home_dir / ".gemini" / "skills",
        home_dir / ".gemini" / "config" / "skills",
    )
    seen: set[Path] = set()
    targets: List[Path] = []
    for cand in candidates:
        if not cand.exists() and not is_link_or_reparse(cand):
            continue
        try:
            real = _resolve_in_home_target(cand, home_dir=home_dir)
        except PolicyViolationError:
            continue
        if real.is_dir() and real not in seen:
            seen.add(real)
            targets.append(real)
    return targets


def _detect_json_indent(raw_text: str) -> Any:
    for ln in raw_text.splitlines():
        if ln.startswith("\t"):
            return "\t"
        stripped = ln.lstrip(" ")
        spaces = len(ln) - len(stripped)
        if spaces in (2, 4):
            return spaces
    return 2


def _read_json_config(
    path: Path,
    *,
    home_dir: Path,
) -> Tuple[Optional[Dict[str, Any]], Any, str]:
    """回傳 (parsed_dict_or_none, indent, parse_state: 'missing'|'empty'|'invalid'|'ok')。"""
    if not path.exists() and not is_link_or_reparse(path):
        return None, 2, "missing"
    real = _resolve_in_home_target(path, home_dir=home_dir)
    if not real.is_file():
        return None, 2, "invalid"
    raw_bytes, _ = read_file_once(real, anchor=home_dir)
    if len(raw_bytes) == 0 or not raw_bytes.strip():
        return None, 2, "empty"
    try:
        text = raw_bytes.decode("utf-8")
        data = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, 2, "invalid"
    if not isinstance(data, dict):
        return None, 2, "invalid"
    return data, _detect_json_indent(text), "ok"


def _expected_url(port: int) -> str:
    return f"http://127.0.0.1:{port}/mcp"


def _auth_header_matches(headers: Any, *, token: Optional[str]) -> Tuple[bool, str]:
    if not isinstance(headers, dict):
        return False, "missing_headers"
    auth = headers.get("Authorization")
    if not isinstance(auth, str) or not auth.startswith("Bearer "):
        return False, "missing_bearer_auth"
    bearer_val = auth[len("Bearer "):].strip()
    if not bearer_val:
        return False, "empty_bearer_token"
    if token is None:
        return True, "shape_ok"
    if hmac.compare_digest(bearer_val, token):
        return True, "token_ok"
    return False, "token_mismatch"


def _probe_json_mcp_entry(
    data: Optional[Dict[str, Any]],
    parse_state: str,
    *,
    url_key: str,
    port: int,
    token: Optional[str],
) -> str:
    if parse_state == "missing":
        return "missing"
    if parse_state in ("empty", "invalid"):
        return "indeterminate"
    assert data is not None
    servers = data.get("mcpServers")
    if servers is None:
        return "missing"
    if not isinstance(servers, dict):
        return "indeterminate"
    entry = servers.get(MCP_SERVER_NAME)
    if entry is None:
        return "missing"
    if not isinstance(entry, dict):
        return "mismatch"
    if entry.get(url_key) != _expected_url(port):
        return "mismatch"
    ok_auth, _ = _auth_header_matches(entry.get("headers"), token=token)
    return "wired" if ok_auth else "mismatch"


def _probe_instruction(
    inst_file: Path,
    *,
    home_dir: Path,
    agents_home: Path,
) -> Tuple[str, Optional[Path]]:
    if not inst_file.exists() and not is_link_or_reparse(inst_file):
        return "missing", inst_file
    try:
        real = _resolve_in_home_target(inst_file, home_dir=home_dir)
    except PolicyViolationError:
        return "indeterminate", None
    if not real.is_file():
        return "indeterminate", real
    raw_bytes, _ = read_file_once(real, anchor=home_dir)
    text = raw_bytes.decode("utf-8", errors="ignore")
    _, st = _upsert_policy_import_block(text, agents_home)
    return ("wired" if st == "unchanged" else "missing"), real


def _read_codex_toml(path: Path, *, home_dir: Path) -> Tuple[Optional[Dict[str, Any]], str, str]:
    """回傳 (parsed_dict_or_none, raw_text, parse_state: 'missing'|'empty'|'invalid'|'ok')。"""
    if not path.exists() and not is_link_or_reparse(path):
        return None, "", "missing"
    real = _resolve_in_home_target(path, home_dir=home_dir)
    if not real.is_file():
        return None, "", "invalid"
    raw_bytes, _ = read_file_once(real, anchor=home_dir)
    if len(raw_bytes) == 0 or not raw_bytes.strip():
        return None, "", "empty"
    try:
        text = raw_bytes.decode("utf-8")
        data = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None, "", "invalid"
    return data, text, "ok"


def _probe_codex_mcp(
    data: Optional[Dict[str, Any]],
    parse_state: str,
    *,
    port: int,
    token: Optional[str],
) -> str:
    if parse_state == "missing":
        return "missing"
    if parse_state == "empty":
        return "missing"
    if parse_state == "invalid":
        return "indeterminate"
    assert data is not None
    servers = data.get("mcp_servers")
    if servers is None:
        return "missing"
    if not isinstance(servers, dict):
        return "indeterminate"
    entry = servers.get(CODEX_TABLE_NAME)
    if entry is None:
        return "missing"
    if not isinstance(entry, dict):
        return "mismatch"
    if entry.get("url") != _expected_url(port):
        return "mismatch"
    ok_auth, _ = _auth_header_matches(entry.get("http_headers"), token=token)
    return "wired" if ok_auth else "mismatch"


def _render_codex_table(*, port: int, token: str, nl: str = "\n") -> str:
    return (
        f"[mcp_servers.{CODEX_TABLE_NAME}]{nl}"
        f'url = "{_expected_url(port)}"{nl}'
        f"{nl}"
        f"[mcp_servers.{CODEX_TABLE_NAME}.http_headers]{nl}"
        f'Authorization = "Bearer {token}"{nl}'
    )


def _edit_codex_toml_text(raw_text: str, *, port: int, token: str) -> str:
    """D39：僅針對 [mcp_servers.memory_mcp_proxy] 做文字層級編輯，其餘位元組不動；寫入前以 tomllib 驗證。"""
    nl = "\r\n" if "\r\n" in raw_text else "\n"
    new_block = _render_codex_table(port=port, token=token, nl=nl)
    lines = raw_text.splitlines(keepends=True)

    # 尋找所有 memory_mcp_proxy 相關區段（含子表）
    ranges: List[Tuple[int, int]] = []
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped in (f"[mcp_servers.{CODEX_TABLE_NAME}]", f"[mcp_servers.{CODEX_TABLE_NAME}.http_headers]"):
            start = i
            j = i + 1
            while j < len(lines):
                s_next = lines[j].strip()
                if s_next.startswith("[") and not s_next.startswith(f"[mcp_servers.{CODEX_TABLE_NAME}"):
                    break
                if s_next.startswith("[mcp_servers.") and s_next not in (
                    f"[mcp_servers.{CODEX_TABLE_NAME}]",
                    f"[mcp_servers.{CODEX_TABLE_NAME}.http_headers]",
                ):
                    break
                j += 1
            ranges.append((start, j))
            i = j
        else:
            i += 1

    if len(ranges) > 1:
        # 區段不連續（分散在檔案多處），無法安全以單區段替換
        raise ValueError("Codex config.toml 中的 memory_mcp_proxy 區段分散或重複，無法安全編輯")

    if len(ranges) == 1:
        s_idx, e_idx = ranges[0]
        updated = "".join(lines[:s_idx]) + new_block + ("".join(lines[e_idx:]) if e_idx < len(lines) else "")
    else:
        sep = "" if (not raw_text or raw_text.endswith(nl + nl)) else (nl if raw_text.endswith(nl) else nl + nl)
        updated = raw_text + sep + new_block

    tomllib.loads(updated)
    return updated


def _default_claude_runner(args: Sequence[str], *, home_dir: Optional[Path] = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if home_dir is not None:
        env["HOME"] = str(home_dir)
    return subprocess.run(
        list(args),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=5.0,
        check=False,
    )


def validate_local_token(agents_home: Path) -> Tuple[Optional[str], Optional[str]]:
    """D41：驗證本機 mcp_proxy.token 存在且符合 manage_memory_mcp_proxy.py 產生之 64 位十六進位格式。"""
    tok_path = agents_home / "security" / "mcp_proxy.token"
    if not tok_path.exists() or is_link_or_reparse(tok_path) or not tok_path.is_file():
        return None, "前置條件不足：找不到 mcp_proxy.token，請先讓服務建立權杖"
    raw_bytes, _ = read_file_once(tok_path, anchor=agents_home)
    val = raw_bytes.decode("utf-8", errors="ignore").strip()
    if not val:
        return None, "前置條件不足：mcp_proxy.token 為空，請先讓服務建立有效權杖"
    if not _TOKEN_HEX_RE.fullmatch(val):
        return None, "前置條件不足：mcp_proxy.token 格式不符（需為 64 位十六進位字元），請先讓服務重建權杖"
    return val, None


def _combine_client_status(mcp_status: str, inst_status: str) -> str:
    if mcp_status == "indeterminate" or inst_status == "indeterminate":
        return "indeterminate"
    if mcp_status == "mismatch" or inst_status == "mismatch":
        return "mismatch"
    if mcp_status == "missing" or inst_status == "missing":
        return "missing"
    if mcp_status == "wired" and inst_status == "wired":
        return "wired"
    return "indeterminate"


def probe_clients(
    home_dir: Path,
    agents_home: Path,
    *,
    selected_clients: Optional[Sequence[str]] = None,
    port: int = 49210,
    claude_cli_finder: Optional[Callable[[], Optional[str]]] = None,
    claude_runner: Optional[Callable[[Sequence[str]], subprocess.CompletedProcess[str]]] = None,
) -> Dict[str, Any]:
    """D37/D39：唯讀偵測四個客戶端接線與全域政策匯入狀態（絕不讀取 token 檔）。"""
    home_dir = resolve_checked_path(home_dir)
    agents_home = resolve_checked_path(agents_home)
    selected = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)
    find_claude = claude_cli_finder or (lambda: None if os.environ.get("INST01_DISABLE_CLAUDE_CLI") == "1" else shutil.which("claude"))
    run_claude = claude_runner or (lambda cmd: _default_claude_runner(cmd, home_dir=home_dir))

    detected: List[str] = []
    missing_wiring: List[Dict[str, str]] = []
    indeterminate_clients: List[Dict[str, str]] = []
    details: Dict[str, Dict[str, Any]] = {}

    # 1. Claude Code
    if "claude" in selected:
        cdir = home_dir / ".claude"
        cjson = home_dir / ".claude.json"
        installed = (cdir.is_dir() and not is_link_or_reparse(cdir)) or cjson.is_file()
        if not installed:
            details["claude"] = {"installed": False, "status": "not_installed"}
        else:
            detected.append("claude")
            inst_status, _ = _probe_instruction(cdir / "CLAUDE.md", home_dir=home_dir, agents_home=agents_home)
            claude_bin = find_claude()
            if claude_bin:
                proc = run_claude([claude_bin, "mcp", "get", MCP_SERVER_NAME])
                if proc.returncode == 0 and _expected_url(port) in (proc.stdout or ""):
                    mcp_status = "wired"
                elif proc.returncode == 0:
                    mcp_status = "mismatch"
                else:
                    mcp_status = "missing"
            else:
                data, _, pstate = _read_json_config(cjson, home_dir=home_dir)
                if pstate in ("empty", "invalid"):
                    mcp_status = "indeterminate"
                else:
                    mcp_status = _probe_json_mcp_entry(data, pstate, url_key="url", port=port, token=None)
                    if mcp_status in ("missing", "mismatch"):
                        # D39：沒有 claude CLI 時不直接改寫 .claude.json，標示需手動接線
                        mcp_status = "indeterminate"
            overall = _combine_client_status(mcp_status, inst_status)
            details["claude"] = {
                "installed": True,
                "status": overall,
                "mcp_status": mcp_status,
                "instruction_status": inst_status,
                "has_cli": bool(claude_bin),
                "has_policy_import": inst_status == "wired",
                "manual_wiring_required": (not bool(claude_bin)) and mcp_status == "indeterminate",
            }

    # 2. Codex
    if "codex" in selected:
        cdir = home_dir / ".codex"
        installed = cdir.is_dir() and not is_link_or_reparse(cdir)
        if not installed:
            details["codex"] = {"installed": False, "status": "not_installed"}
        else:
            detected.append("codex")
            inst_status, _ = _probe_instruction(cdir / "AGENTS.md", home_dir=home_dir, agents_home=agents_home)
            data, _, pstate = _read_codex_toml(cdir / "config.toml", home_dir=home_dir)
            mcp_status = _probe_codex_mcp(data, pstate, port=port, token=None)
            overall = _combine_client_status(mcp_status, inst_status)
            details["codex"] = {
                "installed": True,
                "status": overall,
                "mcp_status": mcp_status,
                "instruction_status": inst_status,
                "has_policy_import": inst_status == "wired",
            }

    # 3. Gemini CLI
    if "gemini" in selected:
        gdir = home_dir / ".gemini"
        gs = gdir / "settings.json"
        installed = (gdir.is_dir() and not is_link_or_reparse(gdir)) or gs.is_file()
        if not installed:
            details["gemini"] = {"installed": False, "status": "not_installed"}
        else:
            detected.append("gemini")
            inst_status, _ = _probe_instruction(gdir / "GEMINI.md", home_dir=home_dir, agents_home=agents_home)
            data, _, pstate = _read_json_config(gs, home_dir=home_dir)
            mcp_status = _probe_json_mcp_entry(data, pstate, url_key="httpUrl", port=port, token=None)
            overall = _combine_client_status(mcp_status, inst_status)
            details["gemini"] = {
                "installed": True,
                "status": overall,
                "mcp_status": mcp_status,
                "instruction_status": inst_status,
                "has_policy_import": inst_status == "wired",
            }

    # 4. Antigravity
    if "antigravity" in selected:
        gdir = home_dir / ".gemini"
        cfg_dir = gdir / "config"
        ag_dir = gdir / "antigravity"
        ag_ide_dir = gdir / "antigravity-ide"
        installed = (
            (cfg_dir.is_dir() and not is_link_or_reparse(cfg_dir))
            or (ag_dir.is_dir() and not is_link_or_reparse(ag_dir))
            or (ag_ide_dir.is_dir() and not is_link_or_reparse(ag_ide_dir))
        )
        if not installed:
            details["antigravity"] = {"installed": False, "status": "not_installed"}
        else:
            detected.append("antigravity")
            primary_cfg = cfg_dir / "mcp_config.json"
            fallback_cfg = ag_dir / "mcp_config.json"
            target_cfg = primary_cfg if (primary_cfg.exists() or not fallback_cfg.exists()) else fallback_cfg
            notes: List[str] = []
            ide_cfg = ag_ide_dir / "mcp_config.json"
            if ide_cfg.is_file() and not is_link_or_reparse(ide_cfg) and ide_cfg.stat().st_size == 0:
                notes.append("antigravity-ide/mcp_config.json 為 0 位元組空檔，依規範略過不覆寫")
            try:
                data, _, pstate = _read_json_config(target_cfg, home_dir=home_dir)
                mcp_status = _probe_json_mcp_entry(data, pstate, url_key="url", port=port, token=None)
            except PolicyViolationError:
                mcp_status = "indeterminate"
                notes.append("Antigravity 設定檔連結指向家目錄外，判為無法判定")
            details["antigravity"] = {
                "installed": True,
                "status": mcp_status,
                "mcp_status": mcp_status,
                "notes": notes,
            }

    for name in KNOWN_CLIENTS:
        info = details.get(name)
        if not info or not info.get("installed"):
            continue
        st = info["status"]
        if st in ("missing", "mismatch"):
            missing_wiring.append({"client": name, "reason": st})
        elif st == "indeterminate":
            indeterminate_clients.append({"client": name, "reason": "indeterminate"})

    return {
        "detected": detected,
        "missing_wiring": missing_wiring,
        "indeterminate_clients": indeterminate_clients,
        "needs_repair": len(missing_wiring) > 0,
        "has_indeterminate": len(indeterminate_clients) > 0,
        "skills_targets": [str(p) for p in resolve_skills_targets(home_dir)],
        "token_note": "token 一致性將於套用時核對",
        "details": details,
    }


def plan_clients(
    home_dir: Path,
    agents_home: Path,
    *,
    selected_clients: Optional[Sequence[str]] = None,
    port: int = 49210,
) -> List[Dict[str, str]]:
    """產生客戶端修復／接線計畫清單。"""
    status = probe_clients(home_dir, agents_home, selected_clients=selected_clients, port=port)
    actions: List[Dict[str, str]] = []
    for item in status["missing_wiring"]:
        actions.append({
            "client": item["client"],
            "action": "repair_client_wiring",
            "reason": item["reason"],
        })
    return actions


def collect_client_write_targets(
    home_dir: Path,
    agents_home: Path,
    *,
    selected_clients: Optional[Sequence[str]] = None,
) -> List[Tuple[Path, str]]:
    """收集可能寫入的既有或新建客戶端檔案（已解析家目錄內連結並去重），供事前備份與快照使用。"""
    home_dir = resolve_checked_path(home_dir)
    selected = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)
    candidates: List[Tuple[Path, str]] = []
    if "claude" in selected and ((home_dir / ".claude").is_dir() or (home_dir / ".claude.json").is_file()):
        candidates.append((home_dir / ".claude" / "CLAUDE.md", "clients/claude_CLAUDE.md"))
    if "codex" in selected and (home_dir / ".codex").is_dir():
        candidates.append((home_dir / ".codex" / "AGENTS.md", "clients/codex_AGENTS.md"))
        candidates.append((home_dir / ".codex" / "config.toml", "clients/codex_config.toml"))
    if "gemini" in selected and ((home_dir / ".gemini").is_dir() or (home_dir / ".gemini" / "settings.json").is_file()):
        candidates.append((home_dir / ".gemini" / "GEMINI.md", "clients/gemini_GEMINI.md"))
        candidates.append((home_dir / ".gemini" / "settings.json", "clients/gemini_settings.json"))
    if "antigravity" in selected:
        gdir = home_dir / ".gemini"
        if (gdir / "config").is_dir() or (gdir / "antigravity").is_dir():
            cfg = gdir / "config" / "mcp_config.json"
            fb = gdir / "antigravity" / "mcp_config.json"
            if cfg.exists() or not fb.exists():
                candidates.append((cfg, "clients/antigravity_mcp_config.json"))
            else:
                candidates.append((fb, "clients/antigravity_mcp_config.json"))

    seen: set[Path] = set()
    resolved_list: List[Tuple[Path, str]] = []
    for raw_p, rel_bak in candidates:
        try:
            real_p = _resolve_in_home_target(raw_p, home_dir=home_dir)
        except PolicyViolationError:
            # 仍保留原路徑讓 apply_clients 明確拒絕並回滾
            resolved_list.append((raw_p, rel_bak))
            continue
        if real_p not in seen:
            seen.add(real_p)
            resolved_list.append((real_p, rel_bak))
    return resolved_list


def apply_clients(
    home_dir: Path,
    agents_home: Path,
    *,
    apply: bool = False,
    port: int = 49210,
    backup_fn: Optional[Callable[[Path, str], None]] = None,
    created_fn: Optional[Callable[[Path], None]] = None,
    on_created_written: Optional[Callable[[Path], None]] = None,
    selected_clients: Optional[Sequence[str]] = None,
    claude_cli_finder: Optional[Callable[[], Optional[str]]] = None,
    claude_runner: Optional[Callable[[Sequence[str]], subprocess.CompletedProcess[str]]] = None,
) -> Dict[str, Any]:
    """D37/D39：套用四個客戶端 MCP 接線與全域政策匯入（空檔與壞檔略過並回報，任一失敗可整批回滾）。"""
    home_dir = resolve_checked_path(home_dir)
    agents_home = resolve_checked_path(agents_home)
    selected = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)

    if not apply:
        return {
            "ok": True,
            "applied": False,
            "probe": probe_clients(
                home_dir,
                agents_home,
                selected_clients=selected_clients,
                port=port,
                claude_cli_finder=claude_cli_finder,
                claude_runner=claude_runner,
            ),
        }

    has_any_installed = (
        ("claude" in selected and ((home_dir / ".claude").is_dir() or (home_dir / ".claude.json").is_file()))
        or ("codex" in selected and (home_dir / ".codex").is_dir())
        or ("gemini" in selected and ((home_dir / ".gemini").is_dir() or (home_dir / ".gemini" / "settings.json").is_file()))
        or ("antigravity" in selected and ((home_dir / ".gemini" / "config").is_dir() or (home_dir / ".gemini" / "antigravity").is_dir()))
    )
    token = ""
    if has_any_installed:
        tok_val, tok_err = validate_local_token(agents_home)
        if tok_err is not None:
            return {
                "ok": False,
                "applied": False,
                "exit_code": 2,
                "error": tok_err,
            }
        assert tok_val is not None
        token = tok_val

    find_claude = claude_cli_finder or (lambda: None if os.environ.get("INST01_DISABLE_CLAUDE_CLI") == "1" else shutil.which("claude"))
    run_claude = claude_runner or (lambda cmd: _default_claude_runner(cmd, home_dir=home_dir))

    results: Dict[str, str] = {}
    touched_files: List[str] = []
    skipped_indeterminate: Dict[str, str] = {}
    tightened_permissions: List[str] = []
    written_real_paths: set[Path] = set()
    backed_up_paths: set[Path] = set()

    def _write_text_with_tracking(target: Path, text: str, bak_rel: str, *, contains_token: bool) -> None:
        real = _resolve_in_home_target(target, home_dir=home_dir)
        if real in written_real_paths:
            return
        existed = real.is_file()
        write_mode = 0o600 if contains_token else 0o644
        if existed:
            if os.name != "nt":
                orig_mode = real.lstat().st_mode & 0o777
                if contains_token:
                    if orig_mode & 0o077:
                        write_mode = 0o600
                        tightened_permissions.append(str(real))
                    else:
                        write_mode = orig_mode
                else:
                    write_mode = orig_mode
            if backup_fn is not None and real not in backed_up_paths:
                backup_fn(real, bak_rel)
                backed_up_paths.add(real)
        else:
            if created_fn is not None:
                created_fn(real)
            mkdir_safe(real.parent, anchor=home_dir, mode=0o755)
        atomic_write_text(real, text, anchor=home_dir, mode=write_mode)
        written_real_paths.add(real)
        if not existed and on_created_written is not None:
            on_created_written(real)
        touched_files.append(str(real))

    # 全域指令檔受管區塊（Claude、Codex、Gemini）
    for name, dotdir, inst_name in CLIENT_INSTRUCTION_MAP:
        if name not in selected:
            continue
        cdir = home_dir / dotdir
        if not cdir.is_dir() or is_link_or_reparse(cdir):
            continue
        inst_file = cdir / inst_name
        real_inst = _resolve_in_home_target(inst_file, home_dir=home_dir)
        existed = real_inst.is_file()
        orig = read_file_once(real_inst, anchor=home_dir)[0].decode("utf-8") if existed else ""
        updated, status = _upsert_policy_import_block(orig, agents_home)
        results[f"{name}_instruction"] = status
        if status != "unchanged":
            _write_text_with_tracking(real_inst, updated, f"clients/{name}_{inst_name}", contains_token=False)

    # 1. Claude Code MCP（優先使用 CLI；無 CLI 不直接改 .claude.json）
    if "claude" in selected and ((home_dir / ".claude").is_dir() or (home_dir / ".claude.json").is_file()):
        claude_bin = find_claude()
        if claude_bin:
            get_proc = run_claude([claude_bin, "mcp", "get", MCP_SERVER_NAME])
            already_ok = get_proc.returncode == 0 and _expected_url(port) in (get_proc.stdout or "")
            if already_ok and (not token or f"Bearer {token}" in (get_proc.stdout or "")):
                results["claude_mcp"] = "unchanged"
            else:
                if get_proc.returncode == 0:
                    run_claude([claude_bin, "mcp", "remove", "--scope", "user", MCP_SERVER_NAME])
                add_cmd = [
                    claude_bin, "mcp", "add", "--scope", "user",
                    "--transport", "http", MCP_SERVER_NAME, _expected_url(port),
                ]
                if token:
                    add_cmd.extend(["--header", f"Authorization: Bearer {token}"])
                add_proc = run_claude(add_cmd)
                if add_proc.returncode != 0:
                    raise RuntimeError(f"Claude Code MCP 接線失敗（exit={add_proc.returncode}）")
                results["claude_mcp"] = "wired"
        else:
            skipped_indeterminate["claude_mcp"] = "缺少 claude 命令列工具，需手動接線（不直接覆寫 .claude.json）"
            results["claude_mcp"] = "indeterminate"

    # 2. Codex config.toml
    if "codex" in selected and (home_dir / ".codex").is_dir():
        cfg_toml = home_dir / ".codex" / "config.toml"
        data, raw_text, pstate = _read_codex_toml(cfg_toml, home_dir=home_dir)
        if pstate == "invalid":
            skipped_indeterminate["codex_mcp"] = "Codex config.toml 解析失敗，略過不修改"
            results["codex_mcp"] = "indeterminate"
        else:
            st = _probe_codex_mcp(data, pstate, port=port, token=token or None)
            if st == "wired":
                results["codex_mcp"] = "unchanged"
            elif st == "indeterminate":
                skipped_indeterminate["codex_mcp"] = "Codex config.toml 格式無法安全判定，略過"
                results["codex_mcp"] = "indeterminate"
            else:
                new_toml = _edit_codex_toml_text(raw_text, port=port, token=token)
                _write_text_with_tracking(cfg_toml, new_toml, "clients/codex_config.toml", contains_token=True)
                # 寫入後再次以 tomllib 驗證
                real_toml = _resolve_in_home_target(cfg_toml, home_dir=home_dir)
                tomllib.loads(read_file_once(real_toml, anchor=home_dir)[0].decode("utf-8"))
                results["codex_mcp"] = "wired"

    # 3. Gemini settings.json
    if "gemini" in selected and ((home_dir / ".gemini").is_dir() or (home_dir / ".gemini" / "settings.json").is_file()):
        gs = home_dir / ".gemini" / "settings.json"
        data, indent, pstate = _read_json_config(gs, home_dir=home_dir)
        if pstate in ("empty", "invalid"):
            skipped_indeterminate["gemini_mcp"] = f"Gemini settings.json 為 {pstate}，略過不覆寫"
            results["gemini_mcp"] = "indeterminate"
        else:
            st = _probe_json_mcp_entry(data, pstate, url_key="httpUrl", port=port, token=token or None)
            if st == "wired":
                results["gemini_mcp"] = "unchanged"
            elif st == "indeterminate":
                skipped_indeterminate["gemini_mcp"] = "Gemini mcpServers 結構非物件，略過"
                results["gemini_mcp"] = "indeterminate"
            else:
                obj = dict(data or {})
                servers = dict(obj.get("mcpServers") or {})
                servers[MCP_SERVER_NAME] = {
                    "httpUrl": _expected_url(port),
                    "headers": {"Authorization": f"Bearer {token}"},
                }
                obj["mcpServers"] = servers
                out_text = json.dumps(obj, ensure_ascii=False, indent=indent) + "\n"
                _write_text_with_tracking(gs, out_text, "clients/gemini_settings.json", contains_token=True)
                results["gemini_mcp"] = "wired"

    # 4. Antigravity (.gemini/config/mcp_config.json，連結只寫實檔一次，antigravity-ide 空檔略過)
    if "antigravity" in selected:
        gdir = home_dir / ".gemini"
        cfg_dir = gdir / "config"
        ag_dir = gdir / "antigravity"
        if (cfg_dir.is_dir() and not is_link_or_reparse(cfg_dir)) or (ag_dir.is_dir() and not is_link_or_reparse(ag_dir)):
            primary = cfg_dir / "mcp_config.json"
            fallback = ag_dir / "mcp_config.json"
            target_ag = primary if (primary.exists() or not fallback.exists()) else fallback
            data, indent, pstate = _read_json_config(target_ag, home_dir=home_dir)
            if pstate in ("empty", "invalid"):
                skipped_indeterminate["antigravity_mcp"] = f"Antigravity 設定檔為 {pstate}，略過不覆寫"
                results["antigravity_mcp"] = "indeterminate"
            else:
                st = _probe_json_mcp_entry(data, pstate, url_key="url", port=port, token=token or None)
                if st == "wired":
                    results["antigravity_mcp"] = "unchanged"
                elif st == "indeterminate":
                    skipped_indeterminate["antigravity_mcp"] = "Antigravity mcpServers 結構非物件，略過"
                    results["antigravity_mcp"] = "indeterminate"
                else:
                    obj = dict(data or {})
                    servers = dict(obj.get("mcpServers") or {})
                    servers[MCP_SERVER_NAME] = {
                        "url": _expected_url(port),
                        "headers": {"Authorization": f"Bearer {token}"},
                    }
                    obj["mcpServers"] = servers
                    out_text = json.dumps(obj, ensure_ascii=False, indent=indent) + "\n"
                    _write_text_with_tracking(target_ag, out_text, "clients/antigravity_mcp_config.json", contains_token=True)
                    results["antigravity_mcp"] = "wired"

    return {
        "ok": True,
        "applied": True,
        "results": results,
        "touched_files": touched_files,
        "skipped_indeterminate": skipped_indeterminate,
        "tightened_permissions": tightened_permissions,
    }
