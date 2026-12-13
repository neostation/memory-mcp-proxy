"""四個客戶端接線與全域政策匯入 adapter（INST-02：D37、D38、D39）。"""

from __future__ import annotations

import base64
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .. import DEFAULT_PROXY_PORT
from ..i18n import tr
from ..fs_ops import atomic_write_bytes, atomic_write_text, chmod_safe, mkdir_safe, read_file_once, resolve_checked_path
from ..policy import PolicyViolationError, assert_no_symlink_components, build_external_cli_env, is_link_or_reparse
from ..script_builders import (
    build_acl_remove_sid_script,
    build_acl_restore_sddl_script,
    build_acl_save_sddl_script,
    build_acl_sid_query_script,
    encode_powershell_script,
    get_powershell_executable,
)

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


def _strip_toml_comment(line: str) -> str:
    in_dq = False
    in_sq = False
    esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_dq:
            esc = True
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == "#" and not in_dq and not in_sq:
            return line[:idx]
    return line


def _split_toml_dotted(expr: str) -> Optional[List[str]]:
    parts: List[str] = []
    i = 0
    n = len(expr)
    while i < n:
        while i < n and expr[i] in " \t":
            i += 1
        if i >= n:
            break
        if expr[i] in ('"', "'"):
            q = expr[i]
            i += 1
            buf: List[str] = []
            while i < n and expr[i] != q:
                if expr[i] == "\\" and q == '"' and i + 1 < n:
                    i += 1
                buf.append(expr[i])
                i += 1
            if i >= n:
                return None
            i += 1
            parts.append("".join(buf))
        else:
            start = i
            while i < n and (expr[i].isalnum() or expr[i] in ("_", "-")):
                i += 1
            if i == start:
                return None
            parts.append(expr[start:i])
        while i < n and expr[i] in " \t":
            i += 1
        if i < n:
            if expr[i] != ".":
                return None
            i += 1
    return parts if parts else None


def _parse_toml_header_parts(line: str) -> Optional[List[str]]:
    clean = _strip_toml_comment(line).strip()
    if not (clean.startswith("[") and clean.endswith("]")):
        return None
    if clean.startswith("[[") and clean.endswith("]]"):
        return None
    return _split_toml_dotted(clean[1:-1].strip())


def _parse_toml_kv_line(line: str) -> Optional[Tuple[List[str], str]]:
    clean = _strip_toml_comment(line).strip()
    if not clean or clean.startswith("["):
        return None
    in_dq = False
    in_sq = False
    esc = False
    eq_idx = -1
    for idx, ch in enumerate(clean):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_dq:
            esc = True
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == "=" and not in_dq and not in_sq:
            eq_idx = idx
            break
    if eq_idx <= 0:
        return None
    key_parts = _split_toml_dotted(clean[:eq_idx].strip())
    if not key_parts:
        return None
    return key_parts, clean[eq_idx + 1:].strip()


def _format_agents_import_path(agents_home: Path) -> str:
    target = agents_home / "AGENTS.md"
    if os.name == "nt":
        return str(target).replace("/", "\\")
    return str(target)


def _dominant_newline(raw_text: str) -> str:
    """D44：依檔案主要換行風格回傳 '\\r\\n' 或 '\\n'；空檔或無法判定時預設 '\\n'。"""
    if not raw_text:
        return "\n"
    crlf_cnt = raw_text.count("\r\n")
    lf_only_cnt = raw_text.count("\n") - crlf_cnt
    if crlf_cnt > 0 and crlf_cnt >= lf_only_cnt:
        return "\r\n"
    return "\n"


def _upsert_policy_import_block(raw_text: str, agents_home: Path) -> Tuple[str, str]:
    nl = _dominant_newline(raw_text)
    import_ref = _format_agents_import_path(agents_home)
    block = (
        f"{POLICY_IMPORT_BEGIN}{nl}"
        f"@{import_ref}{nl}"
        f"{POLICY_IMPORT_END}"
    )
    pattern = re.compile(re.escape(POLICY_IMPORT_BEGIN) + r"[\s\S]*?" + re.escape(POLICY_IMPORT_END))
    match = pattern.search(raw_text)
    if match:
        if match.group(0) == block:
            return raw_text, "unchanged"
        updated = raw_text[:match.start()] + block + raw_text[match.end():]
        return updated, "updated"
    if f"@{import_ref}" in raw_text or "@~/.agents/AGENTS.md" in raw_text:
        return raw_text, "unchanged"
    sep = "" if (not raw_text or raw_text.endswith(nl + nl)) else (nl if raw_text.endswith(nl) else nl + nl)
    return raw_text + sep + block + nl, "appended"


def _resolve_in_home_target(path: Path, *, home_dir: Path) -> Path:
    """D37/D38：將符號連結／重解析點解析到實檔；若指向家目錄外則拒絕。"""
    home_resolved = home_dir.resolve()
    if is_link_or_reparse(path):
        resolved = path.resolve()
        try:
            resolved.relative_to(home_resolved)
        except ValueError as exc:
            raise PolicyViolationError(tr(f"符號連結／重解析點指向家目錄外，拒絕存取: {path} -> {resolved}", f"Symlink/reparse point points outside the home directory; access refused: {path} -> {resolved}")) from exc
        if is_link_or_reparse(resolved):
            raise PolicyViolationError(tr(f"解析後仍為連結，拒絕存取: {resolved}", f"Still a link after resolving; access refused: {resolved}"))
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
    """回傳 (parsed_dict_or_none, indent, parse_state: 'missing'|'empty'|'invalid'|'unreadable'|'ok')。"""
    if not path.exists() and not is_link_or_reparse(path):
        return None, 2, "missing"
    real = _resolve_in_home_target(path, home_dir=home_dir)
    if not real.is_file():
        return None, 2, "invalid"
    try:
        raw_bytes, _ = read_file_once(real, anchor=home_dir)
    except OSError:
        return None, 2, "unreadable"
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
    if parse_state in ("empty", "invalid", "unreadable"):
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
    try:
        raw_bytes, _ = read_file_once(real, anchor=home_dir)
    except OSError:
        return "indeterminate", real
    text = raw_bytes.decode("utf-8", errors="ignore")
    _, st = _upsert_policy_import_block(text, agents_home)
    return ("wired" if st == "unchanged" else "missing"), real


def _read_codex_toml(path: Path, *, home_dir: Path) -> Tuple[Optional[Dict[str, Any]], str, str]:
    """回傳 (parsed_dict_or_none, raw_text, parse_state: 'missing'|'empty'|'invalid'|'unreadable'|'ok')。"""
    if not path.exists() and not is_link_or_reparse(path):
        return None, "", "missing"
    real = _resolve_in_home_target(path, home_dir=home_dir)
    if not real.is_file():
        return None, "", "invalid"
    try:
        raw_bytes, _ = read_file_once(real, anchor=home_dir)
    except OSError:
        return None, "", "unreadable"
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
    if parse_state in ("invalid", "unreadable"):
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


def _edit_codex_toml_text(raw_text: str, *, port: int, token: str) -> Tuple[str, str]:
    """D42：以 TOML 解析為基礎定位目標表並做最小文字編輯，保留表內使用者自加鍵與註解；無法安全定位則回傳 indeterminate。"""
    nl = "\r\n" if "\r\n" in raw_text else "\n"
    parsed = tomllib.loads(raw_text) if raw_text.strip() else {}
    has_semantically = isinstance(parsed.get("mcp_servers"), dict) and CODEX_TABLE_NAME in parsed["mcp_servers"]

    if not has_semantically:
        sep = "" if (not raw_text or raw_text.endswith(nl + nl)) else (nl if raw_text.endswith(nl) else nl + nl)
        updated = raw_text + sep + _render_codex_table(port=port, token=token, nl=nl)
        tomllib.loads(updated)
        return updated, "wired"

    lines = raw_text.splitlines(keepends=True)
    # 找出所有區段：[header] -> (start, end, header_parts)
    sections: List[Tuple[int, int, Optional[List[str]]]] = []
    cur_start = 0
    cur_hdr: Optional[List[str]] = None
    for idx, ln in enumerate(lines):
        hdr = _parse_toml_header_parts(ln)
        if hdr is not None:
            sections.append((cur_start, idx, cur_hdr))
            cur_start = idx
            cur_hdr = hdr
    sections.append((cur_start, len(lines), cur_hdr))

    target_url = _expected_url(port)
    target_auth = f"Bearer {token}"

    # 情形 1：存在 [mcp_servers.memory_mcp_proxy] 區段（含引號或行尾註解）
    main_secs = [(s, e, h) for s, e, h in sections if h == ["mcp_servers", CODEX_TABLE_NAME]]
    hdr_secs = [(s, e, h) for s, e, h in sections if h == ["mcp_servers", CODEX_TABLE_NAME, "http_headers"]]
    if len(main_secs) > 1 or len(hdr_secs) > 1:
        return raw_text, "indeterminate"

    if len(main_secs) == 1:
        ms, me, _ = main_secs[0]
        new_lines = list(lines)
        url_updated = False
        auth_updated = False
        # 保留原始區段內所有其他鍵與註解，只就地更新 url 與 http_headers
        for idx in range(ms + 1, me):
            kv = _parse_toml_kv_line(lines[idx])
            if not kv:
                continue
            kparts, _ = kv
            line_nl = "\r\n" if lines[idx].endswith("\r\n") else ("\n" if lines[idx].endswith("\n") else nl)
            if kparts == ["url"]:
                new_lines[idx] = f'url = "{target_url}"{line_nl}'
                url_updated = True
            elif kparts == ["http_headers"]:
                # 行內表 http_headers = { Authorization = "..." }
                new_lines[idx] = f'http_headers = {{ Authorization = "{target_auth}" }}{line_nl}'
                auth_updated = True
            elif kparts == ["http_headers", "Authorization"]:
                new_lines[idx] = f'http_headers.Authorization = "{target_auth}"{line_nl}'
                auth_updated = True

        if len(hdr_secs) == 1:
            hs, he, _ = hdr_secs[0]
            for idx in range(hs + 1, he):
                kv = _parse_toml_kv_line(lines[idx])
                if kv and kv[0] == ["Authorization"]:
                    line_nl = "\r\n" if lines[idx].endswith("\r\n") else ("\n" if lines[idx].endswith("\n") else nl)
                    new_lines[idx] = f'Authorization = "{target_auth}"{line_nl}'
                    auth_updated = True
            if not auth_updated:
                new_lines.insert(he, f'Authorization = "{target_auth}"{nl}')
                auth_updated = True

        # 若還缺 url 或 http_headers，補到主區段尾端（在任何空行之前）
        insert_at = me
        while insert_at > ms + 1 and not new_lines[insert_at - 1].strip():
            insert_at -= 1
        extra: List[str] = []
        if not url_updated:
            extra.append(f'url = "{target_url}"{nl}')
        if not auth_updated:
            extra.append(f'{nl}[mcp_servers.{CODEX_TABLE_NAME}.http_headers]{nl}Authorization = "{target_auth}"{nl}')
        if extra:
            new_lines = new_lines[:insert_at] + extra + new_lines[insert_at:]

        updated = "".join(new_lines)
        try:
            chk = tomllib.loads(updated)
            ent = chk.get("mcp_servers", {}).get(CODEX_TABLE_NAME, {})
            if ent.get("url") != target_url or ent.get("http_headers", {}).get("Authorization") != target_auth:
                return raw_text, "indeterminate"
        except tomllib.TOMLDecodeError:
            return raw_text, "indeterminate"
        return updated, "wired"

    # 情形 2：點號鍵寫法（於頂層 mcp_servers.memory_mcp_proxy.* 或 [mcp_servers] 下 memory_mcp_proxy.*）
    new_lines = list(lines)
    url_idx: Optional[int] = None
    auth_idx: Optional[int] = None
    for s, e, hdr in sections:
        prefix = hdr or []
        for idx in range(s, e):
            kv = _parse_toml_kv_line(lines[idx])
            if not kv:
                continue
            full_key = prefix + kv[0]
            if full_key == ["mcp_servers", CODEX_TABLE_NAME, "url"]:
                url_idx = idx
            elif full_key == ["mcp_servers", CODEX_TABLE_NAME, "http_headers", "Authorization"]:
                auth_idx = idx

    if url_idx is not None and auth_idx is not None:
        for idx, line_txt in ((url_idx, f'{("url" if _parse_toml_kv_line(lines[url_idx])[0] == ["url"] else ".".join(_parse_toml_kv_line(lines[url_idx])[0]))} = "{target_url}"'),
                              (auth_idx, f'{".".join(_parse_toml_kv_line(lines[auth_idx])[0])} = "{target_auth}"')):
            line_nl = "\r\n" if lines[idx].endswith("\r\n") else ("\n" if lines[idx].endswith("\n") else nl)
            new_lines[idx] = f"{line_txt}{line_nl}"
        updated = "".join(new_lines)
        try:
            chk = tomllib.loads(updated)
            ent = chk.get("mcp_servers", {}).get(CODEX_TABLE_NAME, {})
            if ent.get("url") != target_url or ent.get("http_headers", {}).get("Authorization") != target_auth:
                return raw_text, "indeterminate"
            return updated, "wired"
        except tomllib.TOMLDecodeError:
            return raw_text, "indeterminate"

    # 其餘無法安全定位之寫法（例如多行行內表或僅部分點號鍵）：回報 indeterminate，絕不附加第二份宣告
    return raw_text, "indeterminate"


def _default_acl_runner(args: Sequence[str], *, home_dir: Optional[Path] = None) -> subprocess.CompletedProcess[str]:
    """D59：ACL 工具需完整系統環境（如 SystemRoot/PSModulePath/PATHEXT）方能正常執行，不可套用精簡環境。"""
    del home_dir
    return subprocess.run(
        list(args),
        env=os.environ.copy(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5.0,
        check=False,
    )


_WIN_ALLOWED_SIDS = frozenset({
    "S-1-5-18",      # Local System
    "S-1-5-32-544",  # BUILTIN\Administrators
})
_WIN_BROAD_SIDS = frozenset({
    "S-1-1-0",       # Everyone
    "S-1-5-11",      # Authenticated Users
    "S-1-5-32-545",  # BUILTIN\Users
    "S-1-5-32-546",  # BUILTIN\Guests
    "S-1-5-7",       # Anonymous Logon
})
_WIN_CREATOR_OWNER_SIDS = frozenset({
    "S-1-3-0",       # CREATOR OWNER
    "S-1-3-1",       # CREATOR GROUP
    "S-1-3-4",       # OWNER RIGHTS
})
_WIN_SERVICE_SIDS = frozenset({
    "S-1-5-19",      # LOCAL SERVICE
    "S-1-5-20",      # NETWORK SERVICE
    "S-1-5-6",       # SERVICE
})

ACL_UNFIXABLE_FILENAME = "installer_acl_unfixable.json"


def _categorize_excess_sid(sid_u: str) -> str:
    """D62/D64：將非擁有者／系統／管理員之授權 SID 細分為匿名安全類別，S-1-5-21-* 依最後一段相對識別碼分類，不輸出帳號名稱或完整 SID。"""
    if sid_u in _WIN_BROAD_SIDS:
        return "broad_group"
    if sid_u.startswith("S-1-15-2-"):
        return "app_package"
    if sid_u in _WIN_CREATOR_OWNER_SIDS:
        return "creator_owner"
    if sid_u in _WIN_SERVICE_SIDS or sid_u.startswith("S-1-5-80-"):
        return "service_account"
    if sid_u.startswith("S-1-5-21-"):
        tail = sid_u.rsplit("-", 1)[-1]
        if tail.isdigit():
            rid = int(tail)
            if rid == 500:
                return "builtin_admin_account"
            if rid == 501:
                return "guest_account"
            if rid in (512, 518, 519):
                return "domain_admin_group"
            if rid == 513:
                return "default_user_group"
            if rid >= 1000:
                return "regular_user_account"
        return "unclassified_domain_sid"
    return "unclassified"


def _resolve_windows_user_group_sids(
    acl_runner: Callable[[Sequence[str]], subprocess.CompletedProcess[str]],
) -> set[str]:
    """D64：唯讀取得目前使用者所屬群組之 SID 集合（僅供比對是否為本人所屬群組，絕不輸出群組名稱或 SID）。"""
    import csv as _csv
    import io as _io
    try:
        proc = acl_runner(["whoami", "/groups", "/fo", "csv", "/nh"])
    except (OSError, subprocess.SubprocessError):
        return set()
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return set()
    sids: set[str] = set()
    for row in _csv.reader(_io.StringIO(proc.stdout)):
        for cell in row:
            val = cell.strip().upper()
            if val.startswith("S-1-"):
                sids.add(val)
    return sids


def _run_acl_with_diag(
    acl_runner: Callable[[Sequence[str]], subprocess.CompletedProcess[str]],
    tool: str,
    args: Sequence[str],
) -> Tuple[Optional[subprocess.CompletedProcess[str]], Dict[str, Any]]:
    """D59：執行單一 ACL 工具並產出不含帳號名稱或標準輸出之結構化診斷資訊。"""
    try:
        proc = acl_runner(args)
        ok = proc.returncode == 0
        return proc, {
            "tool": tool,
            "found": True,
            "returncode": int(proc.returncode),
            "status": "ok" if ok else "failed",
        }
    except FileNotFoundError:
        return None, {
            "tool": tool,
            "found": False,
            "returncode": None,
            "status": "not_found",
        }
    except (OSError, subprocess.SubprocessError):
        return None, {
            "tool": tool,
            "found": True,
            "returncode": None,
            "status": "failed",
        }


def _resolve_windows_owner_sid_with_diag(
    acl_runner: Callable[[Sequence[str]], subprocess.CompletedProcess[str]],
) -> Tuple[Optional[str], Dict[str, Any]]:
    """D55/D59：取得目前使用者 SID（與語系無關）及診斷資訊。"""
    who, diag = _run_acl_with_diag(acl_runner, "whoami", ["whoami", "/user", "/fo", "csv", "/nh"])
    if who is not None and who.returncode == 0 and who.stdout:
        parts = [p.strip().strip('"') for p in who.stdout.strip().splitlines()[0].split(",")]
        if len(parts) >= 2 and parts[1].startswith("S-1-"):
            return parts[1].upper(), diag
    return None, diag


def _resolve_windows_owner_sid(acl_runner: Callable[[Sequence[str]], subprocess.CompletedProcess[str]]) -> Optional[str]:
    """D55：取得目前使用者 SID（與語系無關），無法取得回 None。"""
    sid, _ = _resolve_windows_owner_sid_with_diag(acl_runner)
    return sid


def _build_acl_sid_query_cmd(target: Path) -> List[str]:
    """以 PowerShell Get-Acl 取得包含 SecurityIdentifier（SID）、是否可解析名稱（Mapped）與擁有者 SID 之 JSON，與系統顯示語系無關。"""
    ps_bin = get_powershell_executable()
    script = build_acl_sid_query_script(str(target))
    return [ps_bin, "-NoProfile", "-Command", script]


def _build_acl_remove_sid_cmd(target: Path, sid_str: str) -> List[str]:
    """D68/D70：透過集中產生之 PowerShell 腳本與 SecurityIdentifier 物件直接移除指定主體明確 Allow 規則。"""
    ps_bin = get_powershell_executable()
    script = build_acl_remove_sid_script(str(target), sid_str)
    encoded = encode_powershell_script(script)
    return [ps_bin, "-NoProfile", "-EncodedCommand", encoded]


def _classify_windows_acl_sids_detailed(
    output: str,
    *,
    current_user_sid: Optional[str] = None,
    current_user_group_sids: Optional[set[str]] = None,
) -> Dict[str, Any]:
    """D55/D62/D64：嚴格依 SID 分類 Windows ACL，回傳類別、計數與本人所屬群組命中類別（不含帳號名稱或個人 SID）。"""
    invalid = {
        "sid_ok": False,
        "allowed_categories": [],
        "excess_categories": [],
        "allowed_category_counts": {},
        "excess_category_counts": {},
        "current_user_group_categories": [],
    }
    try:
        parsed = json.loads((output or "").strip())
    except json.JSONDecodeError:
        return invalid

    if isinstance(parsed, list):
        entries = parsed
        file_owner_sid = None
    elif isinstance(parsed, dict):
        raw_entries = parsed.get("Entries")
        if isinstance(raw_entries, dict):
            entries = [raw_entries]
        elif isinstance(raw_entries, list):
            entries = raw_entries
        else:
            entries = []
        raw_owner = parsed.get("OwnerSid")
        file_owner_sid = raw_owner.upper() if isinstance(raw_owner, str) and raw_owner.upper().startswith("S-1-") else None
    else:
        return invalid

    if not entries:
        return invalid

    allowed_owner_sids = {s for s in (current_user_sid, file_owner_sid) if s}
    group_sids = current_user_group_sids or set()
    allowed_cats: List[str] = []
    broad_cats: List[str] = []
    allowed_counts: Dict[str, int] = {}
    excess_counts: Dict[str, int] = {}
    self_group_cats: List[str] = []

    for item in entries:
        if not isinstance(item, dict):
            return invalid
        sid = item.get("Sid")
        if not isinstance(sid, str) or not sid.upper().startswith("S-1-"):
            return invalid
        sid_u = sid.upper()
        ace_type = str(item.get("Type") or "Allow").strip().lower()
        if ace_type == "deny":
            continue
        if sid_u in _WIN_ALLOWED_SIDS:
            if "system_or_admin" not in allowed_cats:
                allowed_cats.append("system_or_admin")
            allowed_counts["system_or_admin"] = allowed_counts.get("system_or_admin", 0) + 1
        elif sid_u in allowed_owner_sids:
            if "owner" not in allowed_cats:
                allowed_cats.append("owner")
            allowed_counts["owner"] = allowed_counts.get("owner", 0) + 1
        else:
            cat = "unmapped_sid" if item.get("Mapped") is False else _categorize_excess_sid(sid_u)
            if cat not in broad_cats:
                broad_cats.append(cat)
            excess_counts[cat] = excess_counts.get(cat, 0) + 1
            if sid_u in group_sids and cat not in self_group_cats:
                self_group_cats.append(cat)

    return {
        "sid_ok": True,
        "allowed_categories": allowed_cats,
        "excess_categories": broad_cats,
        "allowed_category_counts": allowed_counts,
        "excess_category_counts": excess_counts,
        "current_user_group_categories": self_group_cats,
    }


def _classify_windows_acl_sids(
    output: str,
    *,
    current_user_sid: Optional[str] = None,
) -> Tuple[List[str], List[str], bool]:
    """D55：嚴格依 SID 分類 Windows ACL（不依賴英文名稱），回傳 (allowed_categories, broad_categories, sid_valid)。"""
    res = _classify_windows_acl_sids_detailed(output, current_user_sid=current_user_sid)
    return res["allowed_categories"], res["excess_categories"], res["sid_ok"]


def _extract_excess_allow_sids(
    output: str,
    *,
    current_user_sid: Optional[str] = None,
) -> List[str]:
    """D63：從 Get-Acl JSON 解析所有不在允許清單內之授權（Allow）SID，供 icacls /remove:g 清除顯式規則。"""
    try:
        parsed = json.loads((output or "").strip())
    except json.JSONDecodeError:
        return []
    if isinstance(parsed, list):
        entries = parsed
        file_owner_sid = None
    elif isinstance(parsed, dict):
        raw_entries = parsed.get("Entries")
        if isinstance(raw_entries, dict):
            entries = [raw_entries]
        elif isinstance(raw_entries, list):
            entries = raw_entries
        else:
            entries = []
        raw_owner = parsed.get("OwnerSid")
        file_owner_sid = raw_owner.upper() if isinstance(raw_owner, str) and raw_owner.upper().startswith("S-1-") else None
    else:
        return []

    allowed_owner_sids = {s for s in (current_user_sid, file_owner_sid) if s}
    excess_sids: List[str] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        sid = item.get("Sid")
        if not isinstance(sid, str) or not sid.upper().startswith("S-1-"):
            continue
        sid_u = sid.upper()
        ace_type = str(item.get("Type") or "Allow").strip().lower()
        if ace_type == "deny":
            continue
        if sid_u in _WIN_ALLOWED_SIDS or sid_u in allowed_owner_sids:
            continue
        if sid_u not in excess_sids:
            excess_sids.append(sid_u)
    return excess_sids


def _default_read_1_byte(target: Path) -> bool:
    """D66：實際嘗試讀取目標檔案 1 位元組，確認目前使用者仍具讀取權。"""
    try:
        with open(target, "rb") as fh:
            fh.read(1)
        return True
    except OSError:
        return False


def _failsafe_restore_windows_acl(
    target: Path,
    orig_sddl: Optional[str],
    *,
    acl_runner: Callable[[Sequence[str]], subprocess.CompletedProcess[str]],
    current_user_sid: Optional[str],
    diagnostics: List[Dict[str, Any]],
    fail_reason: str,
    categories: List[str],
    excess_category_counts: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    """D66 步驟 7：任何修改存取控制後之失敗或驗證未過，立即以原始 SDDL 還原並複驗；還原失敗則升級為最高嚴重度。"""
    restored = False
    if orig_sddl:
        restored = restore_windows_acl_sddl(target, orig_sddl, acl_runner=acl_runner)
        diagnostics.append({
            "tool": "restore_acl_sddl",
            "found": True,
            "returncode": 0 if restored else 1,
            "status": "ok" if restored else "failed",
        })
        if restored:
            chk_proc, chk_diag = _run_acl_with_diag(acl_runner, "get_acl_restore_verify", _build_acl_sid_query_cmd(target))
            diagnostics.append(chk_diag)
            if chk_proc is None or chk_proc.returncode != 0:
                restored = False
            else:
                chk_det = _classify_windows_acl_sids_detailed(chk_proc.stdout or "", current_user_sid=current_user_sid)
                if not chk_det["sid_ok"]:
                    restored = False
    else:
        diagnostics.append({
            "tool": "restore_acl_sddl",
            "found": False,
            "returncode": None,
            "status": "no_original_sddl",
        })

    if not restored:
        res_fail: Dict[str, Any] = {
            "status": "acl_unknown",
            "tightened": False,
            "acl_restored": False,
            "acl_restore_failed": True,
            "categories": categories,
            "diagnostics": diagnostics,
            "warning": tr(f"存取控制處於未知狀態，需人工處理（原始 ACL 還原失敗，目標：{target}）", f"Access control is in an unknown state; manual action needed (restoring the original ACL failed, target: {target})"),
        }
        if excess_category_counts:
            res_fail["excess_category_counts"] = excess_category_counts
        return res_fail

    res_unverified: Dict[str, Any] = {
        "status": "unverified",
        "tightened": False,
        "acl_restored": True,
        "acl_restore_failed": False,
        "categories": categories,
        "diagnostics": diagnostics,
        "warning": tr(f"Windows 保護未能確認（{fail_reason}，已還原原始 ACL）: {target}", f"Windows protection could not be confirmed ({fail_reason}; original ACL restored): {target}"),
    }
    if excess_category_counts:
        res_unverified["excess_category_counts"] = excess_category_counts
    return res_unverified


def _inspect_and_tighten_windows_acl(
    target: Path,
    *,
    acl_runner: Callable[[Sequence[str]], subprocess.CompletedProcess[str]],
    owner_name: Optional[str] = None,
    read_checker: Optional[Callable[[Path], bool]] = None,
) -> Dict[str, Any]:
    """D46/D55/D59/D63/D66：先保存原始 SDDL 與補齊允許主體授權，再將繼承轉為明確規則、重查後逐一移除非允許主體並驗證可讀性。"""
    del owner_name
    check_read = read_checker or _default_read_1_byte
    diagnostics: List[Dict[str, Any]] = []
    current_user_sid, who_diag = _resolve_windows_owner_sid_with_diag(acl_runner)
    diagnostics.append(who_diag)

    proc, q_diag = _run_acl_with_diag(acl_runner, "get_acl_query", _build_acl_sid_query_cmd(target))
    diagnostics.append(q_diag)
    if proc is None:
        return {
            "status": "unverified",
            "tightened": False,
            "categories": [],
            "diagnostics": diagnostics,
            "warning": tr(f"Windows 保護未能確認（無法執行存取控制工具）: {target}", f"Windows protection could not be confirmed (access control tool could not run): {target}"),
        }
    if proc.returncode != 0:
        return {
            "status": "unverified",
            "tightened": False,
            "categories": [],
            "diagnostics": diagnostics,
            "warning": tr(f"Windows 保護未能確認（存取控制工具查詢失敗）: {target}", f"Windows protection could not be confirmed (access control query failed): {target}"),
        }
    allowed_cats, broad_cats, sid_ok = _classify_windows_acl_sids(proc.stdout or "", current_user_sid=current_user_sid)
    if not sid_ok:
        return {
            "status": "unverified",
            "tightened": False,
            "categories": [],
            "diagnostics": diagnostics,
            "warning": tr(f"Windows 保護未能確認（無法取得安全識別碼）: {target}", f"Windows protection could not be confirmed (could not get security identifiers): {target}"),
        }
    if not broad_cats:
        return {
            "status": "already_private",
            "tightened": False,
            "categories": allowed_cats,
            "diagnostics": diagnostics,
            "warning": None,
        }

    # D66 步驟 1：任何改動前先保存原始 SDDL 供失敗保險還原
    orig_sddl = save_windows_acl_sddl(target, acl_runner=acl_runner)

    # D66 步驟 2：先補齊允許主體授權（不移除任何東西，只增不減）
    grant_args = ["icacls", str(target), "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"]
    if current_user_sid:
        grant_args.append(f"*{current_user_sid}:F")
    grant_proc, grant_diag = _run_acl_with_diag(acl_runner, "icacls_grant", grant_args)
    diagnostics.append(grant_diag)
    if grant_proc is None or grant_proc.returncode != 0:
        return _failsafe_restore_windows_acl(
            target, orig_sddl, acl_runner=acl_runner, current_user_sid=current_user_sid,
            diagnostics=diagnostics, fail_reason=tr("事前補授權失敗", "pre-grant failed"), categories=allowed_cats + broad_cats,
        )

    # D66 步驟 3：將繼承轉為明確規則並停止繼承（/inheritance:d，不可使用會刪除繼承規則的 /inheritance:r）
    inh_proc, inh_diag = _run_acl_with_diag(acl_runner, "icacls_inheritance_copy", ["icacls", str(target), "/inheritance:d"])
    diagnostics.append(inh_diag)
    if inh_proc is None or inh_proc.returncode != 0:
        return _failsafe_restore_windows_acl(
            target, orig_sddl, acl_runner=acl_runner, current_user_sid=current_user_sid,
            diagnostics=diagnostics, fail_reason=tr("轉換繼承規則為明確規則失敗", "converting inherited rules to explicit rules failed"), categories=allowed_cats + broad_cats,
        )

    # D66 步驟 4：重新查詢現況；空清單視為危險狀態，直接觸發復原
    mid_proc, mid_diag = _run_acl_with_diag(acl_runner, "get_acl_after_inheritance", _build_acl_sid_query_cmd(target))
    diagnostics.append(mid_diag)
    if mid_proc is None or mid_proc.returncode != 0:
        return _failsafe_restore_windows_acl(
            target, orig_sddl, acl_runner=acl_runner, current_user_sid=current_user_sid,
            diagnostics=diagnostics, fail_reason=tr("轉換繼承後查詢失敗", "query after converting inheritance failed"), categories=allowed_cats + broad_cats,
        )
    mid_allowed, mid_broad, mid_sid_ok = _classify_windows_acl_sids(mid_proc.stdout or "", current_user_sid=current_user_sid)
    if not mid_sid_ok:
        return _failsafe_restore_windows_acl(
            target, orig_sddl, acl_runner=acl_runner, current_user_sid=current_user_sid,
            diagnostics=diagnostics, fail_reason=tr("轉換繼承後偵測到空存取控制清單或無法解析識別碼", "empty ACL or unresolvable identifiers after converting inheritance"), categories=allowed_cats + broad_cats,
        )

    # D66/D68 步驟 5：依最新查詢結果對每個非允許主體透過 SecurityIdentifier 物件逐一移除授權規則（不經名稱解析）；若主體已不存在則不視為錯誤
    excess_sids = _extract_excess_allow_sids(mid_proc.stdout or "", current_user_sid=current_user_sid)
    for esid in excess_sids:
        rm_proc, rm_diag = _run_acl_with_diag(acl_runner, "ps_remove_sid", _build_acl_remove_sid_cmd(target, esid))
        if rm_proc is None:
            diagnostics.append(rm_diag)
            return _failsafe_restore_windows_acl(
                target, orig_sddl, acl_runner=acl_runner, current_user_sid=current_user_sid,
                diagnostics=diagnostics, fail_reason=tr("無法執行移除非允許主體工具", "could not run the tool to remove disallowed principals"), categories=mid_allowed + mid_broad,
            )
        if rm_proc.returncode != 0:
            chk_proc, chk_diag = _run_acl_with_diag(acl_runner, "get_acl_remove_check", _build_acl_sid_query_cmd(target))
            if chk_proc is not None and chk_proc.returncode == 0:
                rem_sids = _extract_excess_allow_sids(chk_proc.stdout or "", current_user_sid=current_user_sid)
                if esid not in rem_sids:
                    rm_diag["status"] = "absent_ignored"
                    diagnostics.append(rm_diag)
                    diagnostics.append(chk_diag)
                    continue
            diagnostics.append(rm_diag)
            diagnostics.append(chk_diag)
            return _failsafe_restore_windows_acl(
                target, orig_sddl, acl_runner=acl_runner, current_user_sid=current_user_sid,
                diagnostics=diagnostics, fail_reason=tr("移除非允許主體規則失敗", "removing disallowed principal rules failed"), categories=mid_allowed + mid_broad,
            )
        diagnostics.append(rm_diag)

    # D66 步驟 6：最終同時驗證 (a) 只剩允許主體 且 (b) 目前使用者仍可讀取 1 位元組
    verify_proc, v_diag = _run_acl_with_diag(acl_runner, "get_acl_verify", _build_acl_sid_query_cmd(target))
    diagnostics.append(v_diag)
    if verify_proc is None or verify_proc.returncode != 0:
        return _failsafe_restore_windows_acl(
            target, orig_sddl, acl_runner=acl_runner, current_user_sid=current_user_sid,
            diagnostics=diagnostics, fail_reason=tr("收緊後驗證查詢失敗", "verification query after tightening failed"), categories=mid_allowed + mid_broad,
        )
    v_det = _classify_windows_acl_sids_detailed(verify_proc.stdout or "", current_user_sid=current_user_sid)
    v_allowed = v_det["allowed_categories"]
    v_broad = v_det["excess_categories"]
    can_read = check_read(target)
    if not v_det["sid_ok"] or not v_allowed or v_broad or not can_read:
        reason = tr("仍有非預期主體具讀取權或無法取得安全識別碼", "unexpected principals still have read access, or identifiers could not be resolved") if (not v_det["sid_ok"] or not v_allowed or v_broad) else tr("收緊後目前使用者無法讀取檔案", "the current user cannot read the file after tightening")
        return _failsafe_restore_windows_acl(
            target, orig_sddl, acl_runner=acl_runner, current_user_sid=current_user_sid,
            diagnostics=diagnostics, fail_reason=reason, categories=v_allowed + v_broad,
            excess_category_counts=v_det["excess_category_counts"],
        )
    return {
        "status": "tightened",
        "tightened": True,
        "categories": v_allowed,
        "diagnostics": diagnostics,
        "warning": None,
    }


def load_unfixable_acl_paths(agents_home: Path) -> Dict[str, Any]:
    """D59：讀取先前已嘗試收緊但仍失敗／無法驗證之權限記錄（供避免 auto 無限 repair 迴圈）。"""
    rec_path = agents_home / "backups" / ACL_UNFIXABLE_FILENAME
    if not rec_path.is_file() or is_link_or_reparse(rec_path):
        return {}
    try:
        data = json.loads(rec_path.read_text(encoding="utf-8"))
        paths = data.get("paths") if isinstance(data, dict) else None
        return dict(paths) if isinstance(paths, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _update_unfixable_acl_paths(
    agents_home: Path,
    failed_records: Dict[str, Dict[str, Any]],
    cleared_paths: Sequence[str],
) -> None:
    """D59：更新或清除無法自動收緊之權限記錄。"""
    if not agents_home.is_dir():
        return
    backups_dir = agents_home / "backups"
    rec_path = backups_dir / ACL_UNFIXABLE_FILENAME
    if not failed_records and not rec_path.exists():
        return
    current = load_unfixable_acl_paths(agents_home)
    changed = False
    for cp in cleared_paths:
        if cp in current:
            current.pop(cp, None)
            changed = True
    for fp, info in failed_records.items():
        if current.get(fp) != info:
            current[fp] = info
            changed = True
    if not changed:
        return
    if not current:
        try:
            rec_path.unlink()
        except FileNotFoundError:
            pass
        return
    mkdir_safe(backups_dir, anchor=agents_home, mode=0o755)
    atomic_write_text(
        rec_path,
        json.dumps({"paths": current}, ensure_ascii=False, indent=2) + "\n",
        anchor=agents_home,
        mode=0o600,
    )


def save_windows_acl_sddl(
    target: Path,
    *,
    acl_runner: Callable[[Sequence[str]], subprocess.CompletedProcess[str]],
) -> Optional[str]:
    """D56/D70：讀取並保存目標檔既有 Windows ACL 之 SDDL 字串供回滾還原。"""
    ps_bin = get_powershell_executable()
    script = build_acl_save_sddl_script(str(target))
    try:
        proc = acl_runner([ps_bin, "-NoProfile", "-Command", script])
    except OSError:
        return None
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return None
    return proc.stdout.strip().splitlines()[-1].strip()


def restore_windows_acl_sddl(
    target: Path,
    sddl: str,
    *,
    acl_runner: Callable[[Sequence[str]], subprocess.CompletedProcess[str]],
) -> bool:
    """D56/D70：還原目標檔原 Windows ACL 之 SDDL 字串。"""
    ps_bin = get_powershell_executable()
    script = build_acl_restore_sddl_script(str(target), sddl)
    try:
        proc = acl_runner([ps_bin, "-NoProfile", "-Command", script])
        return proc.returncode == 0
    except OSError:
        return False


def _probe_token_file_permission_detailed(
    target: Path,
    *,
    home_dir: Path,
    acl_runner: Optional[Callable[[Sequence[str]], subprocess.CompletedProcess[str]]] = None,
    windows_acl_mode: Optional[bool] = None,
) -> Tuple[bool, List[str], Optional[str], Dict[str, Any]]:
    """D56/D64：唯讀量測含 token 設定檔權限是否過寬，回傳 (is_too_open, excess_categories, warning, detail_dict)。"""
    empty_detail: Dict[str, Any] = {"excess_category_counts": {}, "current_user_group_categories": []}
    try:
        real = _resolve_in_home_target(target, home_dir=home_dir)
    except (OSError, PolicyViolationError):
        return False, [], None, empty_detail
    if not real.is_file():
        return False, [], None, empty_detail

    is_win_acl = (os.name == "nt") if windows_acl_mode is None else bool(windows_acl_mode)
    if not is_win_acl:
        try:
            mode = real.lstat().st_mode & 0o777
        except OSError:
            return False, [], None, empty_detail
        if mode & 0o077:
            return True, ["group_or_other"], None, {"excess_category_counts": {"group_or_other": 1}, "current_user_group_categories": []}
        return False, [], None, empty_detail

    run_acl = acl_runner or _default_acl_runner
    current_user_sid = _resolve_windows_owner_sid(run_acl)
    current_user_groups = _resolve_windows_user_group_sids(run_acl)
    try:
        proc = run_acl(_build_acl_sid_query_cmd(real))
    except OSError:
        return False, [], tr(f"Windows 保護未能確認（無法執行存取控制工具）: {real}", f"Windows protection could not be confirmed (access control tool could not run): {real}"), empty_detail
    if proc.returncode != 0:
        return False, [], tr(f"Windows 保護未能確認（存取控制工具查詢失敗）: {real}", f"Windows protection could not be confirmed (access control query failed): {real}"), empty_detail
    det = _classify_windows_acl_sids_detailed(
        proc.stdout or "",
        current_user_sid=current_user_sid,
        current_user_group_sids=current_user_groups,
    )
    if not det["sid_ok"]:
        return False, [], tr(f"Windows 保護未能確認（無法取得安全識別碼）: {real}", f"Windows protection could not be confirmed (could not get security identifiers): {real}"), empty_detail
    broad_cats = det["excess_categories"]
    if broad_cats:
        return True, broad_cats, None, {
            "excess_category_counts": det["excess_category_counts"],
            "current_user_group_categories": det["current_user_group_categories"],
        }
    return False, [], None, empty_detail


def _probe_token_file_permission(
    target: Path,
    *,
    home_dir: Path,
    acl_runner: Optional[Callable[[Sequence[str]], subprocess.CompletedProcess[str]]] = None,
    windows_acl_mode: Optional[bool] = None,
) -> Tuple[bool, List[str], Optional[str]]:
    """D56：唯讀量測含 token 設定檔權限是否比 D40/D46 寬鬆，回傳 (is_too_open, excess_categories, warning)。"""
    too_open, broad_cats, pwarn, _ = _probe_token_file_permission_detailed(
        target, home_dir=home_dir, acl_runner=acl_runner, windows_acl_mode=windows_acl_mode
    )
    return too_open, broad_cats, pwarn


def collect_permission_restore_snapshots(
    home_dir: Path,
    *,
    selected_clients: Optional[Sequence[str]] = None,
    acl_runner: Optional[Callable[[Sequence[str]], subprocess.CompletedProcess[str]]] = None,
    windows_acl_mode: Optional[bool] = None,
) -> List[Tuple[Path, Optional[int], Optional[str]]]:
    """D56：交易前記錄可能收緊權限之既有含 token 客戶端設定檔原權限（POSIX mode 或 Windows SDDL）。"""
    home_dir = resolve_checked_path(home_dir)
    selected = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)
    is_win_acl = (os.name == "nt") if windows_acl_mode is None else bool(windows_acl_mode)
    run_acl = acl_runner or _default_acl_runner
    candidates: List[Path] = []
    if "claude" in selected:
        candidates.append(home_dir / ".claude.json")
    if "codex" in selected:
        candidates.append(home_dir / ".codex" / "config.toml")
    if "gemini" in selected:
        candidates.append(home_dir / ".gemini" / "settings.json")
    if "antigravity" in selected:
        gdir = home_dir / ".gemini"
        p1 = gdir / "config" / "mcp_config.json"
        p2 = gdir / "antigravity" / "mcp_config.json"
        candidates.append(p1 if (p1.exists() or not p2.exists()) else p2)

    snaps: List[Tuple[Path, Optional[int], Optional[str]]] = []
    seen: set[Path] = set()
    for cand in candidates:
        try:
            real = _resolve_in_home_target(cand, home_dir=home_dir)
        except (OSError, PolicyViolationError):
            continue
        if real in seen or not real.is_file():
            continue
        seen.add(real)
        if not is_win_acl:
            try:
                snaps.append((real, real.lstat().st_mode & 0o777, None))
            except OSError:
                pass
        else:
            sddl = save_windows_acl_sddl(real, acl_runner=run_acl)
            if sddl:
                snaps.append((real, None, sddl))
    return snaps


def _default_claude_runner(args: Sequence[str], *, home_dir: Optional[Path] = None) -> subprocess.CompletedProcess[str]:
    env = build_external_cli_env(home_dir=home_dir)
    return subprocess.run(
        list(args),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5.0,
        check=False,
    )


def validate_local_token(agents_home: Path) -> Tuple[Optional[str], Optional[str]]:
    """D41：驗證本機 mcp_proxy.token 存在且符合 manage_memory_mcp_proxy.py 產生之 64 位十六進位格式。"""
    tok_path = agents_home / "security" / "mcp_proxy.token"
    if not tok_path.exists() or is_link_or_reparse(tok_path) or not tok_path.is_file():
        return None, tr("前置條件不足：找不到 mcp_proxy.token，請先讓服務建立權杖", "Prerequisite missing: mcp_proxy.token not found; let the service create the token first")
    raw_bytes, _ = read_file_once(tok_path, anchor=agents_home)
    val = raw_bytes.decode("utf-8", errors="ignore").strip()
    if not val:
        return None, tr("前置條件不足：mcp_proxy.token 為空，請先讓服務建立有效權杖", "Prerequisite missing: mcp_proxy.token is empty; let the service create a valid token first")
    if not _TOKEN_HEX_RE.fullmatch(val):
        return None, tr("前置條件不足：mcp_proxy.token 格式不符（需為 64 位十六進位字元），請先讓服務重建權杖", "Prerequisite missing: mcp_proxy.token is malformed (must be 64 hex characters); let the service recreate it")
    return val, None


def _combine_client_status(mcp_status: str, inst_status: str) -> str:
    if mcp_status == "indeterminate" or inst_status == "indeterminate":
        return "indeterminate"
    if mcp_status == "mismatch" or inst_status == "mismatch":
        return "mismatch"
    if mcp_status == "missing" or inst_status == "missing":
        return "missing"
    if mcp_status == "permission_too_open":
        return "permission_too_open"
    if mcp_status == "wired" and inst_status == "wired":
        return "wired"
    return "indeterminate"


def probe_clients(
    home_dir: Path,
    agents_home: Path,
    *,
    selected_clients: Optional[Sequence[str]] = None,
    port: int = DEFAULT_PROXY_PORT,
    claude_cli_finder: Optional[Callable[[], Optional[str]]] = None,
    claude_runner: Optional[Callable[[Sequence[str]], subprocess.CompletedProcess[str]]] = None,
    acl_runner: Optional[Callable[[Sequence[str]], subprocess.CompletedProcess[str]]] = None,
    windows_acl_mode: Optional[bool] = None,
) -> Dict[str, Any]:
    """D37/D39/D56：唯讀偵測四個客戶端接線、全域政策匯入與含 token 設定檔權限（絕不讀取 token 檔）。"""
    home_dir = resolve_checked_path(home_dir)
    agents_home = resolve_checked_path(agents_home)
    selected = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)
    find_claude = claude_cli_finder or (lambda: None if os.environ.get("INST01_DISABLE_CLAUDE_CLI") == "1" else shutil.which("claude"))
    run_claude = claude_runner or (lambda cmd: _default_claude_runner(cmd, home_dir=home_dir))

    detected: List[str] = []
    missing_wiring: List[Dict[str, Any]] = []
    indeterminate_clients: List[Dict[str, str]] = []
    permission_issues: List[Dict[str, Any]] = []
    permission_warnings: List[str] = []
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
            if mcp_status == "wired" and cjson.is_file():
                too_open, excess_cats, pwarn, pdetail = _probe_token_file_permission_detailed(
                    cjson, home_dir=home_dir, acl_runner=acl_runner, windows_acl_mode=windows_acl_mode
                )
                if pwarn:
                    permission_warnings.append(pwarn)
                if too_open:
                    mcp_status = "permission_too_open"
                    permission_issues.append({
                        "client": "claude",
                        "path": str(cjson),
                        "excess_categories": excess_cats,
                        "excess_category_counts": pdetail["excess_category_counts"],
                        "current_user_group_categories": pdetail["current_user_group_categories"],
                    })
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
            if mcp_status == "wired":
                too_open, excess_cats, pwarn, pdetail = _probe_token_file_permission_detailed(
                    cdir / "config.toml", home_dir=home_dir, acl_runner=acl_runner, windows_acl_mode=windows_acl_mode
                )
                if pwarn:
                    permission_warnings.append(pwarn)
                if too_open:
                    mcp_status = "permission_too_open"
                    permission_issues.append({
                        "client": "codex",
                        "path": str(cdir / "config.toml"),
                        "excess_categories": excess_cats,
                        "excess_category_counts": pdetail["excess_category_counts"],
                        "current_user_group_categories": pdetail["current_user_group_categories"],
                    })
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
            if mcp_status == "wired":
                too_open, excess_cats, pwarn, pdetail = _probe_token_file_permission_detailed(
                    gs, home_dir=home_dir, acl_runner=acl_runner, windows_acl_mode=windows_acl_mode
                )
                if pwarn:
                    permission_warnings.append(pwarn)
                if too_open:
                    mcp_status = "permission_too_open"
                    permission_issues.append({
                        "client": "gemini",
                        "path": str(gs),
                        "excess_categories": excess_cats,
                        "excess_category_counts": pdetail["excess_category_counts"],
                        "current_user_group_categories": pdetail["current_user_group_categories"],
                    })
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
                notes.append(tr("antigravity-ide/mcp_config.json 為 0 位元組空檔，依規範略過不覆寫", "antigravity-ide/mcp_config.json is an empty 0-byte file; skipped, not overwritten"))
            try:
                data, _, pstate = _read_json_config(target_cfg, home_dir=home_dir)
                mcp_status = _probe_json_mcp_entry(data, pstate, url_key="url", port=port, token=None)
                if mcp_status == "wired":
                    too_open, excess_cats, pwarn, pdetail = _probe_token_file_permission_detailed(
                        target_cfg, home_dir=home_dir, acl_runner=acl_runner, windows_acl_mode=windows_acl_mode
                    )
                    if pwarn:
                        permission_warnings.append(pwarn)
                    if too_open:
                        mcp_status = "permission_too_open"
                        permission_issues.append({
                            "client": "antigravity",
                            "path": str(target_cfg),
                            "excess_categories": excess_cats,
                            "excess_category_counts": pdetail["excess_category_counts"],
                            "current_user_group_categories": pdetail["current_user_group_categories"],
                        })
            except PolicyViolationError:
                mcp_status = "indeterminate"
                notes.append(tr("Antigravity 設定檔連結指向家目錄外，判為無法判定", "The Antigravity config link points outside the home directory; treated as indeterminate"))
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
        if st in ("missing", "mismatch", "permission_too_open"):
            entry: Dict[str, Any] = {"client": name, "reason": st}
            for pi in permission_issues:
                if pi["client"] == name:
                    entry["path"] = pi["path"]
                    entry["excess_categories"] = pi["excess_categories"]
                    entry["excess_category_counts"] = pi.get("excess_category_counts", {})
                    entry["current_user_group_categories"] = pi.get("current_user_group_categories", [])
            missing_wiring.append(entry)
        elif st == "indeterminate":
            indeterminate_clients.append({"client": name, "reason": "indeterminate"})

    return {
        "detected": detected,
        "missing_wiring": missing_wiring,
        "indeterminate_clients": indeterminate_clients,
        "permission_issues": permission_issues,
        "permission_warnings": permission_warnings,
        "needs_repair": len(missing_wiring) > 0,
        "has_indeterminate": len(indeterminate_clients) > 0,
        "skills_targets": [str(p) for p in resolve_skills_targets(home_dir)],
        "token_note": tr("token 一致性將於套用時核對", "Token consistency is checked when applying"),
        "details": details,
    }


def plan_clients(
    home_dir: Path,
    agents_home: Path,
    *,
    selected_clients: Optional[Sequence[str]] = None,
    port: int = DEFAULT_PROXY_PORT,
) -> List[Dict[str, Any]]:
    """產生客戶端修復／接線計畫清單。"""
    status = probe_clients(home_dir, agents_home, selected_clients=selected_clients, port=port)
    actions: List[Dict[str, Any]] = []
    for item in status["missing_wiring"]:
        act: Dict[str, Any] = {
            "client": item["client"],
            "action": "repair_permission_only" if item["reason"] == "permission_too_open" else "repair_client_wiring",
            "reason": item["reason"],
        }
        if "path" in item:
            act["path"] = item["path"]
        if "excess_categories" in item:
            act["excess_categories"] = item["excess_categories"]
        if "excess_category_counts" in item:
            act["excess_category_counts"] = item["excess_category_counts"]
        if "current_user_group_categories" in item:
            act["current_user_group_categories"] = item["current_user_group_categories"]
        actions.append(act)
    return actions


CLAUDE_SNAPSHOT_FILENAME = "claude_mcp_snapshot.json"


def _read_claude_entry_snapshot(home_dir: Path) -> Dict[str, Any]:
    """D43：讀取 .claude.json 內 memory-mcp-proxy 安裝前狀態（僅存於記憶體與 0600 快照）。"""
    cjson = home_dir / ".claude.json"
    data, _, pstate = _read_json_config(cjson, home_dir=home_dir)
    if pstate != "ok" or not isinstance(data, dict):
        return {"had_entry": False, "entry": None}
    servers = data.get("mcpServers")
    if not isinstance(servers, dict) or MCP_SERVER_NAME not in servers:
        return {"had_entry": False, "entry": None}
    entry = servers[MCP_SERVER_NAME]
    if not isinstance(entry, dict):
        return {"had_entry": False, "entry": None}
    url = entry.get("url")
    headers = entry.get("headers") if isinstance(entry.get("headers"), dict) else {}
    auth = headers.get("Authorization") if isinstance(headers, dict) else None
    return {
        "had_entry": True,
        "url": url if isinstance(url, str) else None,
        "auth": auth if isinstance(auth, str) else None,
    }


def compensate_claude_mcp(
    backup_dir: Path,
    *,
    home_dir: Path,
    claude_cli_finder: Optional[Callable[[], Optional[str]]] = None,
    claude_runner: Optional[Callable[[Sequence[str]], subprocess.CompletedProcess[str]]] = None,
) -> Optional[str]:
    """D43：回滾時依 0600 快照對 Claude CLI 執行補償（移除新增者或還原舊項目）；成功回傳 None，失敗回傳錯誤訊息。"""
    snap_path = backup_dir / CLAUDE_SNAPSHOT_FILENAME
    if not snap_path.is_file() or is_link_or_reparse(snap_path):
        return None
    raw, _ = read_file_once(snap_path, anchor=backup_dir)
    snap = json.loads(raw.decode("utf-8"))
    if not snap.get("changed"):
        return None
    find_claude = claude_cli_finder or (lambda: None if os.environ.get("INST01_DISABLE_CLAUDE_CLI") == "1" else shutil.which("claude"))
    claude_bin = find_claude()
    if not claude_bin:
        return tr("找不到 claude 命令列工具，無法補償 Claude MCP 變更", "claude CLI not found; cannot compensate the Claude MCP change")
    run_claude = claude_runner or (lambda cmd: _default_claude_runner(cmd, home_dir=home_dir))

    had_entry = bool(snap.get("had_entry"))
    if not had_entry:
        get_before = run_claude([claude_bin, "mcp", "get", MCP_SERVER_NAME])
        if get_before.returncode != 0:
            # 目標狀態（原本就不存在）已成立，視為補償成功
            return None
        run_claude([claude_bin, "mcp", "remove", "--scope", "user", MCP_SERVER_NAME])
        get_after = run_claude([claude_bin, "mcp", "get", MCP_SERVER_NAME])
        if get_after.returncode != 0:
            return None
        return tr("Claude MCP 補償移除後項目仍存在", "Claude MCP entry still exists after compensating removal")

    old_url = snap.get("url")
    old_auth = snap.get("auth")
    if not isinstance(old_url, str) or not old_url:
        return tr("Claude 快照缺少舊項目網址，無法補償還原", "Claude snapshot lacks the old entry URL; cannot restore it")
    get_before = run_claude([claude_bin, "mcp", "get", MCP_SERVER_NAME])
    if get_before.returncode == 0:
        run_claude([claude_bin, "mcp", "remove", "--scope", "user", MCP_SERVER_NAME])
    restore_cmd = [claude_bin, "mcp", "add", "--scope", "user", "--transport", "http", MCP_SERVER_NAME, old_url]
    if isinstance(old_auth, str) and old_auth:
        restore_cmd.extend(["--header", f"Authorization: {old_auth}"])
    add_proc = run_claude(restore_cmd)
    get_after = run_claude([claude_bin, "mcp", "get", MCP_SERVER_NAME])
    if add_proc.returncode == 0 and get_after.returncode == 0:
        return None
    if get_after.returncode == 0 and old_url in (get_after.stdout or "") and add_proc.returncode == 0:
        return None
    return tr(f"Claude MCP 補償還原舊項目失敗（exit={add_proc.returncode}）", f"Claude MCP failed to restore the old entry (exit={add_proc.returncode})")


def collect_client_write_targets(
    home_dir: Path,
    agents_home: Path,
    *,
    selected_clients: Optional[Sequence[str]] = None,
    probe_status: Optional[Dict[str, Any]] = None,
) -> List[Tuple[Path, str]]:
    """收集可能寫入的既有或新建客戶端檔案（已解析家目錄內連結並去重；D60 排除預覽判為 indeterminate 者），供事前備份與快照使用。"""
    home_dir = resolve_checked_path(home_dir)
    agents_home = resolve_checked_path(agents_home)
    selected = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)
    details = (
        probe_status.get("details", {})
        if isinstance(probe_status, dict)
        else probe_clients(home_dir, agents_home, selected_clients=selected_clients).get("details", {})
    )
    candidates: List[Tuple[Path, str]] = []
    if "claude" in selected and ((home_dir / ".claude").is_dir() or (home_dir / ".claude.json").is_file()):
        c_det = details.get("claude", {})
        if c_det.get("inst_status") != "indeterminate":
            candidates.append((home_dir / ".claude" / "CLAUDE.md", "clients/claude_CLAUDE.md"))
        if (home_dir / ".claude.json").is_file() and c_det.get("mcp_status") != "indeterminate":
            candidates.append((home_dir / ".claude.json", "clients/claude.json"))
    if "codex" in selected and (home_dir / ".codex").is_dir():
        x_det = details.get("codex", {})
        if x_det.get("inst_status") != "indeterminate":
            candidates.append((home_dir / ".codex" / "AGENTS.md", "clients/codex_AGENTS.md"))
        if x_det.get("mcp_status") != "indeterminate":
            candidates.append((home_dir / ".codex" / "config.toml", "clients/codex_config.toml"))
    if "gemini" in selected and ((home_dir / ".gemini").is_dir() or (home_dir / ".gemini" / "settings.json").is_file()):
        g_det = details.get("gemini", {})
        if g_det.get("inst_status") != "indeterminate":
            candidates.append((home_dir / ".gemini" / "GEMINI.md", "clients/gemini_GEMINI.md"))
        if g_det.get("mcp_status") != "indeterminate":
            candidates.append((home_dir / ".gemini" / "settings.json", "clients/gemini_settings.json"))
    if "antigravity" in selected:
        a_det = details.get("antigravity", {})
        if a_det.get("mcp_status") != "indeterminate":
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
    port: int = DEFAULT_PROXY_PORT,
    backup_dir: Optional[Path] = None,
    backup_fn: Optional[Callable[[Path, str], None]] = None,
    created_fn: Optional[Callable[[Path], None]] = None,
    strict_permissions: bool = False,
    on_created_written: Optional[Callable[[Path], None]] = None,
    selected_clients: Optional[Sequence[str]] = None,
    claude_cli_finder: Optional[Callable[[], Optional[str]]] = None,
    claude_runner: Optional[Callable[[Sequence[str]], subprocess.CompletedProcess[str]]] = None,
    acl_runner: Optional[Callable[[Sequence[str]], subprocess.CompletedProcess[str]]] = None,
    windows_acl_mode: Optional[bool] = None,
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
    tighten_failed_paths: List[str] = []
    acl_unknown_paths: List[str] = []
    failed_acl_records: Dict[str, Dict[str, Any]] = {}
    cleared_acl_paths: List[str] = []
    warnings: List[str] = []
    attention_needed: List[Dict[str, Any]] = []
    windows_acl_summary: Dict[str, Dict[str, Any]] = {}
    written_real_paths: set[Path] = set()
    backed_up_paths: set[Path] = set()
    is_win_acl = (os.name == "nt") if windows_acl_mode is None else bool(windows_acl_mode)
    run_acl = acl_runner or _default_acl_runner

    def _write_text_with_tracking(target: Path, text: str, bak_rel: str, *, contains_token: bool) -> None:
        real = _resolve_in_home_target(target, home_dir=home_dir)
        if real in written_real_paths:
            return
        existed = real.is_file()
        write_mode = 0o600 if contains_token else 0o644
        if existed:
            if not is_win_acl:
                orig_mode = real.lstat().st_mode & 0o777
                if contains_token:
                    if orig_mode & 0o077:
                        write_mode = 0o600
                        tightened_permissions.append(str(real))
                    else:
                        write_mode = orig_mode
                    cleared_acl_paths.append(str(real))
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
        if is_win_acl and contains_token:
            acl_res = _inspect_and_tighten_windows_acl(real, acl_runner=run_acl)
            windows_acl_summary[str(real)] = {
                "status": acl_res["status"],
                "categories": acl_res["categories"],
                "diagnostics": acl_res.get("diagnostics", []),
            }
            if acl_res.get("acl_restore_failed"):
                acl_unknown_paths.append(str(real))
            if acl_res["tightened"]:
                tightened_permissions.append(str(real))
            if acl_res["status"] in ("tightened", "already_private"):
                cleared_acl_paths.append(str(real))
            else:
                tighten_failed_paths.append(str(real))
                failed_acl_records[str(real)] = {
                    "status": acl_res["status"],
                    "categories": acl_res["categories"],
                    "diagnostics": acl_res.get("diagnostics", []),
                }
            if acl_res["warning"]:
                warnings.append(acl_res["warning"])
                attention_needed.append({
                    "path": str(real),
                    "reason": acl_res["warning"],
                    "diagnostics": acl_res.get("diagnostics", []),
                })
        written_real_paths.add(real)
        if not existed and on_created_written is not None:
            on_created_written(real)
        touched_files.append(str(real))

    def _tighten_existing_token_file_if_needed(target: Path) -> str:
        """D56/D59：內容已一致但權限過寬時，僅收緊權限不改內容；失敗或無法確認時回傳 tighten_failed，絕不假成功。"""
        too_open, _excess, pwarn = _probe_token_file_permission(
            target, home_dir=home_dir, acl_runner=run_acl, windows_acl_mode=is_win_acl
        )
        real = _resolve_in_home_target(target, home_dir=home_dir)
        if pwarn:
            warnings.append(pwarn)
            attention_needed.append({"path": str(real), "reason": pwarn, "diagnostics": []})
            tighten_failed_paths.append(str(real))
            failed_acl_records[str(real)] = {"status": "unverified", "categories": [], "diagnostics": []}
            return "tighten_failed"
        if not too_open:
            cleared_acl_paths.append(str(real))
            return "unchanged"
        if not strict_permissions:
            return "unchanged"
        if not is_win_acl:
            chmod_safe(real, 0o600, anchor=home_dir)
            tightened_permissions.append(str(real))
            cleared_acl_paths.append(str(real))
            return "permission_tightened"
        acl_res = _inspect_and_tighten_windows_acl(real, acl_runner=run_acl)
        windows_acl_summary[str(real)] = {
            "status": acl_res["status"],
            "categories": acl_res["categories"],
            "diagnostics": acl_res.get("diagnostics", []),
        }
        if acl_res.get("acl_restore_failed"):
            acl_unknown_paths.append(str(real))
            if acl_res["warning"]:
                warnings.append(acl_res["warning"])
                attention_needed.append({
                    "path": str(real),
                    "reason": acl_res["warning"],
                    "diagnostics": acl_res.get("diagnostics", []),
                })
            tighten_failed_paths.append(str(real))
            failed_acl_records[str(real)] = {
                "status": acl_res["status"],
                "categories": acl_res["categories"],
                "diagnostics": acl_res.get("diagnostics", []),
            }
            return "acl_unknown"
        if acl_res["tightened"] or acl_res["status"] == "already_private":
            if acl_res["tightened"]:
                tightened_permissions.append(str(real))
            cleared_acl_paths.append(str(real))
            return "permission_tightened" if acl_res["tightened"] else "unchanged"
        if acl_res["warning"]:
            warnings.append(acl_res["warning"])
            attention_needed.append({
                "path": str(real),
                "reason": acl_res["warning"],
                "diagnostics": acl_res.get("diagnostics", []),
            })
        tighten_failed_paths.append(str(real))
        failed_acl_records[str(real)] = {
            "status": acl_res["status"],
            "categories": acl_res["categories"],
            "diagnostics": acl_res.get("diagnostics", []),
        }
        return "tighten_failed"

    # 全域指令檔受管區塊（Claude、Codex、Gemini）；D45：有 .claude.json 但無 .claude 目錄時須建立目錄並寫入 CLAUDE.md
    for name, dotdir, inst_name in CLIENT_INSTRUCTION_MAP:
        if name not in selected:
            continue
        cdir = home_dir / dotdir
        if name == "claude" and not cdir.exists() and (home_dir / ".claude.json").is_file():
            mkdir_safe(cdir, anchor=home_dir, mode=0o755)
        if not cdir.is_dir() or is_link_or_reparse(cdir):
            continue
        inst_file = cdir / inst_name
        real_inst = _resolve_in_home_target(inst_file, home_dir=home_dir)
        existed = real_inst.is_file()
        try:
            orig = read_file_once(real_inst, anchor=home_dir)[0].decode("utf-8") if existed else ""
        except OSError:
            skipped_indeterminate[f"{name}_instruction"] = tr(f"{name} 指令檔無法讀取，略過不覆寫", f"{name} instruction file is unreadable; skipped, not overwritten")
            results[f"{name}_instruction"] = "indeterminate"
            continue
        updated, status = _upsert_policy_import_block(orig, agents_home)
        results[f"{name}_instruction"] = status
        if status != "unchanged":
            _write_text_with_tracking(real_inst, updated, f"clients/{name}_{inst_name}", contains_token=False)

    # 1. Claude Code MCP（D43：補償式交易——先存 0600 快照，先試探可新增再替換，失敗立即以舊值還原）
    if "claude" in selected and ((home_dir / ".claude").is_dir() or (home_dir / ".claude.json").is_file()):
        claude_bin = find_claude()
        if claude_bin:
            get_proc = run_claude([claude_bin, "mcp", "get", MCP_SERVER_NAME])
            already_ok = get_proc.returncode == 0 and _expected_url(port) in (get_proc.stdout or "")
            if already_ok and (not token or f"Bearer {token}" in (get_proc.stdout or "")):
                cjson = home_dir / ".claude.json"
                results["claude_mcp"] = _tighten_existing_token_file_if_needed(cjson) if cjson.is_file() else "unchanged"
            else:
                snap = _read_claude_entry_snapshot(home_dir)
                if get_proc.returncode == 0 and (
                    not snap.get("had_entry")
                    or not isinstance(snap.get("url"), str)
                    or not snap.get("url")
                ):
                    # D53：CLI 查得既有項目但設定檔查無紀錄或缺少舊網址，判為無法判定且不進行 Claude 變更
                    reason = tr("Claude 命令列查得既有項目，但 .claude.json 查無對應紀錄或缺少舊項目網址，無法判定補償快照，略過變更（需人工確認）", "The claude CLI reports an existing entry but .claude.json has no matching record or old URL; cannot build a compensation snapshot, change skipped (manual check needed)")
                    results["claude_mcp"] = "indeterminate"
                    skipped_indeterminate["claude_mcp"] = reason
                    warnings.append(reason)
                    attention_needed.append({"path": "claude_mcp", "reason": reason})
                else:
                    snap["changed"] = True
                    if backup_dir is not None:
                        atomic_write_bytes(
                            backup_dir / CLAUDE_SNAPSHOT_FILENAME,
                            (json.dumps(snap, ensure_ascii=False) + "\n").encode("utf-8"),
                            anchor=backup_dir,
                            mode=0o600,
                        )

                    add_cmd = [
                        claude_bin, "mcp", "add", "--scope", "user",
                        "--transport", "http", MCP_SERVER_NAME, _expected_url(port),
                    ]
                    if token:
                        add_cmd.extend(["--header", f"Authorization: Bearer {token}"])

                    if get_proc.returncode == 0:
                        # 替換前先以暫時名稱確認 CLI 可新增，避免移除後才發現新增不可用
                        probe_name = f"{MCP_SERVER_NAME}-probe-{os.getpid()}"
                        probe_cmd = [
                            claude_bin, "mcp", "add", "--scope", "user",
                            "--transport", "http", probe_name, _expected_url(port),
                        ]
                        if token:
                            probe_cmd.extend(["--header", f"Authorization: Bearer {token}"])
                        probe_add = run_claude(probe_cmd)
                        if probe_add.returncode != 0:
                            raise RuntimeError(tr(f"Claude Code MCP 新增預檢失敗（已保留原項目，exit={probe_add.returncode}）", f"Claude Code MCP add pre-check failed (original entry kept, exit={probe_add.returncode})"))
                        run_claude([claude_bin, "mcp", "remove", "--scope", "user", probe_name])

                        rm_old = run_claude([claude_bin, "mcp", "remove", "--scope", "user", MCP_SERVER_NAME])
                        if rm_old.returncode != 0:
                            raise RuntimeError(tr(f"Claude Code MCP 移除舊項目失敗（exit={rm_old.returncode}）", f"Claude Code MCP failed to remove the old entry (exit={rm_old.returncode})"))
                        add_proc = run_claude(add_cmd)
                        if add_proc.returncode != 0:
                            # 替換失敗，立即以快照舊值還原
                            old_url = snap.get("url")
                            old_auth = snap.get("auth")
                            if isinstance(old_url, str) and old_url:
                                rev_cmd = [claude_bin, "mcp", "add", "--scope", "user", "--transport", "http", MCP_SERVER_NAME, old_url]
                                if isinstance(old_auth, str) and old_auth:
                                    rev_cmd.extend(["--header", f"Authorization: {old_auth}"])
                                run_claude(rev_cmd)
                            raise RuntimeError(tr(f"Claude Code MCP 替換新增失敗（已嘗試還原舊項目，exit={add_proc.returncode}）", f"Claude Code MCP replacement failed (tried to restore the old entry, exit={add_proc.returncode})"))
                    else:
                        add_proc = run_claude(add_cmd)
                        if add_proc.returncode != 0:
                            raise RuntimeError(tr(f"Claude Code MCP 接線失敗（exit={add_proc.returncode}）", f"Claude Code MCP wiring failed (exit={add_proc.returncode})"))
                    results["claude_mcp"] = "wired"
        else:
            skipped_indeterminate["claude_mcp"] = tr("缺少 claude 命令列工具，需手動接線（不直接覆寫 .claude.json）", "claude CLI missing; wire it manually (.claude.json is not overwritten directly)")
            results["claude_mcp"] = "indeterminate"

    # 2. Codex config.toml
    if "codex" in selected and (home_dir / ".codex").is_dir():
        cfg_toml = home_dir / ".codex" / "config.toml"
        data, raw_text, pstate = _read_codex_toml(cfg_toml, home_dir=home_dir)
        if pstate in ("invalid", "unreadable"):
            skipped_indeterminate["codex_mcp"] = tr(f"Codex config.toml {'無法讀取' if pstate == 'unreadable' else '解析失敗'}，略過不修改", f"Codex config.toml {'is unreadable' if pstate == 'unreadable' else 'failed to parse'}; skipped, not modified")
            results["codex_mcp"] = "indeterminate"
        else:
            st = _probe_codex_mcp(data, pstate, port=port, token=token or None)
            if st == "wired":
                results["codex_mcp"] = _tighten_existing_token_file_if_needed(cfg_toml)
            elif st == "indeterminate":
                skipped_indeterminate["codex_mcp"] = tr("Codex config.toml 格式無法安全判定，略過", "Codex config.toml format cannot be determined safely; skipped")
                results["codex_mcp"] = "indeterminate"
            else:
                new_toml, edit_status = _edit_codex_toml_text(raw_text, port=port, token=token)
                if edit_status != "wired":
                    skipped_indeterminate["codex_mcp"] = tr("Codex config.toml 目標表無法安全文字定位，已略過不附加重複宣告", "Codex config.toml target table cannot be located safely; skipped to avoid a duplicate declaration")
                    results["codex_mcp"] = "indeterminate"
                else:
                    _write_text_with_tracking(cfg_toml, new_toml, "clients/codex_config.toml", contains_token=True)
                    real_toml = _resolve_in_home_target(cfg_toml, home_dir=home_dir)
                    tomllib.loads(read_file_once(real_toml, anchor=home_dir)[0].decode("utf-8"))
                    results["codex_mcp"] = "wired"

    # 3. Gemini settings.json
    if "gemini" in selected and ((home_dir / ".gemini").is_dir() or (home_dir / ".gemini" / "settings.json").is_file()):
        gs = home_dir / ".gemini" / "settings.json"
        data, indent, pstate = _read_json_config(gs, home_dir=home_dir)
        if pstate in ("empty", "invalid", "unreadable"):
            skipped_indeterminate["gemini_mcp"] = tr(f"Gemini settings.json {'無法讀取' if pstate == 'unreadable' else f'為 {pstate}'}，略過不覆寫", f"Gemini settings.json {'is unreadable' if pstate == 'unreadable' else f'is {pstate}'}; skipped, not overwritten")
            results["gemini_mcp"] = "indeterminate"
        else:
            st = _probe_json_mcp_entry(data, pstate, url_key="httpUrl", port=port, token=token or None)
            if st == "wired":
                results["gemini_mcp"] = _tighten_existing_token_file_if_needed(gs)
            elif st == "indeterminate":
                skipped_indeterminate["gemini_mcp"] = tr("Gemini mcpServers 結構非物件，略過", "Gemini mcpServers is not an object; skipped")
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
            if pstate in ("empty", "invalid", "unreadable"):
                skipped_indeterminate["antigravity_mcp"] = tr(f"Antigravity 設定檔{'無法讀取' if pstate == 'unreadable' else f'為 {pstate}'}，略過不覆寫", f"Antigravity config {'is unreadable' if pstate == 'unreadable' else f'is {pstate}'}; skipped, not overwritten")
                results["antigravity_mcp"] = "indeterminate"
            else:
                st = _probe_json_mcp_entry(data, pstate, url_key="url", port=port, token=token or None)
                if st == "wired":
                    results["antigravity_mcp"] = _tighten_existing_token_file_if_needed(target_ag)
                elif st == "indeterminate":
                    skipped_indeterminate["antigravity_mcp"] = tr("Antigravity mcpServers 結構非物件，略過", "Antigravity mcpServers is not an object; skipped")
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

    _update_unfixable_acl_paths(agents_home, failed_acl_records, cleared_acl_paths)

    if acl_unknown_paths:
        return {
            "ok": False,
            "applied": True,
            "status": "acl_unknown",
            "acl_unknown": True,
            "acl_unknown_paths": acl_unknown_paths,
            "exit_code": 3,
            "error": tr(f"存取控制處於未知狀態，需人工處理（目標：{', '.join(acl_unknown_paths)}）", f"Access control is in an unknown state; manual action needed (targets: {', '.join(acl_unknown_paths)})"),
            "results": results,
            "touched_files": touched_files,
            "skipped_indeterminate": skipped_indeterminate,
            "tightened_permissions": tightened_permissions,
            "tighten_failed_paths": tighten_failed_paths,
            "warnings": warnings,
            "attention_needed": attention_needed,
            "windows_acl_summary": windows_acl_summary,
        }

    return {
        "ok": True,
        "applied": True,
        "status": "ok_with_warnings" if tighten_failed_paths else "ok",
        "ok_with_warnings": bool(tighten_failed_paths),
        "tighten_failed_paths": tighten_failed_paths,
        "results": results,
        "touched_files": touched_files,
        "skipped_indeterminate": skipped_indeterminate,
        "tightened_permissions": tightened_permissions,
        "warnings": warnings,
        "attention_needed": attention_needed,
        "windows_acl_summary": windows_acl_summary,
    }
