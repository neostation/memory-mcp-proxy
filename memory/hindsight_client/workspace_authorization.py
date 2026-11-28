"""Workspace 唯讀授權；與既有記憶召回 state 分離，禁止 fallback 繼承。

前置：宿主提供 session 與 cwd，既有 resolver 確認 project。
輸入：當輪使用者 prompt／tool payload；輸出：allow/revoke/unspecified 紀錄。
失敗：身分缺失、JSON 無效、scope 不合或命令無法安全解析均不授權搜尋。
驗證：隔離 test_workspace_authorization.py；回滾：使用本次備份 restore.sh。
本 gate 僅決定搜尋授權，不能豁免 secrets、agentignore 或其他安全檢查。
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import shlex
import uuid

from common import RUNTIME_STATE_DIR, _atomic_write_private_json, runtime_state_paths
from project_root_resolver import resolve_project_root


def authorization_intent(prompt: str) -> str:
    # 引述、範例與程式碼不是授權指令；否定搜尋優先，禁止修改不等於撤銷讀取。
    text = re.sub(r'```[\s\S]*?```|`[^`\n]*`|「[^」]*」|“[^”]*”|"[^"\n]*"|\x27[^\x27\n]*\x27', '', prompt).lower()
    text = re.sub(r'(?m)^\s*>.*$', '', text)
    target = r'(?:工作區|workspace|repo(?:sitory)?|專案|檔案|資料夾|目錄|原始碼|hooks?|搜尋|驗證|讀取|授權)'
    if re.search(r'(?:撤銷|取消|收回)[^。；;\n]{0,20}(?:授權|搜尋|驗證|讀取|檢查|診斷|盤點|比對)', text):
        return 'revoke'
    negative = r'(?:不要|禁止|不得|停止|不准|勿|不允許|不必|不用|無需|別|不)\s*(?:(?:再|去|先|繼續|進行)\s*)*(?:授權|允許|搜尋|掃描|驗證|讀取|檢查|診斷|盤點|比對)'
    # 禁止碰敏感／排除內容是既有安全邊界，不撤銷其他明確唯讀操作。
    intent_text = re.sub(negative + r'\s*(?:secrets?|agentignore|敏感|排除|憑證|\.env)[^。；;，,\n]*', '', text)
    if re.search(negative, intent_text):
        return 'revoke'
    if re.search(r'\b(?:do not|don.t|never|stop)\s+(?:search|scan|read|inspect|verify)\b', text):
        return 'revoke'
    if re.search(r'(?:唯讀|只讀)\s*(?:診斷|驗證|檢查|讀取|盤點|搜尋)', text):
        return 'allow'
    if re.search(r'(?:授權|允許)[^。；;\n]{0,24}(?:讀取|驗證|檢查|搜尋|診斷)', text):
        return 'allow'
    if re.search(r'(?:請|幫我|需要|執行)[^。；;\n]{0,12}(?:檢查|驗證|比對|讀取|搜尋|盤點)[^。；;\n]{0,30}' + target, text):
        return 'allow'
    if re.search(r'(?:請)?驗檔|\b(?:inspect|verify|read|search)\s+(?:the\s+)?(?:workspace|repo(?:sitory)?|files?|source|hooks?)\b', text):
        return 'allow'
    return 'unspecified'


def identity(payload: dict) -> dict:
    # generic id 與 os.getcwd() 不可補成授權身分。
    session = next((payload[k].strip() for k in ('session_id', 'sessionId', 'conversationId')
                    if isinstance(payload.get(k), str) and payload[k].strip()), '')
    cwd = payload.get('cwd')
    if not session or len(session) > 256 or not isinstance(cwd, str) or not pathlib.Path(cwd).is_absolute():
        return {}
    try:
        directory = pathlib.Path(cwd).resolve(strict=True)
        result = resolve_project_root(directory)
        if not result.resolved or not result.root:
            return {}
        return {'session_id': session, 'project_root': result.root, 'mode': 'read_only'}
    except (OSError, RuntimeError, ValueError):
        return {}


def state_path(scope: dict) -> pathlib.Path:
    digest = hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest()
    return RUNTIME_STATE_DIR / ('workspace-authorization-' + digest + '.json')


def read_authorization(payload: dict, *, require_runtime: bool = True) -> dict:
    scope = identity(payload)
    if not scope:
        return {}
    # 只讀 exact runtime path 的失敗標記，不使用無 session fallback。
    status = {}
    if require_runtime:
        for runtime in runtime_state_paths(payload):
            try:
                status = json.loads(runtime.read_text())
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                return {}
            if not isinstance(status, dict) or status.get('workspace_authorization_error') is not False:
                return {}
            break
        if not status:
            return {}
    path = state_path(scope)
    try:
        if path.is_symlink():
            return {}
        value = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(value, dict) or value.get('version') != 1 or value.get('identity') != scope:
        return {}
    if value.get('decision') not in ('allow', 'revoke', 'unspecified'):
        return {}
    if not isinstance(value.get('revision'), str) or not value['revision']:
        return {}
    if require_runtime and status.get('workspace_authorization_revision') != value['revision']:
        return {}
    if require_runtime and value['decision'] == 'allow' and status.get('workspace_search_allowed') is not True:
        return {}
    roots = value.get('roots')
    if not isinstance(roots, list):
        return {}
    for root in roots:
        if not isinstance(root, str) or not pathlib.Path(root).is_absolute():
            return {}
        try:
            canonical = pathlib.Path(root).resolve(strict=True)
            if str(canonical) != root:
                return {}
            canonical.relative_to(pathlib.Path(scope['project_root']))
        except (OSError, ValueError, RuntimeError):
            return {}
    return value


def prompt_roots(prompt: str, scope: dict, cwd: str) -> list[str]:
    # 若明列路徑，僅授權那些路徑；無明列時，以宿主 cwd 為上限，不擴至 project root。
    quoted = re.findall(r'`([^`\n]+)`|"([^"\n]+)"|\x27([^\x27\n]+)\x27|「([^」\n]+)」', prompt)
    explicit = [(next(part for part in match if part), '') for match in quoted]
    explicit.extend(('', path) for path in re.findall(r'(?<![\w/])(\/[\w./-]+)', prompt))
    bare = re.findall(r'(?:驗證|讀取|檢查|比對|盤點|搜尋)\s+([A-Za-z0-9_.~/][A-Za-z0-9_./~-]*)(?=$|[\s，。；;])', prompt)
    generic = {'workspace', 'repo', 'repository', 'hook', 'hooks', 'live'}
    explicit.extend((value, '') for value in bare if value.lower() not in generic)
    roots = []
    for quoted, absolute in explicit:
        value = quoted or absolute
        try:
            path = pathlib.Path(value)
            path = (path if path.is_absolute() else pathlib.Path(cwd) / path).resolve(strict=True)
            path.relative_to(pathlib.Path(scope['project_root']))
            roots.append(str(path))
        except (OSError, RuntimeError, ValueError):
            # 不把無法確認或 project 外的明列路徑降級成全 cwd 授權。
            return []
    return sorted(set(roots)) if roots else [str(pathlib.Path(cwd).resolve(strict=True))]


def update_authorization(payload: dict, prompt: str) -> dict:
    scope = identity(payload)
    intent = authorization_intent(prompt)
    previous = read_authorization(payload, require_runtime=False) if scope else {}
    value = {'version': 1, 'identity': scope, 'intent': intent, 'decision': 'unspecified',
             'roots': [], 'inherited': False, 'revision': uuid.uuid4().hex}
    if not scope:
        return value
    if intent == 'allow':
        value.update(decision='allow', roots=prompt_roots(prompt, scope, payload['cwd']))
    elif intent == 'revoke':
        value['decision'] = 'revoke'
    elif previous.get('decision') in ('allow', 'revoke'):
        value.update(decision=previous['decision'], roots=previous.get('roots', []), inherited=True)
    try:
        _atomic_write_private_json(state_path(scope), value)
    except OSError:
        # 寫入失敗即失效舊授權；router 另記 exact runtime error 作第二道拒絕。
        state_path(scope).unlink(missing_ok=True)
        raise
    return value


def invalidate_authorization(payload: dict) -> None:
    """router 無法完成當輪 runtime 時失效新 grant，避免下輪沿用半筆交易。"""
    scope = identity(payload)
    if scope:
        state_path(scope).unlink(missing_ok=True)


def workspace_allowed(payload: dict, command: str | None = None) -> bool:
    value = read_authorization(payload)
    roots = value.get('roots')
    if value.get('decision') != 'allow' or not isinstance(roots, list) or not roots:
        return False
    if command is None:
        return True
    return readonly_search_in_scope(payload, command, roots)


def readonly_search_in_scope(payload: dict, command: str, roots: list[str]) -> bool:
    # 只豁免可辨識的單一唯讀搜尋；shell 包裝、重導向、指令替換不取得豁免。
    if any(c in command for c in ('\n', ';', '|', '&', '>', '<', '$', '`')):
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    if not tokens or tokens[0] not in ('ls', 'grep', 'rg'):
        return False
    tool, args = tokens[0], tokens[1:]
    paths = []
    pattern_seen = tool == 'ls'
    options = True
    for arg in args:
        if options and arg == '--':
            options = False
            continue
        if options and arg.startswith('-'):
            safe = {'ls': r'-[alhd1]+', 'grep': r'-[nEHhilvFcsq]+', 'rg': r'-[nHilvFcsq]+'}
            if not re.fullmatch(safe[tool], arg):
                return False
            continue
        if not pattern_seen:
            pattern_seen = True
            continue
        paths.append(arg)
    if not pattern_seen:
        return False
    working = payload.get('tool_input', {})
    working = working.get('workdir', payload.get('cwd')) if isinstance(working, dict) else payload.get('cwd')
    try:
        if not isinstance(working, str) or not pathlib.Path(working).is_absolute():
            return False
        cwd = pathlib.Path(working).resolve(strict=True)
        for raw in paths or ['.']:
            if any(c in raw for c in '*?[]~'):
                return False
            path = pathlib.Path(raw)
            path = (path if path.is_absolute() else cwd / path).resolve(strict=True)
            if tool != 'ls' and not path.is_file():
                return False
            if not any(path == pathlib.Path(root) or pathlib.Path(root) in path.parents for root in roots):
                return False
    except (OSError, RuntimeError, ValueError, TypeError):
        return False
    return True
