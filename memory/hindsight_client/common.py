#!/usr/bin/env python3
from __future__ import annotations
from pathlib import Path

import json
import os
import pathlib
import re
import sys
import textwrap
import urllib.error
import urllib.request
import hashlib
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass
from typing import Any

if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


BASE_DIR = pathlib.Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR.parent.parent / "conf" / "hindsight.json"
CONFIG_PATH_ENV_KEYS = ("CODEX_HINDSIGHT_CONFIG_PATH", "HINDSIGHT_HOOK_CONFIG_PATH")
HOME_DIR = pathlib.Path.home()
DEFAULT_RUNTIME_STATE_DIR = pathlib.Path(os.environ.get("TMPDIR") or "/tmp") / "codex-hindsight-hooks"
DEFAULT_LOCAL_MEMORY_ROOT = (
    pathlib.Path(os.environ.get("XDG_DATA_HOME") or str(HOME_DIR / ".local/share"))
    / "agent-memory/Codex_MB_SubagentMemory"
)
DEFAULT_CODEX_EXACT_NOTES_ROOT = HOME_DIR / ".codex/memories/extensions/ad_hoc/notes"
DEFAULT_LOCAL_EVENT_ROOT = (
    pathlib.Path(os.environ.get("XDG_DATA_HOME") or str(HOME_DIR / ".local/share"))
    / "agent-memory/hindsight-hooks"
)
DEFAULT_WORKSPACE_STATE_SUBDIR = ".codex-hindsight-hooks"
RUNTIME_STATE_DIR = pathlib.Path(
    os.environ.get("CODEX_HINDSIGHT_RUNTIME_STATE_DIR") or str(DEFAULT_RUNTIME_STATE_DIR)
).expanduser()
LOCAL_MEMORY_ROOT = pathlib.Path(
    os.environ.get("CODEX_HINDSIGHT_LOCAL_MEMORY_ROOT") or str(DEFAULT_LOCAL_MEMORY_ROOT)
).expanduser()
CODEX_EXACT_NOTES_ROOT = pathlib.Path(
    os.environ.get("CODEX_HINDSIGHT_EXACT_NOTES_ROOT") or str(DEFAULT_CODEX_EXACT_NOTES_ROOT)
).expanduser()
LOCAL_EVENT_ROOT = pathlib.Path(
    os.environ.get("CODEX_HINDSIGHT_LOCAL_EVENT_ROOT") or str(DEFAULT_LOCAL_EVENT_ROOT)
).expanduser()
LOCAL_EVENT_JOURNAL_PATH = LOCAL_EVENT_ROOT / "stop-memory-events.jsonl"
LOCAL_INVOCATION_TRACE_PATH = LOCAL_EVENT_ROOT / "hook-invocations.jsonl"
PROMPT_CHECKPOINT_ROOT = LOCAL_EVENT_ROOT / "prompt-checkpoints"
KNOWN_AGENTS = (
    "frontend_backend",
    "system_deploy",
    "app",
    "debug",
    "security_expert",
    "network_services",
    "data_structure_analyst",
    "ai_expert",
    "ui_ux_expert",
    "design_expert",
    "nas_expert",
    "home_automation_expert",
    "workflow_expert",
    "finance_crypto_expert",
)


def _stderr(message: str) -> None:
    print(message, file=sys.stderr)


def fail_open(message: str) -> None:
    _stderr(f"[hindsight-hooks] {message}")



# 跨平台全域追蹤路徑
GLOBAL_TRACE_DIR = Path.home() / ".agents" / "logs"
GLOBAL_TRACE_DIR.mkdir(parents=True, exist_ok=True)
GLOBAL_TRACE_PATH = GLOBAL_TRACE_DIR / "hook_trace.log"

def trace_event(hook_name: str, message: str) -> None:
    pass



def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def append_jsonl(path: pathlib.Path, record: dict[str, Any]) -> None:
    """Durably append one JSON object without rewriting existing evidence."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    encoded = (json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    descriptor = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        os.write(descriptor, encoded)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def trace_invocation(hook_name: str, outcome: str, **metadata: Any) -> None:
    """Write a content-free invocation trace suitable for lifecycle evidence."""
    safe_metadata: dict[str, Any] = {}
    for key, value in metadata.items():
        if key not in {
            "event_id",
            "project_id",
            "agent_id",
            "provider_id",
            "payload_present",
            "prompt_source",
            "status",
            "cwd_hash",
        }:
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            safe_metadata[key] = value
    record = {
        "version": 1,
        "timestamp": utc_now(),
        "invocation_id": uuid.uuid4().hex,
        "hook": hook_name,
        "outcome": outcome,
        "metadata": safe_metadata,
    }
    append_jsonl(LOCAL_INVOCATION_TRACE_PATH, record)


def resolve_config_path() -> pathlib.Path:
    """Resolve an installed config without requiring a provider-specific env file."""
    candidates: list[pathlib.Path] = []
    for key in CONFIG_PATH_ENV_KEYS:
        value = os.environ.get(key, "").strip()
        if value:
            candidates.append(pathlib.Path(value).expanduser())
    candidates.extend(
        [
            CONFIG_PATH,
            HOME_DIR / ".codex/agent-stack/hindsight-hooks/config.json",
        ]
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return CONFIG_PATH


def load_config() -> dict[str, Any]:
    with resolve_config_path().open("r", encoding="utf-8") as handle:
        return json.load(handle)


def load_payload() -> dict[str, Any]:
    raw = sys.stdin.read()
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass
    return {}


def json_output(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False))
    sys.stdout.write("\n")


def emit_additional_context(context: str) -> None:
    if not context.strip():
        return
    json_output({"additionalContext": context})


def nested_get(data: Any, *path: str) -> Any:
    current = data
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def compact_whitespace(text: str) -> str:
    return " ".join(text.split())


def truncate_text(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def extract_first_string(data: Any, keys: tuple[str, ...]) -> str:
    if isinstance(data, dict):
        for key in keys:
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                return value
        for value in data.values():
            found = extract_first_string(value, keys)
            if found:
                return found
    elif isinstance(data, list):
        for item in data:
            found = extract_first_string(item, keys)
            if found:
                return found
    return ""


def resolve_prompt(payload: dict[str, Any]) -> str:
    candidates = (
        nested_get(payload, "prompt"),
        nested_get(payload, "text"),
        nested_get(payload, "message"),
        nested_get(payload, "user_prompt"),
        nested_get(payload, "tool_input", "prompt"),
        nested_get(payload, "tool_input", "text"),
    )
    for value in candidates:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return extract_first_string(payload, ("prompt", "message", "text", "user_prompt")).strip()


def normalize_query_text(text: str) -> str:
    stripped = text.strip()
    stripped = re.sub(r"[?？!！。．,，:：;；]+", " ", stripped)
    stripped = compact_whitespace(stripped)
    # 移除只描述「如何回答」的外層指令，保留真正需要召回的核心查詢。
    stripped = re.sub(
        r"^(?:請)?(?:只)?(?:根據|依據)(?:這個|目前|當前)?(?:專案|項目|project)?記憶(?:來)?(?:回答|查詢|告訴我)?\s*",
        "",
        stripped,
        flags=re.IGNORECASE,
    )
    stripped = re.sub(
        r"\s*(?:且|並)?(?:請)?只輸出\s+.*?(?:原文|答案)?\s*$",
        "",
        stripped,
        flags=re.IGNORECASE,
    )
    stripped = compact_whitespace(stripped)
    return stripped


def has_explicit_memory_intent(prompt: str) -> bool:
    lowered = prompt.lower()
    patterns = (
        "請記住",
        "幫我記住",
        "記住這句話",
        "記下這句話",
        "記下",
        "存成記憶",
        "加入記憶",
        "remember this",
        "please remember",
        "memorize this",
    )
    return any(pattern in lowered for pattern in patterns)


def has_memory_lookup_intent(prompt: str) -> bool:
    lowered = prompt.lower()
    patterns = (
        "我叫你記住",
        "我請你記住",
        "先前記住",
        "上一個 session",
        "上一個session",
        "你記得",
        "記得我說過",
        "記住的",
        "remembered_text",
    )
    if any(pattern in lowered for pattern in patterns):
        return True
    if ("是什麼" in prompt or "是甚麼" in prompt) and any(
        marker in lowered for marker in ("記憶", "phrase", "token", "session", "記住", "remember")
    ):
        return True
    return False


def has_strict_explicit_memory_lookup_intent(prompt: str) -> bool:
    lowered = prompt.lower()
    anchor_patterns = (
        "我之前請你記住",
        "我之前叫你記住",
        "先前請你記住",
        "先前叫你記住",
        "你記住的",
        "記住的 phrase",
        "remembered_text",
        "exact phrase",
        "exact retrieval key",
        "精確字串",
        "完整字串",
        "只回答完整字串",
        "只回答原句",
        "原句",
    )
    if any(pattern in lowered for pattern in anchor_patterns):
        return True

    if any(marker in lowered for marker in ("phrase", "字串", "原句", "exact")) and any(
        marker in lowered for marker in ("記住", "remember", "之前", "先前")
    ):
        return True
    return False


def has_local_governance_intent(prompt: str) -> bool:
    lowered = prompt.lower()
    patterns = (
        "shared_reference",
        "memory_bridge",
        "subagentmemory",
        "soul_profile",
        "子代理",
        "讀哪些記憶",
        "讀取哪些記憶",
        "記憶規範",
        "路由規範",
        "shared/own",
        "shared own",
        "shared + own",
        "reference",
        "hook 規範",
        "hook規範",
        "wiki",
    )
    if any(pattern in lowered for pattern in patterns):
        return True
    return any(agent in lowered for agent in KNOWN_AGENTS)


def has_workspace_verification_intent(prompt: str) -> bool:
    # 相容既有呼叫端；實際工具授權須另核對 session/project/唯讀 scope。
    from workspace_authorization import authorization_intent
    return authorization_intent(prompt) == "allow"


def classify_prompt_route(prompt: str) -> str:
    if has_local_governance_intent(prompt):
        return "local_exact"
    if has_strict_explicit_memory_lookup_intent(prompt):
        return "hindsight_exact_only"
    if has_explicit_memory_intent(prompt) or has_memory_lookup_intent(prompt):
        return "hindsight_explicit"
    return "workspace_ok"


def extract_memory_payload(prompt: str) -> str:
    text = prompt.strip()
    separators = ("：", ":")
    for sep in separators:
        if sep in text:
            head, tail = text.split(sep, 1)
            if has_explicit_memory_intent(head):
                return tail.strip() or text

    patterns = (
        "請記住這句話",
        "請記住",
        "幫我記住",
        "記下這句話",
        "記下",
        "remember this",
        "please remember",
        "memorize this",
    )
    lowered = text.lower()
    for pattern in patterns:
        if pattern in lowered:
            idx = lowered.find(pattern)
            tail = text[idx + len(pattern) :].strip(" \t-：:「」\"'")
            if tail:
                return tail.strip(" \t-：:「」\"'")
    return text


def strip_memory_lookup_suffix(prompt: str) -> str:
    text = normalize_query_text(prompt)
    suffixes = (
        "是什麼",
        "是甚麼",
        "代表什麼",
        "what is this",
        "what is",
    )
    lowered = text.lower()
    for suffix in suffixes:
        if lowered.endswith(suffix):
            return text[: -len(suffix)].strip()
    return text


def build_memory_lookup_tag(text: str) -> str:
    base = strip_memory_lookup_suffix(text)
    slug = tagify(base)[:96]
    if not slug:
        return ""
    return f"memory_key:{slug}"


def resolve_cwd(payload: dict[str, Any]) -> str:
    candidates = (
        nested_get(payload, "cwd"),
        nested_get(payload, "working_directory"),
        nested_get(payload, "workdir"),
        nested_get(payload, "tool_input", "cwd"),
    )
    for value in candidates:
        if isinstance(value, str) and value.strip():
            return value.strip()
    workspace_paths = payload.get("workspacePaths")
    if isinstance(workspace_paths, list):
        for value in workspace_paths:
            if isinstance(value, str) and value.strip():
                return value.strip()
    return os.getcwd()


def resolve_agent_id_for_local(prompt: str, env: dict[str, str] | None = None) -> str:
    lowered = prompt.lower()
    for agent in KNOWN_AGENTS:
        if agent in lowered:
            return agent
    env = env or os.environ
    raw_agent = (env.get("AGENT_ID") or "").strip()
    if raw_agent in KNOWN_AGENTS:
        return raw_agent
    return ""


def resolve_agent_id_for_payload(
    payload: dict[str, Any],
    prompt: str = "",
    env: dict[str, str] | None = None,
) -> str:
    """Resolve agent scope from hook payload before falling back to process env."""
    candidates = (
        nested_get(payload, "agent_id"),
        nested_get(payload, "agentId"),
        nested_get(payload, "subagent_id"),
        nested_get(payload, "subagentId"),
        nested_get(payload, "agent", "id"),
        nested_get(payload, "subagent", "id"),
        nested_get(payload, "metadata", "agent_id"),
        nested_get(payload, "metadata", "agentId"),
        nested_get(payload, "context", "agent_id"),
        nested_get(payload, "context", "agentId"),
    )
    for value in candidates:
        if isinstance(value, str) and value.strip() in KNOWN_AGENTS:
            return value.strip()
    return resolve_agent_id_for_local(prompt, env)


def resolve_memory_root() -> pathlib.Path | None:
    root = LOCAL_MEMORY_ROOT
    try:
        index_file = root / "SubagentMemoryIndex.md"
        if index_file.exists() and os.access(index_file, os.R_OK):
            with index_file.open("r", encoding="utf-8") as file_handle:
                file_handle.read(1)
            return root
        if root.exists() and os.access(root, os.R_OK):
            next(root.iterdir(), None)
            return root
    except Exception:
        return None
    return None



def read_text_file(path: pathlib.Path, limit: int = 4000) -> str:
    if not path.exists() or not path.is_file():
        return ""
    try:
        raw = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    return truncate_text(raw, limit)


def extract_exact_memory_hint_tokens(prompt: str) -> list[str]:
    lowered = prompt.lower()
    explicit = re.findall(r"[a-z0-9_-]{2,}", lowered)
    stopwords = {
        "what",
        "only",
        "answer",
        "phrase",
        "exact",
        "memory",
        "remember",
        "remembered",
        "string",
        "token",
        "session",
        "please",
        "codex",
        "auto",
    }
    ordered: list[str] = []
    for token in explicit:
        if token in stopwords:
            continue
        if token not in ordered:
            ordered.append(token)
    return ordered[:6]


def extract_exact_memory_note_text(text: str) -> str:
    for pattern in (
        r"exact_retrieval_key:\s*`([^`]+)`",
        r"使用者明確要求記住的內容：([^\n]+)",
        r"-\s*內容:\s*`([^`]+)`",
        r"-\s*exact_string:\s*([^\n]+)",
        r"-\s*value:\s*([^\n]+)",
        r"-\s*原文:\s*([^\n]+)",
        r"請記住這句話：([^\n]+)",
        r"^([A-Za-z0-9 _-]{8,})$",
    ):
        match = re.search(pattern, text, flags=re.MULTILINE)
        if match:
            return compact_whitespace(match.group(1).strip())
    return ""


def lookup_exact_memory_note(prompt: str) -> str:
    if not CODEX_EXACT_NOTES_ROOT.exists():
        return ""

    tokens = extract_exact_memory_hint_tokens(prompt)
    if not tokens:
        return ""

    best_score = 0
    best_text = ""
    for path in sorted(CODEX_EXACT_NOTES_ROOT.glob("*.md"), reverse=True):
        raw = read_text_file(path, limit=2000)
        if not raw:
            continue
        lowered = raw.lower()
        score = sum(1 for token in tokens if token in lowered)
        if score <= 0 or score < best_score:
            continue
        candidate = extract_exact_memory_note_text(raw)
        if not candidate:
            continue
        best_score = score
        best_text = candidate
    return truncate_text(best_text, 300)


def build_exact_memory_miss_reply(prompt: str) -> str:
    lowered = prompt.lower()
    if "只回答 yes 或 no" in prompt or "只回答 yes or no" in lowered:
        return "no"
    if "只回答是否命中" in prompt or "是否命中" in prompt:
        return "未命中"
    if "只回答完整字串" in prompt or "只回答原句" in prompt:
        return "未命中 exact memory"
    if "只回答" in prompt:
        return "未命中"
    return "目前沒有命中 exact memory"


def build_exact_memory_directive(reply_text: str, source: str) -> str:
    return "\n".join(
        [
            "你已經有這題的精確最終答案。",
            f"來源: {source}",
            f"最終答案: {reply_text}",
            "不要使用任何工具，不要搜尋 `.codex/memories`、repo、workspace 或磁碟。",
            "不要驗證，不要補查，不要改寫成同義句。",
            "你的最終回覆必須只輸出上面的「最終答案」原文，不能多也不能少。",
        ]
    )


def resolve_session_id(payload: dict[str, Any]) -> str:
    candidates = (
        nested_get(payload, "session_id"),
        nested_get(payload, "sessionId"),
        nested_get(payload, "conversationId"),
        nested_get(payload, "id"),
    )
    for value in candidates:
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, int):
            return str(value)
    return ""


def resolve_state_key(payload: dict[str, Any], env: dict[str, str] | None = None) -> str:
    env = env or os.environ
    session_id = resolve_session_id(payload)
    cwd = resolve_cwd(payload)
    agent_id = (env.get("AGENT_ID") or "").strip()
    raw_key = "|".join(part for part in (session_id, cwd, agent_id) if part) or "global"
    digest = hashlib.sha1(raw_key.encode("utf-8")).hexdigest()[:16]
    prefix = tagify(session_id)[:40] if session_id else "cwd"
    return f"{prefix}_{digest}"


def runtime_state_paths(payload: dict[str, Any], env: dict[str, str] | None = None) -> list[pathlib.Path]:
    env = env or os.environ
    filename = f"{resolve_state_key(payload, env)}.json"
    candidates: list[pathlib.Path] = [RUNTIME_STATE_DIR / filename]
    cwd = resolve_cwd(payload)
    if cwd:
        candidates.append(pathlib.Path(cwd).expanduser() / DEFAULT_WORKSPACE_STATE_SUBDIR / filename)

    deduped: list[pathlib.Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        normalized = str(candidate)
        if normalized in seen:
            continue
        seen.add(normalized)
        deduped.append(candidate)
    return deduped


def runtime_state_path(payload: dict[str, Any], env: dict[str, str] | None = None) -> pathlib.Path:
    return runtime_state_paths(payload, env)[0]


def payload_without_session_fields(payload: dict[str, Any]) -> dict[str, Any]:
    stripped = dict(payload)
    for key in ("session_id", "sessionId", "conversationId", "id"):
        stripped.pop(key, None)
    return stripped


def read_runtime_state(payload: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any]:
    def _read(path: pathlib.Path) -> dict[str, Any]:
        if not path.exists() or not path.is_file():
            return {}
        try:
            raw = path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    current: dict[str, Any] = {}
    for path in runtime_state_paths(payload, env):
        current = _read(path)
        if current:
            break
    fallback_payload = payload_without_session_fields(payload)
    fallback: dict[str, Any] = {}
    if fallback_payload != payload:
        for path in runtime_state_paths(fallback_payload, env):
            fallback = _read(path)
            if fallback:
                break
    merged = dict(fallback)
    merged.update(current)
    return merged


def write_runtime_state(
    payload: dict[str, Any],
    updates: dict[str, Any],
    env: dict[str, str] | None = None,
) -> pathlib.Path:
    current = read_runtime_state(payload, env)
    current.update(updates)
    last_error: OSError | None = None
    for path in runtime_state_paths(payload, env):
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(current, ensure_ascii=False, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            return path
        except OSError as exc:
            last_error = exc
            continue
    if last_error is not None:
        raise last_error
    raise OSError("no runtime state path available")


def resolve_transcript_hint(payload: dict[str, Any]) -> str:
    candidates = (
        nested_get(payload, "transcript"),
        nested_get(payload, "transcript_path"),
        nested_get(payload, "transcriptPath"),
        nested_get(payload, "conversation_path"),
    )
    for value in candidates:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return extract_first_string(
        payload,
        ("transcript", "transcript_path", "transcriptPath", "conversation_path"),
    ).strip()


def render_json_candidate(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False)
    except TypeError:
        return str(value)


def read_transcript_excerpt(
    payload: dict[str, Any],
    char_limit: int = 12000,
    *,
    allow_file: bool = True,
) -> str:
    transcript_hint = resolve_transcript_hint(payload)
    if transcript_hint:
        maybe_path = pathlib.Path(transcript_hint).expanduser()
        if allow_file and maybe_path.exists() and maybe_path.is_file():
            try:
                raw = maybe_path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                raw = maybe_path.read_text(encoding="utf-8", errors="ignore")
            return truncate_text(raw, char_limit)
        if not maybe_path.is_absolute() and len(transcript_hint) > 40:
            return truncate_text(transcript_hint, char_limit)

    for key in ("transcript", "conversation", "messages", "history"):
        value = payload.get(key)
        if value:
            return truncate_text(render_json_candidate(value), char_limit)
    return ""


def resolve_tool_command(payload: dict[str, Any]) -> str:
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, str):
        return tool_input.strip()
    if isinstance(tool_input, dict):
        for key in ("command", "cmd", "script"):
            value = tool_input.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    tool_args = nested_get(payload, "toolCall", "args")
    if isinstance(tool_args, str) and tool_args.strip():
        return tool_args.strip()
    if isinstance(tool_args, dict):
        for key in ("CommandLine", "command", "cmd", "script"):
            value = tool_args.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def is_workspace_search_command(command: str) -> bool:
    # patch 是結構化編輯，內文的搜尋字串不是 shell 指令；修改仍由其他安全 gate 審核。
    if command.startswith("*** Begin Patch"):
        return False
    if not command.strip():
        return False

    lowered = compact_whitespace(command).lower()
    search_markers = (
        " rg ",
        "grep ",
        "find ",
        " fd ",
        "ls ",
        "ls -",
    )
    wrapped = f" {lowered} "
    if not any(marker in wrapped for marker in search_markers):
        return False
    if "rg --files" in lowered:
        return True
    workspace_hints = (
        str(HOME_DIR).lower(),
        ".codex/memories",
        " workspace",
        " repo",
        " ./",
        " ../",
        " . ",
    )
    return any(target in lowered for target in workspace_hints) or lowered.startswith(
        ("rg ", "grep ", "find ", "fd ", "ls ")
    )


def tagify(value: str) -> str:
    clean = []
    for ch in value.lower():
        if ch.isalnum():
            clean.append(ch)
        elif ch in ("-", "_", "."):
            clean.append(ch)
        else:
            clean.append("_")
    return "".join(clean).strip("_") or "default"


@dataclass
class BankSelection:
    active_bank: str
    project_bank: str
    shared_bank: str
    provider_id: str
    agent_id: str
    project_id: str
    source_scope: str


def resolve_project_id(
    cwd: str,
    env: dict[str, str] | None = None,
) -> str:
    env = env or os.environ
    for key in ("HINDSIGHT_PROJECT_SLUG", "CODEX_PROJECT_SLUG", "PROJECT_SLUG"):
        raw_project_id = str(env.get(key) or "").strip()
        if raw_project_id:
            return tagify(raw_project_id)
    name = pathlib.Path(cwd).name or cwd
    return tagify(name)


def resolve_provider_id(
    config: dict[str, Any],
    env: dict[str, str] | None = None,
) -> str:
    env = env or os.environ
    handoff_cfg = config.get("provider_handoff", {})
    env_order = handoff_cfg.get("provider_id_env_order", [])
    if isinstance(env_order, list):
        for key in env_order:
            if not isinstance(key, str):
                continue
            raw_value = str(env.get(key) or "").strip()
            if raw_value:
                return tagify(raw_value)
    retain = config.get("retain", {})
    raw_context = str(retain.get("context") or "").strip()
    if raw_context:
        return tagify(raw_context)
    return "codex"


def canonical_cwd(cwd: str) -> str:
    try:
        return str(pathlib.Path(cwd).expanduser().resolve(strict=False))
    except OSError:
        return str(pathlib.Path(cwd).expanduser())


def build_prompt_checkpoint_scope(
    payload: dict[str, Any],
    prompt: str = "",
    env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build the project/agent boundary used by prompt checkpoint recovery."""
    env = env or os.environ
    cwd = canonical_cwd(resolve_cwd(payload))
    provider_id = tagify(
        str(env.get("HINDSIGHT_PROVIDER_ID") or env.get("CODEX_PROVIDER_ID") or "codex")
    )
    agent_id = resolve_agent_id_for_payload(payload, prompt, env) or "default"
    return {
        "provider_id": provider_id,
        "project_id": resolve_project_id(cwd, env),
        "agent_id": agent_id,
        "cwd": cwd,
    }


def prompt_checkpoint_scope_key(scope: dict[str, str]) -> str:
    material = "|".join(
        scope.get(key, "") for key in ("provider_id", "project_id", "agent_id", "cwd")
    )
    return sha256_text(material)[:32]


def _prompt_checkpoint_paths(scope: dict[str, str], session_id: str) -> list[pathlib.Path]:
    scope_key = prompt_checkpoint_scope_key(scope)
    paths: list[pathlib.Path] = []
    if session_id:
        paths.append(PROMPT_CHECKPOINT_ROOT / f"{scope_key}.{sha256_text(session_id)[:20]}.json")
    paths.append(PROMPT_CHECKPOINT_ROOT / f"{scope_key}.latest.json")
    return paths


def _atomic_write_private_json(path: pathlib.Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex}")
    encoded = (json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(descriptor, encoded)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.replace(temporary, path)


def write_prompt_checkpoint(
    payload: dict[str, Any],
    prompt: str,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Persist the latest UserPromptSubmit payload inside an exact scope boundary."""
    prompt = prompt.strip()
    if not prompt:
        raise ValueError("prompt checkpoint requires non-empty prompt")
    env = env or os.environ
    scope = build_prompt_checkpoint_scope(payload, prompt, env)
    session_id = resolve_session_id(payload)
    created_at = utc_now()
    checksum = sha256_text(
        json.dumps(
            {"scope": scope, "session_id": session_id, "prompt": prompt},
            ensure_ascii=False,
            sort_keys=True,
        )
    )
    checkpoint: dict[str, Any] = {
        "version": 1,
        "created_at": created_at,
        "scope": scope,
        "session_id": session_id,
        "prompt": prompt,
        "checksum": checksum,
    }
    for path in _prompt_checkpoint_paths(scope, session_id):
        _atomic_write_private_json(path, checkpoint)
    return checkpoint


def _read_private_json(path: pathlib.Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def recover_prompt_checkpoint(
    payload: dict[str, Any],
    env: dict[str, str] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Recover a prompt only when project, provider, agent and session scopes agree."""
    env = env or os.environ
    expected_scope = build_prompt_checkpoint_scope(payload, "", env)
    expected_session_id = resolve_session_id(payload)
    paths = _prompt_checkpoint_paths(expected_scope, expected_session_id)
    if expected_session_id:
        paths = paths[:1]
    for path in paths:
        checkpoint = _read_private_json(path)
        if not checkpoint:
            continue
        if checkpoint.get("scope") != expected_scope:
            return "", {"status": "scope_mismatch", "path": str(path)}
        checkpoint_session = str(checkpoint.get("session_id") or "")
        if expected_session_id and checkpoint_session != expected_session_id:
            return "", {"status": "session_mismatch", "path": str(path)}
        created_at = str(checkpoint.get("created_at") or "")
        try:
            created = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            max_age = max(int(env.get("CODEX_HINDSIGHT_CHECKPOINT_MAX_AGE_SECONDS", "86400")), 60)
            age_seconds = (datetime.now(timezone.utc) - created).total_seconds()
        except (TypeError, ValueError):
            return "", {"status": "invalid_timestamp", "path": str(path)}
        if age_seconds > max_age:
            return "", {"status": "expired", "path": str(path)}
        prompt = str(checkpoint.get("prompt") or "").strip()
        if not prompt:
            return "", {"status": "empty", "path": str(path)}
        return prompt, {
            "status": "recovered",
            "path": str(path),
            "session_id": checkpoint_session,
            "checksum": str(checkpoint.get("checksum") or ""),
            "scope": expected_scope,
        }
    return "", {"status": "not_found", "scope": expected_scope}


def ordered_bank_targets(selection: BankSelection, shared_first: bool = False) -> list[tuple[str, str]]:
    ordered: list[tuple[str, str]] = []
    if shared_first:
        candidates = [
            ("shared", selection.shared_bank),
            ("active", selection.active_bank),
            ("project", selection.project_bank),
        ]
    else:
        candidates = [
            ("active", selection.active_bank),
            ("project", selection.project_bank),
            ("shared", selection.shared_bank),
        ]

    seen: set[str] = set()
    for label, bank_id in candidates:
        bank_id = str(bank_id or "").strip()
        if not bank_id or bank_id in seen:
            continue
        seen.add(bank_id)
        ordered.append((label, bank_id))
    return ordered


def select_banks(
    config: dict[str, Any],
    env: dict[str, str] | None = None,
    cwd: str | None = None,
    agent_id: str | None = None,
) -> BankSelection:
    env = env or os.environ
    banks = config.get("banks", {})
    agent_map = banks.get("agent_map", {})
    project_map = banks.get("project_map", {})
    project_prefix = str(banks.get("project_prefix", "")).strip()
    shared_bank = banks.get("shared", "")
    controller_bank = banks.get("controller", "")
    controller_map = banks.get("controllers", {})
    provider_id = resolve_provider_id(config, env)
    raw_agent_id = str(agent_id or env.get("AGENT_ID") or "").strip()
    agent_id = raw_agent_id or "default"
    provider_bank = (
        controller_map.get(provider_id, "")
        if isinstance(controller_map, dict)
        else ""
    )
    active_bank = agent_map.get(agent_id, provider_bank or controller_bank or shared_bank)
    resolved_cwd = cwd or env.get("PWD") or os.getcwd()
    project_id = resolve_project_id(resolved_cwd, env)
    project_bank = ""
    if project_id:
        project_bank = (
            project_map.get(project_id)
            or project_map.get(pathlib.Path(resolved_cwd).name)
            or (f"{project_prefix}_{project_id}" if project_prefix else "")
        )
    source_scope = f"scope:{tagify(agent_id if raw_agent_id else provider_id)}"
    return BankSelection(
        active_bank=active_bank,
        project_bank=project_bank,
        shared_bank=shared_bank,
        provider_id=provider_id,
        agent_id=agent_id,
        project_id=project_id,
        source_scope=source_scope,
    )


class HindsightClient:
    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.transport = config.get("transport", {})
        self.auth = config.get("auth", {})
        timeout_override = str(os.environ.get("CODEX_HINDSIGHT_REQUEST_TIMEOUT_SECONDS") or "").strip()
        configured = int(timeout_override or self.transport.get("timeout_seconds", 8))
        # Retain 與一般傳輸維持短逾時；recall 另有獨立預算，避免正常慢查詢被提前切斷。
        self.timeout = min(max(configured, 1), 12)
        recall_cfg = config.get("recall", {})
        recall_timeout_override = str(
            os.environ.get("CODEX_HINDSIGHT_RECALL_TIMEOUT_SECONDS") or ""
        ).strip()
        recall_configured = int(recall_timeout_override or recall_cfg.get("timeout_seconds", 40))
        self.recall_timeout = min(max(recall_configured, 1), 60)

    def _timeout_for_tool(self, tool_name: str) -> int:
        return self.recall_timeout if tool_name == "recall" else self.timeout

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": "codex-hindsight-hooks/1.0",
        }
        client_id = self.auth.get("cf_access_client_id", "")
        client_secret = self.auth.get("cf_access_client_secret", "")
        bearer = self.auth.get("mcp_bearer_token", "")
        if client_id:
            headers["CF-Access-Client-Id"] = client_id
        if client_secret:
            headers["CF-Access-Client-Secret"] = client_secret
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        return headers

    def _bank_url(self, bank_id: str) -> str:
        template = self.transport.get("default_bank_url_template", "")
        if "{bank_id}" in template:
            return template.format(bank_id=bank_id)
        base = template.rstrip("/")
        return f"{base}/{bank_id}/"

    def _api_url(self, bank_id: str, operation: str) -> str:
        base = str(self.transport.get("api_base_url", "")).rstrip("/")
        return f"{base}/banks/{bank_id}/memories/{operation}"

    def call_tool_result(self, bank_id: str, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Call configured Hindsight transport while preserving structured results."""
        if self.transport.get("api_mode") == "rest" and tool_name in {"recall", "sync_retain"}:
            if tool_name == "recall":
                payload = {"query": arguments.get("query", "")}
                if arguments.get("tags"):
                    payload["tags"] = arguments["tags"]
                recall_cfg = self.config.get("recall", {})
                configured_max_tokens = recall_cfg.get("max_tokens")
                if arguments.get("max_tokens") is not None:
                    payload["max_tokens"] = arguments["max_tokens"]
                elif configured_max_tokens is not None:
                    payload["max_tokens"] = configured_max_tokens
                for key in ("budget", "tags_match"):
                    if arguments.get(key) is not None:
                        payload[key] = arguments[key]
            else:
                item: dict[str, Any] = {"content": arguments.get("content", "")}
                for key in (
                    "context",
                    "timestamp",
                    "tags",
                    "document_id",
                    "metadata",
                    "update_mode",
                ):
                    value = arguments.get(key)
                    if value is not None and value != "":
                        item[key] = value
                is_async = arguments.get("async", True)
                payload = {"items": [item], "async": is_async}
            url = self._api_url(bank_id, "recall" if tool_name == "recall" else "")
            if tool_name == "sync_retain":
                url = f"{str(self.transport.get('api_base_url', '')).rstrip('/')}/banks/{bank_id}/memories"
            request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=self._headers(), method="POST")
            try:
                with urllib.request.urlopen(
                    request,
                    timeout=self._timeout_for_tool(tool_name),
                ) as response:
                    raw = response.read().decode("utf-8", errors="ignore")
            except urllib.error.URLError as exc:
                raise RuntimeError(f"API request failed: {exc}") from exc
            if tool_name == "sync_retain":
                try:
                    retain_result = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise RuntimeError("API retain response is not valid JSON") from exc
                if isinstance(retain_result, dict) and retain_result.get("success") is False:
                    raise RuntimeError("API retain response reported success=false")
            return {"result": {"content": [{"type": "text", "text": raw}]}}

        payload = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "id": 1,
            "params": {"name": tool_name, "arguments": arguments},
        }
        url = self._bank_url(bank_id)
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=self._headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request,
                timeout=self._timeout_for_tool(tool_name),
            ) as response:
                raw = response.read().decode("utf-8", errors="ignore")
        except urllib.error.URLError as exc:
            raise RuntimeError(f"API request failed: {exc}") from exc

        parsed = self._extract_mcp_json(raw)
        if parsed.get("error"):
            raise RuntimeError(f"MCP error: {parsed['error']}")
        return parsed

    def call_tool(self, bank_id: str, tool_name: str, arguments: dict[str, Any]) -> str:
        parsed = self.call_tool_result(bank_id, tool_name, arguments)
        return self._extract_text(parsed.get("result"))

    @staticmethod
    def _extract_mcp_json(raw: str) -> dict[str, Any]:
        lines = []
        for line in raw.splitlines():
            if line.startswith("data: "):
                lines.append(line[6:])
        candidate = lines[-1] if lines else raw.strip()
        if not candidate:
            return {}
        try:
            return json.loads(candidate)
        except json.JSONDecodeError as exc:
            raise RuntimeError("MCP response is not valid JSON") from exc

    @staticmethod
    def _extract_text(result: Any) -> str:
        if isinstance(result, dict):
            content = result.get("content")
            if isinstance(content, list):
                chunks = []
                for item in content:
                    if isinstance(item, dict):
                        text = item.get("text")
                        if isinstance(text, str):
                            chunks.append(text.strip())
                if chunks:
                    return "\n".join(chunk for chunk in chunks if chunk)
            structured = result.get("structuredContent")
            if structured is not None:
                try:
                    return json.dumps(structured, ensure_ascii=False, indent=2)
                except TypeError:
                    return str(structured)
        if result is None:
            return ""
        return str(result)


def build_memory_tags(config: dict[str, Any], selection: BankSelection, cwd: str) -> list[str]:
    retain = config.get("retain", {})
    tags = list(retain.get("tag_prefixes", []))
    tags.append(selection.source_scope)
    tags.append(f"provider:{tagify(selection.provider_id)}")
    tags.append(f"agent:{tagify(selection.agent_id)}")
    tags.append(f"cwd:{tagify(pathlib.Path(cwd).name or cwd)}")
    if selection.project_id:
        tags.append(f"project:{selection.project_id}")
    return list(dict.fromkeys(tag for tag in tags if tag))


def build_recall_context(title: str, bank_id: str, text: str) -> str:
    body = truncate_text(text.strip(), 4000)
    if not body:
        return ""
    return textwrap.dedent(
        f"""\
        <HINDSIGHT_MEMORY source="{title}" bank="{bank_id}">
        {body}
        </HINDSIGHT_MEMORY>
        """
    ).strip()


def format_recall_text(raw_text: str, query: str, max_items: int = 4) -> str:
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return ""

    results = data.get("results")
    if not isinstance(results, list):
        return ""

    q = query.lower().strip()

    def score(item: dict[str, Any]) -> int:
        text = str(item.get("text", ""))
        lowered = text.lower()
        tags = item.get("tags") or []
        score_val = 0
        if q and q in lowered:
            score_val += 100
        if any(tag == "intent:explicit_memory" for tag in tags):
            score_val += 50
        if any(tag == "source:user_prompt" for tag in tags):
            score_val += 30
        if any(tag == "scope:shared_mirror" for tag in tags):
            score_val -= 10
        return score_val

    ranked = sorted(
        [item for item in results if isinstance(item, dict)],
        key=score,
        reverse=True,
    )[:max_items]

    lines: list[str] = []
    seen: set[str] = set()
    for item in ranked:
        text = compact_whitespace(str(item.get("text", "")))
        if not text or not isinstance(item.get("tags", []), list) or text in seen:
            continue
        seen.add(text)
        tags = item.get("tags") or []
        tag_text = ", ".join(tag for tag in tags if isinstance(tag, str) and tag)[:180]
        if tag_text:
            lines.append(f"- {truncate_text(text, 700)} [tags: {tag_text}]")
        else:
            lines.append(f"- {truncate_text(text, 700)}")

    return "\n".join(lines)


def extract_explicit_memory_summary(raw_text: str, fallback_query: str) -> str:
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return ""

    results = data.get("results")
    if not isinstance(results, list):
        return ""

    for item in results:
        if not isinstance(item, dict):
            continue
        text = compact_whitespace(str(item.get("text", "")))
        if not text:
            continue
        match = re.search(r"'([^']+)'", text)
        if match:
            return truncate_text(match.group(1), 300)
        return truncate_text(text, 300)

    return ""
