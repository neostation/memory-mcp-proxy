"""各 AI 助理 skills 目錄與共用目錄 ~/.agents/skills 的盤點、逐一連結與分享。

English: inventory each assistant's skills folder and the shared ~/.agents/skills; link shared
skills into each assistant's folder one by one, and share selected assistant skills.

設計：各助理保留自己的 skills 目錄（不整個換成連結），共用目錄中的每個 skill 以「單一 skill 連結」
放進各助理目錄，因此助理同時看得到自有與共用的 skill。
前置：Python 3.11+、只用標準函式庫。
輸入：家目錄、.agents 目錄、apply（預設只預覽）、link（建立共用 skill 連結）、share／share_from
（把指定助理的指定 skill 收進共用目錄並原處改為連結）、include_managed（是否處理廠商管理的目錄）。
規則：
- 助理目錄已有同名 skill：不建立連結；內容與共用相同列為 duplicate，不同列為 conflict，皆不自動處理。
- 廠商管理的目錄（頂層有 .*manifest* 清單檔，例如 Antigravity 內建 skills）預設不寫入。
- 分享時共用目錄已有同名：內容相同則只把原處改為連結，不同則列為衝突不處理。
- 連結：POSIX 用符號連結，Windows 用目錄連結（junction）。
失敗處理：任何步驟失敗即依本次紀錄反向還原；備份目錄內附 restore_skills.py 可手動還原。
驗證：installer/tests/test_skills.py。
還原：python3 <備份目錄>/restore_skills.py（Windows 用 py 或 python）。
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional

from .i18n import tr
from .policy import is_link_or_reparse

# 各助理的 skills 目錄（相對家目錄）
AGENT_SKILL_DIRS = (
    ("claude", (".claude", "skills")),
    ("codex", (".codex", "skills")),
    ("gemini", (".gemini", "skills")),
    ("gemini-config", (".gemini", "config", "skills")),
    ("antigravity", (".gemini", "antigravity", "skills")),
)
_IGNORED_NAMES = {"__pycache__", ".DS_Store", "Thumbs.db"}

BENEFITS_ZH = (
    "共用 skills（~/.agents/skills）說明：\n"
    "  - 各 AI 助理仍保留自己的 skills，另外可同時使用共用目錄中的 skills\n"
    "  - 共用的 skill 只需安裝一次，所有助理都能用，並會隨記憶同步到你的其他設備\n"
    "  - 做法：在各助理的 skills 目錄中，為每個共用 skill 建立一個捷徑；不搬動、不刪除助理原有的 skill\n"
    "  - 助理已有同名 skill 時不建立捷徑；助理自行管理的內建 skills 目錄預設不寫入"
)
BENEFITS_EN = (
    "Shared skills (~/.agents/skills):\n"
    "  - Each AI assistant keeps its own skills and can also use the shared ones\n"
    "  - A shared skill is installed once, works in every assistant, and syncs to your other devices\n"
    "  - How: a link to each shared skill is added to each assistant's skills folder; existing skills are never moved or deleted\n"
    "  - No link is added where the assistant already has a skill with that name; assistant-managed built-in folders are skipped by default"
)


def _tree_digest(root: Path) -> str:
    """以相對路徑、檔案內容與連結目標計算目錄摘要（不跟隨連結）。"""
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_NAMES)
        rel_dir = os.path.relpath(dirpath, root)
        for d in list(dirnames):
            p = os.path.join(dirpath, d)
            if os.path.islink(p):
                h.update(f"L:{os.path.join(rel_dir, d)}->{os.readlink(p)}\n".encode("utf-8", "surrogateescape"))
                dirnames.remove(d)
        for f in sorted(filenames):
            if f in _IGNORED_NAMES:
                continue
            p = os.path.join(dirpath, f)
            rel = os.path.join(rel_dir, f).replace(os.sep, "/")
            if os.path.islink(p):
                h.update(f"L:{rel}->{os.readlink(p)}\n".encode("utf-8", "surrogateescape"))
                continue
            fh = hashlib.sha256()
            with open(p, "rb") as fp:
                for chunk in iter(lambda: fp.read(1 << 16), b""):
                    fh.update(chunk)
            h.update(f"F:{rel}:{fh.hexdigest()}\n".encode("utf-8", "surrogateescape"))
    return h.hexdigest()


def _entries(root: Path) -> Dict[str, str]:
    """回傳 {名稱: "dir"|"link"}；略過隱藏項目與一般檔案。"""
    out: Dict[str, str] = {}
    try:
        with os.scandir(root) as it:
            entries = list(it)
        for e in entries:
            if e.name.startswith(".") or e.name in _IGNORED_NAMES:
                continue
            p = Path(e.path)
            if is_link_or_reparse(p):
                out[e.name] = "link"
            elif e.is_dir(follow_symlinks=False):
                out[e.name] = "dir"
    except OSError:
        pass
    return out


def _real(p: Path) -> str:
    return os.path.normcase(os.path.realpath(p))


def _managed_marker(root: Path) -> Optional[str]:
    """頂層有廠商清單檔（隱藏且名稱含 manifest）時，視為由助理自行管理。"""
    try:
        with os.scandir(root) as it:
            for e in it:
                if e.name.startswith(".") and "manifest" in e.name.lower() and e.is_file(follow_symlinks=False):
                    return e.name
    except OSError:
        pass
    return None


def inspect_skills(home_dir: Path, agents_home: Path, clients: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """盤點（唯讀）。"""
    shared = agents_home / "skills"
    wanted = set(clients) if clients else None
    shared_ok = shared.is_dir() and not is_link_or_reparse(shared)
    shared_names = sorted(n for n, k in _entries(shared).items() if k == "dir") if shared_ok else []
    cache: Dict[str, str] = {}

    def digest(p: Path) -> str:
        key = str(p)
        if key not in cache:
            cache[key] = _tree_digest(p)
        return cache[key]

    agents: List[Dict[str, Any]] = []
    seen_real: set = set()
    for client, parts in AGENT_SKILL_DIRS:
        if wanted is not None and client not in wanted and client.split("-")[0] not in wanted:
            continue
        path = home_dir.joinpath(*parts)
        entry: Dict[str, Any] = {"client": client, "path": str(path)}
        if not path.exists() and not is_link_or_reparse(path):
            entry["state"] = "missing"
        elif is_link_or_reparse(path):
            entry["state"] = "whole_dir_linked_shared" if shared_ok and _real(path) == _real(shared) else "whole_dir_linked_other"
        elif not path.is_dir():
            entry["state"] = "not_directory"
        elif _real(path) in seen_real:
            entry["state"] = "duplicate_path"
        else:
            seen_real.add(_real(path))
            entry["state"] = "directory"
            marker = _managed_marker(path)
            entry["managed"] = bool(marker)
            if marker:
                entry["managed_marker"] = marker
            own = _entries(path)
            linked, missing, duplicate, conflict = [], [], [], []
            for name in shared_names:
                kind = own.get(name)
                if kind is None:
                    missing.append(name)
                elif kind == "link":
                    (linked if _real(path / name) == _real(shared / name) else conflict).append(name)
                elif digest(path / name) == digest(shared / name):
                    duplicate.append(name)
                else:
                    conflict.append(name)
            entry["own_skills"] = sorted(n for n, k in own.items() if k == "dir")
            entry["shared_linked"] = linked
            entry["shared_missing"] = missing
            entry["duplicate"] = duplicate
            entry["conflict"] = conflict
        agents.append(entry)
    return {"shared": str(shared), "shared_exists": shared_ok, "shared_skills": shared_names, "agents": agents}


_RESTORE_SCRIPT = '''#!/usr/bin/env python3
"""還原本次 skills 連結／分享（依同目錄 skills_manifest.json 反向執行）。Restore this skills link/share run."""
import json, os, shutil, sys
from pathlib import Path
here = Path(__file__).resolve().parent
m = json.loads((here / "skills_manifest.json").read_text(encoding="utf-8"))
errors = []
def unlink(p):
    if os.path.islink(p):
        os.unlink(p)
    elif os.path.isdir(p):
        os.rmdir(p)  # Windows 目錄連結：只移除連結本身
for p in reversed(m.get("links", [])):
    try:
        unlink(p)
    except OSError as exc:
        errors.append(f"{p}: {exc}")
for item in reversed(m.get("moved", [])):
    p, moved = item["path"], item["moved_to"]
    try:
        if os.path.lexists(p):
            unlink(p)
        shutil.move(moved, p)
    except OSError as exc:
        errors.append(f"{p}: {exc}")
for t in reversed(m.get("copied", [])):
    try:
        if os.path.isdir(t) and not os.path.islink(t):
            shutil.rmtree(t)
    except OSError as exc:
        errors.append(f"{t}: {exc}")
if m.get("created_shared"):
    try:
        os.rmdir(m["shared"])
    except OSError:
        pass
print(json.dumps({"ok": not errors, "errors": errors}, ensure_ascii=False))
sys.exit(1 if errors else 0)
'''


def _make_link(link_path: Path, target: Path) -> None:
    if sys.platform == "win32":
        proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link_path), str(target)],
                              capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise OSError(proc.stderr.strip() or proc.stdout.strip() or "mklink /J failed")
    else:
        os.symlink(target, link_path, target_is_directory=True)


def execute_skills(
    *,
    home_dir: Path,
    agents_home: Path,
    apply: bool = False,
    link: bool = False,
    share: Optional[Iterable[str]] = None,
    share_from: Optional[str] = None,
    include_managed: bool = False,
    clients: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """預覽或執行：分享指定 skill、在各助理目錄建立共用 skill 連結。"""
    shared = agents_home / "skills"
    if is_link_or_reparse(shared):
        return {"ok": False, "mode": "skills", "exit_code": 2,
                "error": tr("共用目錄 ~/.agents/skills 是連結，拒絕寫入", "The shared ~/.agents/skills is a link; refusing to write")}
    share_names = [s.strip() for s in (share or []) if s.strip()]
    report = inspect_skills(home_dir, agents_home, clients)
    agents = {a["client"]: a for a in report["agents"]}

    # 分享計畫
    plan_share: List[Dict[str, str]] = []
    share_errors: List[str] = []
    if share_names:
        src_agent = agents.get(share_from or "")
        if not share_from or src_agent is None or src_agent.get("state") != "directory":
            share_errors.append(tr("--share 需搭配 --from <助理>，且該助理的 skills 目錄須為一般資料夾",
                                   "--share needs --from <assistant>, and that assistant's skills folder must be a regular folder"))
        elif src_agent.get("managed") and not include_managed:
            share_errors.append(tr(f"{share_from} 的 skills 由助理自行管理（{src_agent.get('managed_marker')}），預設不處理；確定要處理請加 --include-managed",
                                   f"{share_from} skills are managed by the assistant ({src_agent.get('managed_marker')}); add --include-managed to proceed"))
        else:
            for name in share_names:
                if name not in src_agent["own_skills"]:
                    share_errors.append(tr(f"{share_from} 沒有名為 {name} 的 skill", f"{share_from} has no skill named {name}"))
                    continue
                src = Path(src_agent["path"]) / name
                dst = shared / name
                if dst.exists():
                    same = _tree_digest(src) == _tree_digest(dst)
                    plan_share.append({"name": name, "src": str(src), "action": "relink" if same else "conflict"})
                else:
                    plan_share.append({"name": name, "src": str(src), "action": "copy"})
    if share_errors:
        return {"ok": False, "mode": "skills", "exit_code": 2, **report, "errors": share_errors,
                "error": share_errors[0]}

    # 連結計畫（分享的 skill 視同共用，可連到其他助理）
    shared_after = set(report["shared_skills"]) | {p["name"] for p in plan_share if p["action"] == "copy"}
    plan_link: List[Dict[str, str]] = []
    skipped_managed: List[str] = []
    if link:
        for a in report["agents"]:
            if a.get("state") != "directory":
                continue
            if a.get("managed") and not include_managed:
                skipped_managed.append(a["client"])
                continue
            have = set(a["own_skills"]) | set(a["shared_linked"]) | set(a["conflict"])
            for name in sorted(shared_after):
                if name in have:
                    continue
                if a["client"] == share_from and name in share_names:
                    continue
                plan_link.append({"client": a["client"], "name": name, "path": str(Path(a["path"]) / name)})

    result: Dict[str, Any] = {
        "ok": True, "mode": "skills", "dry_run": not apply, "applied": False, **report,
        "will_share": [p["name"] for p in plan_share if p["action"] != "conflict"],
        "share_conflicts": [p["name"] for p in plan_share if p["action"] == "conflict"],
        "will_link": [f"{p['client']}:{p['name']}" for p in plan_link],
        "skipped_managed": skipped_managed,
        "note": tr("助理已有同名 skill 時不建立連結；同名但內容不同列為 conflict，請自行比對。",
                   "No link is created where the assistant already has a skill with the same name; differing ones are listed as conflicts."),
    }
    actionable = [p for p in plan_share if p["action"] != "conflict"]
    if not apply or (not actionable and not plan_link):
        if not actionable and not plan_link:
            result["message"] = tr("沒有需要處理的 skill。", "Nothing to do.")
        return result

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = agents_home / "backups" / f"skills-{ts}-{secrets.token_hex(3)}"
    backup_dir.mkdir(parents=True, exist_ok=False)
    manifest: Dict[str, Any] = {"shared": str(shared), "created_shared": False, "copied": [], "moved": [], "links": []}

    def save() -> None:
        (backup_dir / "skills_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    (backup_dir / "restore_skills.py").write_text(_RESTORE_SCRIPT, encoding="utf-8")
    save()
    try:
        if not shared.exists():
            shared.mkdir(parents=True)
            manifest["created_shared"] = True
            save()
        for p in actionable:
            src, dst = Path(p["src"]), shared / p["name"]
            if p["action"] == "copy":
                tmp = shared / f".tmp-{p['name']}-{secrets.token_hex(3)}"
                shutil.copytree(src, tmp, symlinks=True, ignore=shutil.ignore_patterns(*_IGNORED_NAMES))
                os.replace(tmp, dst)
                manifest["copied"].append(str(dst))
                save()
            moved = backup_dir / f"{share_from}-{p['name']}"
            shutil.move(str(src), str(moved))
            manifest["moved"].append({"path": str(src), "moved_to": str(moved)})
            save()
            _make_link(src, dst)
        for p in plan_link:
            target = Path(p["path"])
            _make_link(target, shared / p["name"])
            manifest["links"].append(str(target))
            save()
    except Exception as exc:  # noqa: BLE001
        proc = subprocess.run([sys.executable, str(backup_dir / "restore_skills.py")], capture_output=True, text=True, check=False)
        return {**result, "ok": False, "exit_code": 1, "rolled_back": proc.returncode == 0, "backup_dir": str(backup_dir),
                "error": tr(f"skills 處理失敗，已依備份還原: {exc}", f"Skills step failed; restored from backup: {exc}")}

    result.update({
        "dry_run": False, "applied": True, "backup_dir": str(backup_dir),
        "shared_now": [p["name"] for p in actionable], "linked": result["will_link"],
        "restore_hint": tr(f"還原：python3 {backup_dir / 'restore_skills.py'}", f"To restore: python3 {backup_dir / 'restore_skills.py'}"),
    })
    return result
