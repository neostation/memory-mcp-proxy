"""各 AI 助理 skills 目錄盤點、收進共用目錄 ~/.agents/skills，以及（選用）改為連結共用目錄。

English: inventory each assistant's skills directory, merge unique skills into the shared
~/.agents/skills, and optionally replace the assistant's directory with a link to it.

前置：Python 3.11+、只用標準函式庫。
輸入：家目錄、.agents 目錄、apply（預設只預覽）、link（合併後改為連結）、clients（篩選助理）。
輸出：dict 摘要（每個助理目錄的狀態與每個 skill 的分類、實際動作、備份位置）。
規則：
- 只在助理目錄有的 skill：複製到共用目錄（原檔不動）。
- 兩邊同名且內容相同：略過。
- 兩邊同名但內容不同：不自動處理，列為衝突交由使用者決定；該助理目錄也不會改為連結。
- 改為連結前先把原目錄搬到備份；POSIX 用符號連結，Windows 用目錄連結（junction）。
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
    "收進共用目錄 ~/.agents/skills 的好處：\n"
    "  - 所有 AI 助理（Claude Code、Codex、Antigravity 等）共用同一份 skills，不必各裝一次\n"
    "  - 會隨記憶同步到你的其他設備，新設備配對後自動取得\n"
    "  - 只維護一份，避免同一個 skill 在不同助理出現不同版本\n"
    "做法：先把各助理目錄中獨有的 skill 複製進共用目錄，再把助理的 skills 目錄換成連到共用目錄的捷徑；"
    "原目錄會先備份，可隨時還原。同名但內容不同的 skill 不會自動處理。"
)
BENEFITS_EN = (
    "Benefits of moving skills into the shared ~/.agents/skills:\n"
    "  - All AI assistants (Claude Code, Codex, Antigravity, ...) share one set of skills instead of installing each separately\n"
    "  - Skills sync to your other devices along with memory; newly paired devices get them automatically\n"
    "  - One copy to maintain, so the same skill never drifts into different versions per assistant\n"
    "How: skills found only in an assistant's folder are copied into the shared folder, then the assistant's skills "
    "folder is replaced with a link to it. The original folder is backed up first and can be restored. "
    "Skills with the same name but different content are never handled automatically."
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


def _skill_names(root: Path) -> List[str]:
    try:
        return sorted(e.name for e in os.scandir(root)
                      if not e.name.startswith(".") and e.name not in _IGNORED_NAMES and e.is_dir(follow_symlinks=False))
    except OSError:
        return []


def _same_target(a: Path, b: Path) -> bool:
    try:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))
    except OSError:
        return False


def inspect_skills(home_dir: Path, agents_home: Path, clients: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """盤點（唯讀）：回傳共用目錄與各助理目錄的狀態及每個 skill 的分類。"""
    shared = agents_home / "skills"
    wanted = set(clients) if clients else None
    shared_names = set(_skill_names(shared)) if shared.is_dir() and not is_link_or_reparse(shared) else set()
    digest_cache: Dict[Path, str] = {}

    def digest(p: Path) -> str:
        if p not in digest_cache:
            digest_cache[p] = _tree_digest(p)
        return digest_cache[p]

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
            entry["state"] = "linked_shared" if _same_target(path, shared) else "linked_other"
        elif not path.is_dir():
            entry["state"] = "not_directory"
        else:
            real = os.path.normcase(os.path.realpath(path))
            if real in seen_real:
                entry["state"] = "duplicate_path"
            else:
                seen_real.add(real)
                entry["state"] = "directory"
                skills = []
                for name in _skill_names(path):
                    src = path / name
                    if name not in shared_names:
                        status = "only_here"
                    elif digest(src) == digest(shared / name):
                        status = "same"
                    else:
                        status = "different"
                    skills.append({"name": name, "status": status})
                entry["skills"] = skills
                entry["counts"] = {k: sum(1 for s in skills if s["status"] == k) for k in ("only_here", "same", "different")}
        agents.append(entry)
    return {"shared": str(shared), "shared_exists": shared.is_dir(), "shared_count": len(shared_names), "agents": agents}


_RESTORE_SCRIPT = '''#!/usr/bin/env python3
"""還原本次 skills 收納／連結（依同目錄 skills_manifest.json 反向執行）。Restore this skills merge/link."""
import json, os, shutil, sys
from pathlib import Path
here = Path(__file__).resolve().parent
m = json.loads((here / "skills_manifest.json").read_text(encoding="utf-8"))
errors = []
for item in reversed(m.get("linked", [])):
    p, moved = Path(item["path"]), Path(item["moved_to"])
    try:
        if os.path.islink(p):
            os.unlink(p)
        elif p.exists():
            os.rmdir(p)  # Windows 目錄連結：只移除連結本身
        shutil.move(str(moved), str(p))
    except OSError as exc:
        errors.append(f"{p}: {exc}")
shared = Path(m["shared"])
for name in m.get("copied", []):
    t = shared / name
    try:
        if t.is_dir() and not os.path.islink(t):
            shutil.rmtree(t)
    except OSError as exc:
        errors.append(f"{t}: {exc}")
if m.get("created_shared"):
    try:
        shared.rmdir()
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


def _remove_link(link_path: Path) -> None:
    if os.path.islink(link_path):
        os.unlink(link_path)
    else:
        os.rmdir(link_path)


def execute_skills(
    *,
    home_dir: Path,
    agents_home: Path,
    apply: bool = False,
    link: bool = False,
    clients: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """預覽或執行：複製獨有 skill 到共用目錄，必要時把助理目錄換成連結。"""
    report = inspect_skills(home_dir, agents_home, clients)
    shared = agents_home / "skills"
    if is_link_or_reparse(shared):
        return {"ok": False, "mode": "skills", "exit_code": 2, **report,
                "error": tr("共用目錄 ~/.agents/skills 是連結，拒絕寫入", "The shared ~/.agents/skills is a link; refusing to write")}

    plan_copy: List[Dict[str, str]] = []
    plan_link: List[Dict[str, str]] = []
    blocked: List[Dict[str, Any]] = []
    copy_names: set = set()
    for a in report["agents"]:
        if a["state"] != "directory":
            continue
        for s in a["skills"]:
            if s["status"] == "only_here":
                if s["name"] in copy_names:
                    # 同名 skill 出現在兩個助理目錄：只收第一份，第二份留待套用時比對
                    plan_copy.append({"client": a["client"], "name": s["name"], "src": str(Path(a["path"]) / s["name"]), "check_only": "1"})
                else:
                    copy_names.add(s["name"])
                    plan_copy.append({"client": a["client"], "name": s["name"], "src": str(Path(a["path"]) / s["name"])})
        if link:
            conflicts = [s["name"] for s in a["skills"] if s["status"] == "different"]
            if conflicts:
                blocked.append({"client": a["client"], "different": conflicts})
            else:
                plan_link.append({"client": a["client"], "path": a["path"]})

    result: Dict[str, Any] = {
        "ok": True, "mode": "skills", "dry_run": not apply, "applied": False, **report,
        "will_copy": [p["name"] for p in plan_copy if not p.get("check_only")],
        "will_link": [p["client"] for p in plan_link],
        "link_blocked": blocked,
        "note": tr("同名但內容不同的 skill 不會自動處理；請自行比對後保留其中一份。",
                   "Skills with the same name but different content are not handled automatically; compare them and keep one."),
    }
    if not apply:
        if not plan_copy and not plan_link:
            result["message"] = tr("沒有需要處理的 skill。", "Nothing to do.")
        return result
    if not plan_copy and not plan_link:
        result["message"] = tr("沒有需要處理的 skill。", "Nothing to do.")
        return result

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = agents_home / "backups" / f"skills-{ts}-{secrets.token_hex(3)}"
    backup_dir.mkdir(parents=True, exist_ok=False)
    manifest: Dict[str, Any] = {"shared": str(shared), "created_shared": False, "copied": [], "linked": []}

    def save_manifest() -> None:
        (backup_dir / "skills_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    (backup_dir / "restore_skills.py").write_text(_RESTORE_SCRIPT, encoding="utf-8")
    save_manifest()
    conflicts_found: List[Dict[str, str]] = []
    try:
        if not shared.exists():
            shared.mkdir(parents=True)
            manifest["created_shared"] = True
            save_manifest()
        for p in plan_copy:
            dst = shared / p["name"]
            src = Path(p["src"])
            if dst.exists():
                if _tree_digest(src) != _tree_digest(dst):
                    conflicts_found.append({"client": p["client"], "name": p["name"]})
                continue
            tmp = shared / f".tmp-{p['name']}-{secrets.token_hex(3)}"
            shutil.copytree(src, tmp, symlinks=True, ignore=shutil.ignore_patterns(*_IGNORED_NAMES))
            os.replace(tmp, dst)
            manifest["copied"].append(p["name"])
            save_manifest()
        conflict_clients = {c["client"] for c in conflicts_found}
        for p in plan_link:
            if p["client"] in conflict_clients:
                blocked.append({"client": p["client"], "different": [c["name"] for c in conflicts_found if c["client"] == p["client"]]})
                continue
            path = Path(p["path"])
            moved = backup_dir / f"{p['client']}-skills"
            shutil.move(str(path), str(moved))
            manifest["linked"].append({"client": p["client"], "path": str(path), "moved_to": str(moved)})
            save_manifest()
            _make_link(path, shared)
    except Exception as exc:  # noqa: BLE001
        proc = subprocess.run([sys.executable, str(backup_dir / "restore_skills.py")], capture_output=True, text=True, check=False)
        return {**result, "ok": False, "exit_code": 1, "applied": False, "rolled_back": proc.returncode == 0,
                "backup_dir": str(backup_dir),
                "error": tr(f"skills 處理失敗，已依備份還原: {exc}", f"Skills step failed; restored from backup: {exc}")}

    result.update({
        "dry_run": False, "applied": True, "backup_dir": str(backup_dir),
        "copied": manifest["copied"], "linked": [x["client"] for x in manifest["linked"]],
        "link_blocked": blocked, "conflicts": conflicts_found,
        "restore_hint": tr(f"還原：python3 {backup_dir / 'restore_skills.py'}", f"To restore: python3 {backup_dir / 'restore_skills.py'}"),
    })
    return result
