"""分層可驗證記憶（v1.6.0）。

三層：原始 journals（事實依據）→ 結構化筆記 → 頂層索引。
筆記狀態全由 memory_events 推導，不新增資料表，也不改同步協定：
- 筆記本身是 memory_retain 事件，payload 內的 `note` 欄位記錄類型、證據與寫入時的驗證結果；
- 後續狀態變更是 `memory_note_status` 事件（會隨 journal 同步），以時間最新者為準；
- 「封存」為查詢時推導，不寫入任何資料；
- 存取統計只存本機檔案，合併後最多每 300 秒寫入一次，避免 SSD 頻繁寫入。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

NOTE_KINDS = ("fact", "decision", "failure", "rule", "note")
VOLATILITY = ("stable", "volatile")
STATUSES = ("verified", "unverified", "stale", "wrong")
# 並行分歧時取最保守的狀態（數字小者優先）
_STATUS_RANK = {"wrong": 0, "stale": 1, "unverified": 2, "verified": 3}
EVIDENCE_MAX_ITEMS = 20
QUOTE_MAX_CHARS = 500
STATUS_ACTION = "memory_note_status"
NOTE_MAX_CHARS = 2048
ARCHIVE_AFTER_S = 30 * 86400
INDEX_MAX_BYTES = 4096
INDEX_MAX_LINES = 60
ACCESS_FLUSH_INTERVAL_S = 300
DB_WARN_BYTES = 200 * 1024 * 1024
FREELIST_RECLAIM_RATIO = 0.20
QUOTE_FILE_MAX_BYTES = 2 * 1024 * 1024


class NoteError(ValueError):
    """筆記參數錯誤；code 為回傳給呼叫端的錯誤代碼。"""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def normalize_content(text: str) -> str:
    """去重用的正規化：去頭尾空白、連續空白合一、小寫。"""
    return re.sub(r"\s+", " ", str(text or "")).strip().casefold()


def content_hash(text: str) -> str:
    return hashlib.sha256(normalize_content(text).encode("utf-8")).hexdigest()


def _parse_ts(value: Any) -> Optional[float]:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def parse_note_args(args: Mapping[str, Any]) -> Optional[dict[str, Any]]:
    """解析 memory_retain 的結構化參數；全部未提供時回傳 None（維持舊行為）。"""
    keys = ("kind", "evidence", "owner", "volatility")
    if not any(args.get(k) is not None for k in keys):
        return None
    kind = args.get("kind") or "note"
    if kind not in NOTE_KINDS:
        raise NoteError("invalid_kind", f"'kind' must be one of {', '.join(NOTE_KINDS)}")
    volatility = args.get("volatility") or "stable"
    if volatility not in VOLATILITY:
        raise NoteError("invalid_volatility", "'volatility' must be stable or volatile")
    owner = args.get("owner")
    owner = str(owner).strip()[:64] if isinstance(owner, str) and owner.strip() else ""
    evidence = normalize_evidence(args.get("evidence"))
    return {"kind": kind, "volatility": volatility, "owner": owner, "evidence": evidence}


def normalize_evidence(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise NoteError("invalid_evidence", "'evidence' must be a list")
    out: list[dict[str, Any]] = []
    if len(raw) > EVIDENCE_MAX_ITEMS:
        raise NoteError("invalid_evidence", f"at most {EVIDENCE_MAX_ITEMS} evidence items")
    for item in raw:
        if not isinstance(item, Mapping):
            raise NoteError("invalid_evidence", "each evidence item must be an object")
        etype = item.get("type")
        if etype == "file":
            path = item.get("path")
            if not isinstance(path, str) or not path.strip():
                raise NoteError("invalid_evidence", "file evidence requires 'path'")
            ev: dict[str, Any] = {"type": "file", "path": path.strip()}
            if isinstance(item.get("quote"), str) and item["quote"].strip():
                if len(item["quote"].strip()) > QUOTE_MAX_CHARS:
                    raise NoteError("invalid_evidence", f"quote is limited to {QUOTE_MAX_CHARS} characters")
                ev["quote"] = item["quote"].strip()
            if isinstance(item.get("sha256"), str) and item["sha256"].strip():
                ev["sha256"] = item["sha256"].strip().lower()
            out.append(ev)
        elif etype == "event":
            eid = item.get("event_id")
            if not isinstance(eid, str) or not eid.strip():
                raise NoteError("invalid_evidence", "event evidence requires 'event_id'")
            out.append({"type": "event", "event_id": eid.strip()})
        else:
            raise NoteError("invalid_evidence", "evidence 'type' must be file or event")
    return out


def sanitize_evidence(
    evidence: list[dict[str, Any]],
    *,
    project_root: Optional[Path],
    is_ignored: Optional[Any] = None,
    has_secret: Optional[Any] = None,
) -> list[dict[str, Any]]:
    """寫入同步事件前的證據檢查：檔案必須在專案資料夾內（解析符號連結後），
    不得受 .agentignore 保護；只保存相對路徑，引用文字疑似密鑰則拒絕。"""
    out: list[dict[str, Any]] = []
    for ev in evidence:
        if ev.get("type") != "file":
            out.append(dict(ev))
            continue
        if project_root is None:
            raise NoteError("project_root_required", "file evidence requires a valid 'project_root'")
        root = project_root.resolve()
        raw = Path(str(ev["path"])).expanduser()
        cand = raw if raw.is_absolute() else root / raw
        try:
            real = cand.resolve()
            rel = real.relative_to(root)
        except (OSError, ValueError):
            raise NoteError("evidence_outside_project", "file evidence must be inside 'project_root'")
        if is_ignored is not None and is_ignored(str(real)):
            raise NoteError("evidence_protected", "file evidence is protected by .agentignore")
        if ev.get("quote") and has_secret is not None and has_secret(ev["quote"]):
            raise NoteError("evidence_secret", "quote looks like a secret; cite the file with sha256 instead")
        clean = dict(ev)
        clean["path"] = rel.as_posix()
        out.append(clean)
    return out


def check_evidence(
    evidence: Iterable[Mapping[str, Any]],
    *,
    project_root: Optional[Path],
    conn: Optional[sqlite3.Connection],
) -> tuple[bool, list[str]]:
    """機械驗證證據，不需要 AI。回傳 (是否全部通過, 失敗原因清單)。"""
    problems: list[str] = []
    for ev in evidence:
        if ev.get("type") == "file":
            if project_root is None:
                problems.append(f"file:{ev.get('path')}:no_project_root")
                continue
            p = Path(str(ev.get("path"))).expanduser()
            if not p.is_absolute():
                p = project_root / p
            try:
                p.resolve().relative_to(project_root.resolve())
            except (OSError, ValueError):
                problems.append(f"file:{ev.get('path')}:outside_project")
                continue
            if not p.is_file():
                problems.append(f"file:{ev.get('path')}:missing")
                continue
            try:
                if p.stat().st_size > QUOTE_FILE_MAX_BYTES and (ev.get("quote") or ev.get("sha256")):
                    problems.append(f"file:{ev.get('path')}:too_large")
                    continue
                data = p.read_bytes() if (ev.get("quote") or ev.get("sha256")) else b""
            except OSError:
                problems.append(f"file:{ev.get('path')}:unreadable")
                continue
            if ev.get("sha256") and hashlib.sha256(data).hexdigest() != ev["sha256"]:
                problems.append(f"file:{ev.get('path')}:sha256_mismatch")
            if ev.get("quote") and ev["quote"] not in data.decode("utf-8", errors="replace"):
                problems.append(f"file:{ev.get('path')}:quote_not_found")
        elif ev.get("type") == "event":
            eid = str(ev.get("event_id"))
            row = None
            if conn is not None:
                try:
                    row = conn.execute(
                        "SELECT 1 FROM memory_events WHERE event_id = ? AND event_id NOT IN "
                        "(SELECT target_event_id FROM memory_tombstones);",
                        (eid,),
                    ).fetchone()
                except sqlite3.Error:
                    row = None
            if row is None:
                problems.append(f"event:{eid}:missing")
    return (not problems, problems)


def initial_status(evidence: list[dict[str, Any]], ok: bool) -> str:
    if not evidence:
        return "unverified"
    return "verified" if ok else "stale"


class AccessTracker:
    """存取統計：記憶體累積，最多每 ACCESS_FLUSH_INTERVAL_S 秒寫入一次本機檔（不同步）。"""

    def __init__(self, path: Path, flush_interval: float = ACCESS_FLUSH_INTERVAL_S):
        self.path = path
        self.flush_interval = flush_interval
        self._lock = threading.Lock()
        self._data: dict[str, list[float]] = {}
        self._dirty = False
        self._last_flush = time.time()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if isinstance(v, list) and len(v) == 2:
                        self._data[str(k)] = [float(v[0]), float(v[1])]
        except (OSError, ValueError, TypeError):
            pass

    def touch(self, event_ids: Iterable[str], now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            for eid in event_ids:
                rec = self._data.setdefault(str(eid), [0.0, 0.0])
                rec[0] += 1
                rec[1] = now
                self._dirty = True
        self.maybe_flush(now)

    def get(self, event_id: str) -> tuple[int, Optional[float]]:
        with self._lock:
            rec = self._data.get(event_id)
        if not rec:
            return 0, None
        return int(rec[0]), (rec[1] or None)

    def maybe_flush(self, now: Optional[float] = None, force: bool = False) -> bool:
        now = time.time() if now is None else now
        with self._lock:
            if not self._dirty or (not force and now - self._last_flush < self.flush_interval):
                return False
            snapshot = json.dumps(self._data, separators=(",", ":"))
            self._dirty = False
            self._last_flush = now
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(snapshot, encoding="utf-8")
            os.replace(tmp, self.path)
            return True
        except OSError:
            with self._lock:
                self._dirty = True
            return False


def _load_payload(raw: Any) -> dict[str, Any]:
    try:
        val = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return val if isinstance(val, dict) else {}


def latest_status_events(
    conn: sqlite3.Connection, project_id: Optional[str] = None, target: Optional[str] = None
) -> dict[str, dict[str, Any]]:
    """推導每筆筆記目前的狀態，不依賴設備時鐘。

    每個狀態事件以 `prev` 記錄寫入當下接續的狀態事件；沒有被後續事件接續的是「最新」。
    兩台設備並行修改造成多個最新事件時，取最保守的狀態（wrong > stale > unverified > verified），
    再以 event_id 決定，確保各設備推導結果一致。
    """
    sql = "SELECT event_id, timestamp, payload_json FROM memory_events WHERE action = ?"
    params: list[Any] = [STATUS_ACTION]
    if project_id:
        sql += " AND project_namespace = ?"
        params.append(project_id)
    if target:
        sql += " AND instr(payload_json, ?) > 0"
        params.append(target)
    by_target: dict[str, list[tuple[str, str, dict[str, Any]]]] = {}
    for eid, ts, raw in conn.execute(sql, params).fetchall():
        p = _load_payload(raw)
        tgt = p.get("target_event_id")
        if isinstance(tgt, str) and p.get("status") in STATUSES and (target is None or tgt == target):
            by_target.setdefault(tgt, []).append((str(eid), ts, p))
    latest: dict[str, dict[str, Any]] = {}
    for tgt, events in by_target.items():
        referenced: set[str] = set()
        for _eid, _ts, p in events:
            prev = p.get("prev")
            if isinstance(prev, list):
                referenced.update(str(x) for x in prev)
        heads = [e for e in events if e[0] not in referenced] or events
        eid, ts, p = min(heads, key=lambda e: (_STATUS_RANK[e[2]["status"]], e[0]))
        ev = p.get("evidence") if isinstance(p.get("evidence"), list) else []
        latest[tgt] = {
            "status": p["status"], "reason": p.get("reason", ""), "actor": p.get("actor", ""),
            "at": ts, "evidence": ev, "heads": sorted(e[0] for e in heads),
        }
    return latest


def note_view(
    event_id: str,
    timestamp: str,
    payload: Mapping[str, Any],
    status_events: Mapping[str, Mapping[str, Any]],
    tracker: Optional[AccessTracker],
    now: Optional[float] = None,
) -> dict[str, Any]:
    """推導一筆記憶的筆記狀態（含封存）。舊版沒有 note 欄位的記憶視為 note／unverified。"""
    now = time.time() if now is None else now
    note = payload.get("note") if isinstance(payload.get("note"), Mapping) else {}
    status = note.get("status") if note.get("status") in STATUSES else "unverified"
    evidence = note.get("evidence") if isinstance(note.get("evidence"), list) else []
    ev = status_events.get(event_id)
    if ev:
        status = ev["status"]
        if ev.get("evidence"):
            evidence = ev["evidence"]  # 核對時附上的新證據取代原證據
    view = {
        "kind": note.get("kind") if note.get("kind") in NOTE_KINDS else "note",
        "volatility": note.get("volatility") if note.get("volatility") in VOLATILITY else "stable",
        "owner": note.get("owner") or "",
        "evidence": evidence,
        "status": status,
    }
    # 舊版記憶（沒有 note 欄位）不自動封存：升級後先維持可查，等做夢整理逐筆核對
    if status == "unverified" and note:
        created = _parse_ts(timestamp) or now
        count, last = tracker.get(event_id) if tracker else (0, None)
        recent = last is not None and now - last < ARCHIVE_AFTER_S
        if now - created > ARCHIVE_AFTER_S and not recent:
            view["status"] = "archived"
    return view


def build_memory_index(
    conn: sqlite3.Connection,
    project_id: str,
    tracker: Optional[AccessTracker] = None,
    *,
    max_bytes: int = INDEX_MAX_BYTES,
    max_lines: int = INDEX_MAX_LINES,
) -> dict[str, Any]:
    """頂層索引：只列 verified 筆記，每行一則連結，總量受位元組與行數上限限制。"""
    statuses = latest_status_events(conn, project_id)
    rows = conn.execute(
        "SELECT event_id, timestamp, payload_json FROM memory_events "
        "WHERE project_namespace = ? AND action = 'memory_retain' "
        "AND event_id NOT IN (SELECT target_event_id FROM memory_tombstones WHERE project_namespace = memory_events.project_namespace) "
        "ORDER BY timestamp DESC;",
        (project_id,),
    ).fetchall()
    lines: list[str] = []
    used = 0
    total_verified = 0
    for eid, ts, raw in rows:
        payload = _load_payload(raw)
        view = note_view(eid, ts, payload, statuses, tracker)
        if view["status"] != "verified":
            continue
        total_verified += 1
        first = str(payload.get("content") or "").strip().splitlines()
        head = first[0][:80] if first else ""
        # 顯示完整 event_id：前段是時間戳，只取前 8 字元時同一時段的筆記會全部相同而無法分辨
        line = f"{view['kind']}・{eid}・{head}"
        size = len(line.encode("utf-8")) + 1
        if len(lines) >= max_lines or used + size > max_bytes:
            continue
        lines.append(line)
        used += size
    return {
        "lines": lines,
        "bytes": used,
        "verified_total": total_verified,
        "truncated": total_verified > len(lines),
        "hint": "細節請用 memory_recall 查詢；索引只列已驗證筆記。",
    }


def consolidate_candidates(
    conn: sqlite3.Connection,
    project_id: Optional[str],
    tracker: Optional[AccessTracker],
    *,
    limit: int = 20,
    recheck: bool = True,
    project_root: Optional[Path] = None,
    is_ignored: Optional[Any] = None,
) -> list[dict[str, Any]]:
    """做夢整理候選：unverified／stale／重跑驗證失敗者。只讀，不寫入任何資料。"""
    statuses = latest_status_events(conn, project_id)
    sql = ("SELECT event_id, project_namespace, timestamp, payload_json FROM memory_events WHERE action = 'memory_retain' "
           "AND event_id NOT IN (SELECT target_event_id FROM memory_tombstones WHERE project_namespace = memory_events.project_namespace) ")
    params: list[Any] = []
    if project_id:
        sql += " AND project_namespace = ?"
        params.append(project_id)
    out: list[dict[str, Any]] = []
    for eid, ns, ts, raw in conn.execute(sql, params).fetchall():
        payload = _load_payload(raw)
        view = note_view(eid, ts, payload, statuses, tracker)
        recheck_problems: list[str] = []
        if recheck and view["evidence"] and view["status"] == "verified":
            try:
                # 每次重查都重新套用目前的路徑限制與 .agentignore，受保護的檔案不再讀取
                safe = sanitize_evidence(view["evidence"], project_root=project_root, is_ignored=is_ignored)
                ok, recheck_problems = check_evidence(safe, project_root=project_root, conn=conn)
            except NoteError as exc:
                ok, recheck_problems = False, [exc.code]
            if ok:
                continue
        elif view["status"] not in ("unverified", "stale"):
            continue
        count, last = tracker.get(eid) if tracker else (0, None)
        out.append({
            "event_id": eid,
            "project_id": ns,
            "created_at": ts,
            "content": payload.get("content", ""),
            "kind": view["kind"],
            "status": view["status"],
            "volatility": view["volatility"],
            "evidence": view["evidence"],
            "recheck_problems": recheck_problems,
            "access_count": count,
            "_prio": (1 if view["volatility"] == "volatile" else 0, count, ts),
        })
    out.sort(key=lambda x: x["_prio"], reverse=True)
    for item in out:
        item.pop("_prio", None)
    return out[: max(1, min(int(limit), 200))]


def note_meta_key(note: Any) -> Optional[tuple[str, str, str]]:
    """去重比較用的筆記中繼資料；沒有結構化欄位時為 None。"""
    if not isinstance(note, Mapping):
        return None
    return (str(note.get("kind") or "note"), str(note.get("owner") or ""), str(note.get("volatility") or "stable"))


def find_duplicate(
    conn: sqlite3.Connection, project_id: str, content: str, *, local_only: bool, privacy_layer: str,
    note_key: Optional[tuple[str, str, str]] = None,
) -> Optional[str]:
    """同專案、未遺忘、隱私設定相同的 retain 中，正規化內容相同者的 event_id。"""
    target = content_hash(content)
    rows = conn.execute(
        "SELECT event_id, payload_json FROM memory_events WHERE project_namespace = ? AND action = 'memory_retain' "
        "AND event_id NOT IN (SELECT target_event_id FROM memory_tombstones WHERE project_namespace = ?) "
        # 新事件有 content_hash：只取雜湊相符者；舊事件沒有雜湊才逐筆計算
        "AND (instr(payload_json, ?) > 0 OR instr(payload_json, '\"content_hash\"') = 0);",
        (project_id, project_id, target),
    ).fetchall()
    for eid, raw in rows:
        p = _load_payload(raw)
        if bool(p.get("local_only")) != bool(local_only) or str(p.get("privacy_layer", "")) != privacy_layer:
            continue
        if note_meta_key(p.get("note")) != note_key:
            continue  # 類型、負責者或易變度不同，視為不同筆記
        h = p.get("content_hash")
        if (h or content_hash(str(p.get("content") or ""))) == target:
            return str(eid)
    return None


def storage_stats(db_path: Path) -> dict[str, Any]:
    """用量監控（唯讀）。"""
    stats: dict[str, Any] = {"db_bytes": 0, "wal_bytes": 0, "freelist_ratio": 0.0, "events": 0, "writes_24h": 0, "warning": None}
    if not db_path.is_file():
        return stats
    stats["db_bytes"] = db_path.stat().st_size
    wal = db_path.with_name(db_path.name + "-wal")
    stats["wal_bytes"] = wal.stat().st_size if wal.is_file() else 0
    try:
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3.0)) as conn:
            pages = conn.execute("PRAGMA page_count").fetchone()[0] or 0
            free = conn.execute("PRAGMA freelist_count").fetchone()[0] or 0
            stats["freelist_ratio"] = round(free / pages, 3) if pages else 0.0
            stats["events"] = conn.execute("SELECT COUNT(*) FROM memory_events").fetchone()[0]
            since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 86400))
            stats["writes_24h"] = conn.execute("SELECT COUNT(*) FROM memory_events WHERE timestamp >= ?", (since,)).fetchone()[0]
    except sqlite3.Error:
        pass
    if stats["db_bytes"] + stats["wal_bytes"] > DB_WARN_BYTES:
        stats["warning"] = "db_over_200mb"
    return stats


def maybe_reclaim(db_path: Path) -> str:
    """空頁比例超過門檻才回收。auto_vacuum 已是 INCREMENTAL 時分次回收；
    否則僅在超過門檻時一次性切換（需要一次 VACUUM），之後都走增量。"""
    if not db_path.is_file():
        return "skipped"
    try:
        with closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
            conn.execute("PRAGMA journal_size_limit=8388608;")
            pages = conn.execute("PRAGMA page_count").fetchone()[0] or 0
            free = conn.execute("PRAGMA freelist_count").fetchone()[0] or 0
            if not pages or free / pages <= FREELIST_RECLAIM_RATIO:
                return "not_needed"
            mode = conn.execute("PRAGMA auto_vacuum").fetchone()[0]
            if mode == 2:
                conn.execute(f"PRAGMA incremental_vacuum({int(free)});")
                return "incremental"
            conn.execute("PRAGMA auto_vacuum=INCREMENTAL;")
            conn.execute("VACUUM;")
            return "vacuum_once"
    except sqlite3.Error:
        return "error"
