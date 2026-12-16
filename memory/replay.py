#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""
memory/replay.py - 本地記憶收斂重播引擎 (Replay Engine)
English: idempotent replay of device journals into the local SQLite memory.db.
追蹤 checkpoints.json 水位線，將來自各設備的增量日誌自動、冪等 (Idempotent) 地寫入本機 SQLite memory.db。
支援 PEP 723 規格與 uv run 極速跨平台執行。
"""

from __future__ import annotations

try:
    from memory.i18n import tr
except Exception:  # noqa: BLE001  語言模組缺席時維持中文
    def tr(zh: str, en: str) -> str:  # type: ignore[misc]
        return zh

import os
import sys
import json
import sqlite3
import time
import threading
import uuid
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, Mapping, Optional

try:  # 跨行程檔案鎖：Unix 用 fcntl，Windows 用 msvcrt（皆為標準函式庫）
    import fcntl
    msvcrt = None
except ImportError:  # pragma: no cover - Windows 專用
    fcntl = None
    try:
        import msvcrt
    except ImportError:
        msvcrt = None

from memory.compaction import CompactedSet, event_id_hash
from memory.journal import JournalManager, journal_append_lock

# SQLite 鎖等待秒數（busy_timeout），沿用 sqlite3.connect 的既有預設值
_schema_lock = threading.Lock()
_schema_ready: dict[tuple[str, int, int], int] = {}
SQLITE_TIMEOUT_S = 5.0

# Windows 上檔案正被開啟時，取代或讀取會暫時拋出 PermissionError；退避重試的次數與起始間隔（BUG-06）
PERMISSION_RETRY_ATTEMPTS = 20
PERMISSION_RETRY_BASE_S = 0.01


def _retry_on_permission_error(fn):
    """執行 fn；遇到 PermissionError 時以遞增間隔重試（總等待上限約 2 秒），最後一次仍失敗則拋出。"""
    for attempt in range(PERMISSION_RETRY_ATTEMPTS):
        try:
            return fn()
        except PermissionError:
            if attempt == PERMISSION_RETRY_ATTEMPTS - 1:
                raise
            time.sleep(min(PERMISSION_RETRY_BASE_S * (attempt + 1), 0.2))


def event_search_text(payload: Mapping[str, Any]) -> str:
    """取出事件可供檢索的主要文字（與 recall 顯示內容的取值順序一致）。"""
    return str(
        payload.get("content")
        or payload.get("summary")
        or payload.get("title")
        or payload.get("decision")
        or ""
    )


def event_search_tags(payload: Mapping[str, Any]) -> str:
    """將事件 tags 正規化為可檢索字串。"""
    tags = payload.get("tags")
    if isinstance(tags, list):
        return " ".join(str(t) for t in tags)
    return str(tags or "")


class ReplayEngine:
    def __init__(self, memory_root: Optional[Path] = None):
        if memory_root is None:
            self.memory_root = Path.home() / ".agents" / "memory"
        else:
            self.memory_root = Path(memory_root).resolve()

        self.db_path = self.memory_root / "memory.db"
        self.checkpoints_path = self.memory_root / "checkpoints.json"
        self.journal_manager = JournalManager(memory_root=self.memory_root)
        self.compacted_set = CompactedSet(self.memory_root)
        
        self.memory_root.mkdir(parents=True, exist_ok=True)
        self._init_db_schema()

    def _connect(self) -> sqlite3.Connection:
        """開啟 memory.db 連線。

        呼叫端必須以 `closing(...)` 包住，確保連線關閉；
        `with sqlite3.connect(...) as conn` 只會 commit，不會關閉連線。
        timeout 沿用 sqlite3 既有預設 5 秒（即 busy_timeout）；
        synchronous 為連線層級設定，WAL 模式下 NORMAL 即可確保資料庫一致性。
        """
        conn = sqlite3.connect(self.db_path, timeout=SQLITE_TIMEOUT_S)
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db_schema(self):
        """序列化冷啟動；同一實體資料庫已初始化則跳過重複 DDL。"""
        with _schema_lock, journal_append_lock(self.db_path):
            for attempt in range(5):
                try:
                    try:
                        st = self.db_path.stat()
                        key = (str(self.db_path), st.st_dev, st.st_ino)
                        if key in _schema_ready:
                            with closing(self._connect()) as conn:
                                version = conn.execute("PRAGMA schema_version").fetchone()[0]
                            if version == _schema_ready[key]:
                                return
                    except FileNotFoundError:
                        pass
                    self._initialize_schema()
                    st = self.db_path.stat()
                    with closing(self._connect()) as conn:
                        version = conn.execute("PRAGMA schema_version").fetchone()[0]
                        fts_count = conn.execute(
                            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('observations_fts','memory_events_fts')"
                        ).fetchone()[0]
                    if fts_count == 2:
                        _schema_ready[(str(self.db_path), st.st_dev, st.st_ino)] = version
                    return
                except sqlite3.OperationalError as exc:
                    if attempt == 4 or not any(word in str(exc).lower() for word in ("locked", "busy")):
                        raise
                    time.sleep(0.05 * (attempt + 1))

    def _initialize_schema(self):
        """確保 SQLite 記憶表格結構就位 (包含 memory_events 與 observations / FTS)"""
        with closing(self._connect()) as conn, conn:
            # WAL 會持久寫入資料庫檔頭，讓 outbox worker、retain、recall 可同時讀寫
            conn.execute("PRAGMA journal_mode=WAL;")
            cursor = conn.cursor()
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS memory_events (
                event_id TEXT PRIMARY KEY,
                origin_device TEXT NOT NULL,
                project_namespace TEXT NOT NULL,
                action TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                signature TEXT NOT NULL,
                replayed_at TEXT NOT NULL
            );
            """)
            cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_project_events ON memory_events(project_namespace, timestamp);
            """)
            cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_origin_device ON memory_events(origin_device);
            """)
            # v1.6.0：筆記狀態事件依 action 查詢
            cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_action ON memory_events(action, project_namespace);
            """)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS memory_tombstones (
                target_event_id TEXT NOT NULL,
                project_namespace TEXT NOT NULL,
                tombstone_event_id TEXT NOT NULL,
                actor TEXT NOT NULL,
                reason TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                PRIMARY KEY (target_event_id, project_namespace)
            );
            """)
            # observations 表格
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS observations (
                observation_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                decision TEXT NOT NULL,
                importance INTEGER NOT NULL,
                tags_json TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                supersedes_json TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                hindsight_status TEXT NOT NULL,
                last_error TEXT,
                UNIQUE(project_id, fingerprint)
            );
            """)
            cursor.execute("""
            CREATE INDEX IF NOT EXISTS observations_timeline_idx ON observations(project_id, created_at, observation_id);
            """)
            # observations 全文檢索虛擬表 (FTS5)
            try:
                cursor.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS observations_fts USING fts5(
                    observation_id UNINDEXED,
                    project_id UNINDEXED,
                    title,
                    summary,
                    decision,
                    tags
                );
                """)
            except Exception:
                pass
            self._ensure_events_fts(cursor)
            conn.commit()

    def _ensure_events_fts(self, cursor: sqlite3.Cursor) -> None:
        """建立 memory_events 的全文索引（trigram，支援中英文子字串），首次建立時自動補建既有事件。

        retain 事件不寫入 observations，避免被 export_observations_to_journal 重新匯出成重複事件。
        """
        exists = cursor.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_events_fts';"
        ).fetchone()
        if exists:
            return
        try:
            cursor.execute("""
            CREATE VIRTUAL TABLE memory_events_fts USING fts5(
                event_id UNINDEXED,
                project_namespace UNINDEXED,
                content,
                tags,
                tokenize = 'trigram'
            );
            """)
        except sqlite3.Error:
            # SQLite < 3.34 不支援 trigram：維持舊行為（recall 退回掃最近事件）
            return
        rows = cursor.execute(
            "SELECT event_id, project_namespace, payload_json FROM memory_events;"
        ).fetchall()
        batch = []
        for event_id, namespace, payload_json in rows:
            try:
                payload = json.loads(payload_json)
            except Exception:
                continue
            if not isinstance(payload, dict):
                continue
            text = event_search_text(payload)
            if text:
                batch.append((event_id, namespace, text, event_search_tags(payload)))
        if batch:
            cursor.executemany(
                "INSERT INTO memory_events_fts(event_id, project_namespace, content, tags) VALUES (?, ?, ?, ?);",
                batch,
            )

    def load_checkpoints(self) -> dict[str, dict[str, Any]]:
        """讀取水位線配置。

        檔案不存在或內容損毀時回傳 {}（原有行為）。
        Windows 上檔案正被其他行程取代時，讀取可能暫時拋出 PermissionError：退避重試，
        仍失敗就拋出，不可靜默回傳 {}——否則 _advance_checkpoint 會以空內容寫回，
        抹除其他 journal 的水位（BUG-06）。
        """
        text = _retry_on_permission_error(self._read_checkpoints_text)
        if text is None:
            return {}
        try:
            data = json.loads(text)
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def _read_checkpoints_text(self) -> Optional[str]:
        try:
            return self.checkpoints_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None

    def save_checkpoints(self, checkpoints: Mapping[str, Any]):
        """安全寫入水位線配置。

        每次寫入使用唯一的暫存檔名（O_EXCL 建立），避免多個 ReplayEngine 並行時
        互相覆寫或搬走同一個暫存檔（BUG-02）。檔名以「.」開頭，mesh 同步會略過。
        權限沿用 umask（與原本 write_text 相同），不使用 mkstemp 以免收緊為 0600。
        """
        data = json.dumps(checkpoints, indent=2, ensure_ascii=False).encode("utf-8")
        temp_path = self.checkpoints_path.with_name(
            f".{self.checkpoints_path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        )
        fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            # Windows 上目標檔正被開啟時取代會暫時失敗（PermissionError）：退避重試（BUG-06）
            _retry_on_permission_error(lambda: os.replace(temp_path, self.checkpoints_path))
        except BaseException:
            # 寫入或取代失敗時清掉自己的暫存檔，不留垃圾
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
            raise

    @contextmanager
    def _checkpoints_lock(self):
        """跨行程互斥鎖，保護 checkpoints.json 的「讀取→合併→寫入」。

        鎖檔 `.checkpoints.json.lock` 以「.」開頭，mesh 同步會略過。
        Unix 用 fcntl.flock（每次開檔各自持鎖，同行程多執行緒也互斥）；
        Windows 用 msvcrt.locking（約 10 秒取不到鎖即拋出 OSError）。
        """
        lock_path = self.checkpoints_path.with_name(f".{self.checkpoints_path.name}.lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o666)
        locked = False
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            elif msvcrt is not None:  # pragma: no cover - Windows 專用
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            locked = True
            yield
        finally:
            # 只在確實取得鎖時解鎖；解鎖失敗不得遮蔽原本的例外（關閉描述符時系統也會釋放鎖）
            if locked:
                try:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    elif msvcrt is not None:  # pragma: no cover - Windows 專用
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            os.close(fd)

    def _advance_checkpoint(
        self,
        filename: str,
        entry: Mapping[str, Any],
        regress_from: Optional[Mapping[str, Any]] = None,
    ) -> None:
        """在鎖內以磁碟上最新的 checkpoints 為基礎，只更新指定 journal 的水位。

        - 其他 journal 的項目一律沿用磁碟上的最新值，不會被本行程的舊快照覆蓋。
        - 水位只前進：若磁碟上已有更大的 last_processed_line，保留較大者。
        - regress_from（OPT-04）：已確認 journal 被替換或截短而從頭重讀時，允許水位回退，
          但僅在磁碟上的項目仍等於本次重播開始時讀到的項目（比較後寫入）；
          若期間已被其他行程更新，改依「只前進」規則，避免舊工作者把較新的水位蓋回去。
        """
        with self._checkpoints_lock():
            checkpoints = self.load_checkpoints()
            current = checkpoints.get(filename) or {}
            can_regress = regress_from is not None and dict(current) == dict(regress_from)
            if not can_regress and entry.get("last_processed_line", -1) < current.get("last_processed_line", -1):
                return
            checkpoints[filename] = dict(entry)
            self.save_checkpoints(checkpoints)

    def replay_journal(self, journal_path: Path) -> int:
        """重播單一 journal 檔案尚未消費的增量事件，返回成功寫入筆數"""
        filename = journal_path.name
        # 開頭讀取水位也在鎖內，避免與其他行程的取代交錯（Windows 上會讀取失敗，BUG-06）
        with self._checkpoints_lock():
            checkpoints = self.load_checkpoints()
        
        file_checkpoint = checkpoints.get(filename, {})
        start_line = file_checkpoint.get("last_processed_line", -1) + 1
        
        # OPT-04：優先從上次的 byte offset 增量讀取。
        # - offset 可信：從該位置讀取。
        # - 有 offset 但驗證失敗：檔案已不是原本那份的延續（替換、壓實、截短），新檔前段的事件也可能是新的，
        #   必須從第 0 行重讀（事件寫入冪等），並允許水位回退；不可沿用舊行號而漏讀。
        # - 舊格式（沒有 offset）：沿用行號讀取並補上 offset；若檔案行數已少於水位（截短）同樣從頭重讀。
        # 契約：journal 只追加（所有寫入經 journal_append_lock 追加；壓實為改名搬移），offset 之前的內容不得原地改寫。
        # 已知限制：同一 inode 原地改寫 offset 之前的內容、且保留 offset 前一行與其位置時無法偵測（不重讀前段即無從得知）。
        new_events = None
        reset = False
        saved_offset = file_checkpoint.get("last_byte_offset")
        # 檔案身分（st_dev, st_ino）不同代表已被替換（例如 os.replace），offset 一律不可信
        try:
            st = journal_path.stat()
            identity = [st.st_dev, st.st_ino]
        except OSError:
            identity = None
        saved_identity = file_checkpoint.get("journal_identity")
        if isinstance(saved_offset, int) and saved_identity is not None and identity is not None and list(saved_identity) != identity:
            new_events = None
            reset = True
            saved_offset = None
        if isinstance(saved_offset, int):
            new_events = self.journal_manager.read_events_from_offset(
                journal_path, start_line, saved_offset, file_checkpoint.get("last_event_id")
            )
            if new_events is None:
                reset = True
        elif start_line > 0 and self.journal_manager.count_complete_lines(journal_path) < start_line:
            reset = True
        if reset:
            start_line = 0
            saved_offset = None
        if new_events is None:
            new_events = self.journal_manager.read_events_with_offsets(journal_path, start_line=start_line)
        if not new_events:
            return 0

        now_str = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        replayed_count = 0
        last_line = start_line - 1
        last_event_id = file_checkpoint.get("last_event_id")

        with closing(self._connect()) as conn, conn:
            # 序列化 tombstone 與原事件，避免不同 journal 的並行重播復活資料。
            conn.execute("BEGIN IMMEDIATE")
            # FIX-170B：在 BEGIN IMMEDIATE 之後讀取已壓縮集合，與 apply 的 DB 刪除交易序列化，避免競態復活
            compacted_hashes = self.compacted_set.load()
            cursor = conn.cursor()
            last_offset = saved_offset
            for line_idx, event, end_offset in new_events:
                event_id = event.get("event_id")
                origin_device = event.get("origin_device", "unknown")
                project_namespace = event.get("project_namespace", "")
                action = event.get("action", "")
                timestamp = event.get("timestamp", now_str)
                payload = event.get("payload", {})
                payload_json = json.dumps(payload, ensure_ascii=False)
                signature = event.get("signature", "")

                try:
                    if event_id and compacted_hashes and event_id_hash(str(event_id)) in compacted_hashes:
                        last_line, last_event_id, last_offset = line_idx, event_id, end_offset
                        continue
                    if action == "memory_forget":
                        target = payload.get("target_event_id") if isinstance(payload, dict) else None
                        actor = payload.get("actor") if isinstance(payload, dict) else None
                        reason = payload.get("reason") if isinstance(payload, dict) else None
                        if not all(isinstance(v, str) and v.strip() for v in (target, actor, reason)):
                            raise ValueError("invalid tombstone")
                        cursor.execute("INSERT OR IGNORE INTO memory_tombstones VALUES (?, ?, ?, ?, ?, ?)",
                                       (target, project_namespace, event_id, actor, reason, timestamp))
                        prior = cursor.execute("SELECT action, payload_json FROM memory_events WHERE event_id = ? AND project_namespace = ?", (target, project_namespace)).fetchone()
                        if prior:
                            prior_payload = json.loads(prior[1])
                            obs = prior_payload.get("observation_id")
                            if prior[0] == "observation_upsert" or obs:
                                obs = obs or target
                                cursor.execute("DELETE FROM observations WHERE observation_id = ?", (obs,))
                                cursor.execute("DELETE FROM observations_fts WHERE observation_id = ?", (obs,))
                                # 同一 observation 可能由多個事件更新；回復其他事件的最新內容，
                                # 避免刪除此 event_id 時連帶刪除另一事件。
                                candidates = cursor.execute("SELECT event_id, project_namespace, action, timestamp, payload_json FROM memory_events WHERE event_id != ? ORDER BY rowid DESC", (target,)).fetchall()
                                for other_id, other_project, other_action, other_time, other_json in candidates:
                                    other = json.loads(other_json)
                                    other_obs = other.get("observation_id") or (other_id if other_action == "observation_upsert" else None)
                                    if other_obs != obs:
                                        continue
                                    proj = other.get("project_id", other_project)
                                    cursor.execute("""INSERT OR REPLACE INTO observations
                                        (observation_id, project_id, session_id, created_at, kind, title, summary, decision, importance, tags_json, evidence_json, supersedes_json, fingerprint, hindsight_status, last_error)
                                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                                        (obs, proj, other.get("session_id", ""), other.get("created_at", other_time), other.get("kind", "note"), other.get("title", ""), other.get("summary", ""), other.get("decision", ""), other.get("importance", 1), other.get("tags_json", "[]"), other.get("evidence_json", "[]"), other.get("supersedes_json", "[]"), other.get("fingerprint", other_id), other.get("hindsight_status", "synced"), other.get("last_error")))
                                    cursor.execute("INSERT INTO observations_fts(observation_id, project_id, title, summary, decision, tags) VALUES (?, ?, ?, ?, ?, ?)",
                                        (obs, proj, other.get("title", ""), other.get("summary", ""), other.get("decision", ""), other.get("tags_json", "")))
                                    break
                            cursor.execute("DELETE FROM memory_events_fts WHERE event_id = ?", (target,))
                            cursor.execute("DELETE FROM memory_events WHERE event_id = ? AND project_namespace = ?", (target, project_namespace))
                        last_line, last_event_id, last_offset = line_idx, event_id, end_offset
                        continue
                    if cursor.execute("SELECT 1 FROM memory_tombstones WHERE target_event_id = ? AND project_namespace = ?", (event_id, project_namespace)).fetchone():
                        last_line, last_event_id, last_offset = line_idx, event_id, end_offset
                        continue
                    # 1. 寫入通用 memory_events (INSERT OR IGNORE 確保冪等性)
                    cursor.execute("""
                    INSERT OR IGNORE INTO memory_events 
                    (event_id, origin_device, project_namespace, action, timestamp, payload_json, signature, replayed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                    """, (event_id, origin_device, project_namespace, action, timestamp, payload_json, signature, now_str))
                    
                    if cursor.rowcount > 0:
                        replayed_count += 1
                        # 新事件同步寫入全文索引（INSERT OR IGNORE 未插入時不重複索引）
                        if isinstance(payload, dict):
                            text = event_search_text(payload)
                            if text:
                                try:
                                    cursor.execute(
                                        "INSERT INTO memory_events_fts(event_id, project_namespace, content, tags) "
                                        "VALUES (?, ?, ?, ?);",
                                        (event_id, project_namespace, text, event_search_tags(payload)),
                                    )
                                except sqlite3.Error:
                                    pass

                    # 2. 若為 observation 事件，同步收斂寫入 observations 表格與 FTS 虛擬表
                    obs_id = payload.get("observation_id")
                    if action == "observation_upsert" or obs_id:
                        obs_id_val = obs_id or event_id
                        proj_val = payload.get("project_id", project_namespace)
                        cursor.execute("""
                        INSERT OR REPLACE INTO observations (
                            observation_id, project_id, session_id, created_at, kind,
                            title, summary, decision, importance, tags_json,
                            evidence_json, supersedes_json, fingerprint, hindsight_status, last_error
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """, (
                            obs_id_val,
                            proj_val,
                            payload.get("session_id", ""),
                            payload.get("created_at", timestamp),
                            payload.get("kind", "note"),
                            payload.get("title", ""),
                            payload.get("summary", ""),
                            payload.get("decision", ""),
                            payload.get("importance", 1),
                            payload.get("tags_json", "[]"),
                            payload.get("evidence_json", "[]"),
                            payload.get("supersedes_json", "[]"),
                            payload.get("fingerprint", event_id),
                            payload.get("hindsight_status", "synced"),
                            payload.get("last_error", None)
                        ))
                        try:
                            # FTS5 虛擬表沒有主鍵，INSERT OR REPLACE 不會取代舊列；
                            # 先刪除同一 observation_id 的舊列，重播時才不會累積重複列（BUG-03）
                            cursor.execute(
                                "DELETE FROM observations_fts WHERE observation_id = ?;",
                                (obs_id_val,),
                            )
                            cursor.execute("""
                            INSERT OR REPLACE INTO observations_fts(observation_id, project_id, title, summary, decision, tags)
                            VALUES (?, ?, ?, ?, ?, ?);
                            """, (
                                obs_id_val,
                                proj_val,
                                payload.get("title", ""),
                                payload.get("summary", ""),
                                payload.get("decision", ""),
                                payload.get("tags_json", "")
                            ))
                        except Exception:
                            pass

                except Exception as e:
                    if action == "memory_forget":
                        raise
                    print(tr(f"⚠️ [ReplayEngine] 寫入事件失敗 {event_id}: {e}", f"⚠️ [ReplayEngine] Failed to write event {event_id}: {e}"))

                last_line = line_idx
                last_event_id = event_id
                last_offset = end_offset
            
            conn.commit()

        # 更新該日誌的水位線：在跨行程鎖內重新讀取最新內容、只更新本檔、且只允許前進（BUG-03）
        self._advance_checkpoint(filename, regress_from=file_checkpoint if reset else None, entry={
            # mesh 協定以行號交換，last_processed_line 必須保留並持續更新（OPT-04）
            "last_processed_line": last_line,
            "last_event_id": last_event_id,
            "last_byte_offset": last_offset,
            "journal_identity": identity,
            "last_replayed_at": now_str
        })

        return replayed_count

    def replay_all_journals(self) -> dict[str, int]:
        """掃描所有日誌檔案並批次重播收斂"""
        results = {}
        for j in self.journal_manager.list_all_journals():
            count = self.replay_journal(j)
            results[j.name] = count
        return results

    def query_project_memories(self, project_namespace: str, limit: int = 50) -> list[dict[str, Any]]:
        """檢索指定專案命名空間下的最新記憶事件"""
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("""
            SELECT event_id, origin_device, project_namespace, action, timestamp, payload_json, signature, replayed_at
            FROM memory_events
            WHERE project_namespace = ?
            ORDER BY timestamp DESC
            LIMIT ?;
            """, (project_namespace, limit))
            rows = cursor.fetchall()
            
            output = []
            for r in rows:
                item = dict(r)
                try:
                    item["payload"] = json.loads(item["payload_json"])
                except Exception:
                    item["payload"] = {}
                del item["payload_json"]
                output.append(item)
            return output
