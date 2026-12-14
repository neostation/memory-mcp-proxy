#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""
memory/journal.py - 裝置隔離的 Append-Only 增量記憶日誌管理器
English: per-device append-only memory journal (event sourcing).
實現 Event Sourcing 事件溯源：每台裝置只寫自己的專屬日誌，保證跨設備同步零衝突 (Zero Conflict)。
支援 PEP 723 規格與 uv run 極速跨平台執行。
"""

from __future__ import annotations

try:
    from memory.i18n import tr
except Exception:  # noqa: BLE001  語言模組缺席時維持中文
    def tr(zh: str, en: str) -> str:  # type: ignore[misc]
        return zh

import errno
import os
import sys
import json
import time
import uuid
import hmac
import hashlib
import platform
import shutil
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Mapping, Optional

try:  # 跨行程檔案鎖：Unix 用 fcntl，Windows 用 msvcrt（皆為標準函式庫）
    import fcntl
    msvcrt = None
except ImportError:  # pragma: no cover - Windows 專用
    fcntl = None
    try:
        import msvcrt
    except ImportError:
        msvcrt = None


_WINDOWS_LOCK_TIMEOUT = 10.0  # 與 LK_LOCK 的 10 次×1 秒相同的總逾時
# msvcrt.locking(LK_NBLCK) 遇到他人持鎖時拋出的錯誤碼
_LOCK_CONTENTION_ERRNOS = frozenset(
    code for code in (getattr(errno, name, None) for name in ("EACCES", "EDEADLOCK", "EDEADLK"))
    if code is not None
)


def _msvcrt_lock_with_backoff(fd: int, *, timeout: float = _WINDOWS_LOCK_TIMEOUT,
                              _locking=None, _sleep=time.sleep, _monotonic=time.monotonic) -> None:
    """BUG-15：以非阻塞嘗試＋指數退避（5→50 ms）取得 Windows 位元組鎖，逾時拋出原本的 OSError。
    _locking／_sleep／_monotonic 供測試注入（非 Windows 平台也能驗證退避邏輯）。"""
    locking = _locking or msvcrt.locking
    nb_flag = getattr(msvcrt, "LK_NBLCK", 2) if msvcrt is not None else 2
    deadline = _monotonic() + timeout
    delay = 0.005
    while True:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            locking(fd, nb_flag, 1)
            return
        except OSError as exc:
            # 只有鎖競爭（EACCES／EDEADLOCK）才重試；無效描述符、I/O 錯誤等立即拋出
            if exc.errno not in _LOCK_CONTENTION_ERRNOS or _monotonic() >= deadline:
                raise
            _sleep(delay)
            delay = min(delay * 2, 0.05)


@contextmanager
def journal_append_lock(journal_path: Path) -> Iterator[None]:
    """序列化同一個 journal 的追加寫入（BUG-05）。

    - Windows 的 C 執行階段以「先移到檔尾再寫入」模擬 append，非原子；
      多個寫入者同時追加會互相覆蓋而遺失整行（實測 4 執行緒 × 50 次只剩 184 行）。
    - 「先讀已有 event_id 再追加」的去重流程，兩個寫入者同時執行會重複寫入（任何平台）。
    鎖檔為同目錄的 `.<journal 檔名>.lock`，以「.」開頭，mesh 同步與 list_all_journals 都會略過。
    Unix 用 fcntl.flock；Windows 用 msvcrt.locking（約 10 秒取不到鎖即拋出 OSError）。
    BUG-15：Windows 的 LK_LOCK 取不到鎖時固定睡 1 秒才重試，多個等待者時延遲累積到數秒
    （並行掃描因此超過 5 秒期限而 manifest_unstable）；改用 LK_NBLCK 非阻塞嘗試＋短退避（5→50 ms），
    總逾時維持 10 秒。
    """
    journal_path = Path(journal_path)
    journal_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = journal_path.with_name(f".{journal_path.name}.lock")
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o666)
    locked = False
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        elif msvcrt is not None:  # pragma: no cover - Windows 專用
            _msvcrt_lock_with_backoff(fd)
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


class JournalManager:
    def __init__(self, memory_root: Optional[Path] = None, device_id: Optional[str] = None):
        if memory_root is None:
            self.memory_root = Path.home() / ".agents" / "memory"
        else:
            self.memory_root = Path(memory_root).resolve()

        self.journals_dir = self.memory_root / "journals"
        self.archive_dir = self.memory_root / "archive"
        self.journals_dir.mkdir(parents=True, exist_ok=True)
        self.archive_dir.mkdir(parents=True, exist_ok=True)

        if device_id is None:
            self.device_id = self._detect_device_id()
        else:
            self.device_id = device_id

    def _detect_device_id(self) -> str:
        """偵測或生成唯一的本機設備指紋"""
        pub_key_path = Path.home() / ".agents" / "security" / "identity.pub"
        if pub_key_path.exists():
            try:
                content = pub_key_path.read_text(encoding="utf-8").strip()
                return hashlib.sha256(content.encode()).hexdigest()[:8]
            except Exception:
                pass
        
        # 降級使用主機名與系統特徵
        host = platform.node() or "unknown_host"
        clean_host = "".join(c for c in host if c.isalnum() or c in "-_")
        h = hashlib.sha256(host.encode()).hexdigest()[:4]
        return f"{clean_host}_{h}"

    def get_current_journal_path(self, year_month: Optional[str] = None) -> Path:
        """取得當前設備在指定年月份的專屬日誌路徑"""
        if year_month is None:
            year_month = time.strftime("%Y_%m")
        return self.journals_dir / f"dev_{self.device_id}_{year_month}.jsonl"

    def append_event(
        self,
        project_namespace: str,
        action: str,
        payload: Mapping[str, Any],
        secret_key: Optional[bytes] = None
    ) -> dict[str, Any]:
        """追加單筆原子事件至本地專屬日誌中 (Append-Only)"""
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        event_id = f"evt_{int(time.time()*1000)}_{uuid.uuid4().hex[:6]}"
        
        event: dict[str, Any] = {
            "event_id": event_id,
            "origin_device": self.device_id,
            "project_namespace": project_namespace,
            "timestamp": now,
            "action": action,
            "payload": dict(payload)
        }

        # 簽名校驗防篡改
        serialized_payload = json.dumps(event["payload"], sort_keys=True, ensure_ascii=False)
        sign_target = f"{event_id}:{event['origin_device']}:{event['project_namespace']}:{event['timestamp']}:{serialized_payload}".encode("utf-8")
        
        if secret_key:
            event["signature"] = hmac.new(secret_key, sign_target, hashlib.sha256).hexdigest()
        else:
            event["signature"] = hashlib.sha256(sign_target).hexdigest()

        journal_file = self.get_current_journal_path()
        line = json.dumps(event, ensure_ascii=False) + "\n"
        
        with journal_append_lock(journal_file):
            with open(journal_file, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()

        return event

    def read_events(
        self,
        journal_path: Path,
        start_line: int = 0,
        limit: Optional[int] = None
    ) -> list[tuple[int, dict[str, Any]]]:
        """從指定行號讀取日誌事件，返回 [(line_num, event_dict), ...]"""
        if not journal_path.exists():
            return []

        results = []
        with open(journal_path, "r", encoding="utf-8") as f:
            for current_line, raw_line in enumerate(f):
                if current_line < start_line:
                    continue
                if limit is not None and len(results) >= limit:
                    break
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    data = json.loads(raw_line)
                    results.append((current_line, data))
                except Exception:
                    pass
        return results

    # OPT-04：驗證 offset 時往回讀取的上限（單行事件超過此長度時退回以行號重讀）
    OFFSET_VERIFY_WINDOW = 65536

    @staticmethod
    def _parse_line(raw: bytes) -> Optional[dict[str, Any]]:
        line = raw.strip()
        if not line:
            return None
        try:
            data = json.loads(line.decode("utf-8"))
        except Exception:
            return None
        return data if isinstance(data, dict) else None

    def read_events_with_offsets(
        self, journal_path: Path, start_line: int = 0
    ) -> list[tuple[int, dict[str, Any], int]]:
        """以行號讀取（OPT-04 的退回路徑），回傳 [(行號, 事件, 該行結尾的 byte offset), ...]。

        以二進位讀取並以 b"\n" 切行；JSON 會跳脫 \r，故行號與 read_events 的文字模式逐行讀取一致（含 CRLF）。
        只消費以換行結尾的完整行；寫到一半的最後一行留待下次。
        """
        if not journal_path.exists():
            return []
        results: list[tuple[int, dict[str, Any], int]] = []
        pos = 0
        with open(journal_path, "rb") as f:
            for idx, raw in enumerate(f):
                pos += len(raw)
                if not raw.endswith(b"\n"):
                    break
                if idx < start_line:
                    continue
                data = self._parse_line(raw)
                if data is not None:
                    results.append((idx, data, pos))
        return results

    def count_complete_lines(self, journal_path: Path) -> int:
        """以換行結尾的完整行數（OPT-04：判斷檔案是否被截短）。"""
        if not journal_path.exists():
            return 0
        count = 0
        with open(journal_path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                count += chunk.count(b"\n")
        return count

    def read_events_from_offset(
        self,
        journal_path: Path,
        start_line: int,
        byte_offset: int,
        expected_event_id: Optional[str],
    ) -> Optional[list[tuple[int, dict[str, Any], int]]]:
        """從 byte offset 增量讀取（OPT-04）；offset 不可信時回傳 None，呼叫端應退回以行號重讀。

        可信條件：offset 不超過檔案大小；offset 前一個字元為換行；
        且 offset 前那一行的 event_id 等於 checkpoint 記錄的 last_event_id
        （檔案被截短、替換或壓實時，即使該位置剛好是換行也會被發現）。
        """
        if not journal_path.exists() or not isinstance(byte_offset, int) or byte_offset < 0:
            return None
        with open(journal_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            if byte_offset > size:
                return None
            if byte_offset == 0:
                if start_line != 0:
                    return None
            else:
                # 由 offset 往回以 4 KB 為單位讀到前一行開頭為止（上限 OFFSET_VERIFY_WINDOW）
                f.seek(byte_offset - 1)
                if f.read(1) != b"\n":
                    return None
                body = b""
                start = byte_offset - 1
                found = False
                while start > 0 and len(body) < self.OFFSET_VERIFY_WINDOW:
                    step = min(4096, start)
                    f.seek(start - step)
                    body = f.read(step) + body
                    start -= step
                    if b"\n" in body[:step]:
                        found = True
                        break
                if not found and start > 0:
                    return None  # 前一行超過驗證視窗，無法確認
                cut = body.rfind(b"\n")
                prev = self._parse_line(body[cut + 1:])
                if expected_event_id is not None:
                    if prev is None or str(prev.get("event_id") or "") != str(expected_event_id):
                        return None
            f.seek(byte_offset)
            results: list[tuple[int, dict[str, Any], int]] = []
            pos = byte_offset
            idx = start_line
            for raw in f:
                pos += len(raw)
                if not raw.endswith(b"\n"):
                    break
                data = self._parse_line(raw)
                if data is not None:
                    results.append((idx, data, pos))
                idx += 1
        return results

    def list_all_journals(self) -> list[Path]:
        """列出 journals 目錄下所有的 .jsonl 檔案 (包含其他設備的)"""
        if not self.journals_dir.exists():
            return []
        files = [p for p in self.journals_dir.iterdir() if p.is_file() and p.name.endswith(".jsonl")]
        files.sort(key=lambda p: p.name)
        return files

    def compact_old_journals(self, keep_current_month: bool = True) -> list[Path]:
        """月度壓實機制：將舊月份的日誌移入 archive 目錄"""
        current_ym = time.strftime("%Y_%m")
        archived = []
        for p in self.list_all_journals():
            # 若為本月檔案且設定保留，則不歸檔
            if keep_current_month and current_ym in p.name:
                continue
            dest = self.archive_dir / p.name
            shutil.move(str(p), str(dest))
            archived.append(dest)
        return archived

    def export_observations_to_journal(self, db_path: Optional[Path] = None) -> int:
        """從本機 SQLite memory.db 中導出既有 observations 至 observations_master.jsonl (確保全域 P2P 可完整同步)"""
        db = db_path or (self.memory_root / "memory.db")
        if not db.exists():
            return 0

        target_file = self.journals_dir / "observations_master.jsonl"
        # 「讀已有 ID → 比對 → 追加」須在同一把鎖內，否則並行匯出會重複寫入（BUG-05）
        with journal_append_lock(target_file):
            return self._export_observations_locked(db, target_file)

    def _export_observations_locked(self, db: Path, target_file: Path) -> int:
        """export_observations_to_journal 的本體；呼叫端須持有 target_file 的 journal_append_lock。"""
        existing_ids = set()
        if target_file.exists():
            try:
                with open(target_file, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            data = json.loads(line)
                            p = data.get("payload", {})
                            if p.get("observation_id"):
                                existing_ids.add(p["observation_id"])
            except Exception:
                pass

        exported = 0
        try:
            import sqlite3
            from contextlib import closing
            # closing 確保連線關閉；sqlite3 的 with 只負責 commit，不會關閉連線
            with closing(sqlite3.connect(db, timeout=5.0)) as conn, conn:
                cursor = conn.cursor()
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='observations';")
                if not cursor.fetchone():
                    return 0

                cursor.execute("""
                SELECT observation_id, project_id, session_id, created_at, kind,
                       title, summary, decision, importance, tags_json,
                       evidence_json, supersedes_json, fingerprint, hindsight_status, last_error
                FROM observations;
                """)
                rows = cursor.fetchall()
                lines_to_write = []
                for row in rows:
                    obs_id = row[0]
                    if obs_id in existing_ids:
                        continue
                    event = {
                        "event_id": f"obs_{obs_id}",
                        "origin_device": self.device_id,
                        "project_namespace": row[1],
                        "timestamp": row[3],
                        "action": "observation_upsert",
                        "payload": {
                            "observation_id": obs_id,
                            "project_id": row[1],
                            "session_id": row[2],
                            "created_at": row[3],
                            "kind": row[4],
                            "title": row[5],
                            "summary": row[6],
                            "decision": row[7],
                            "importance": row[8],
                            "tags_json": row[9],
                            "evidence_json": row[10],
                            "supersedes_json": row[11],
                            "fingerprint": row[12],
                            "hindsight_status": row[13],
                            "last_error": row[14]
                        },
                        "signature": hashlib.sha256(f"obs_{obs_id}:{row[1]}:{row[3]}".encode()).hexdigest()
                    }
                    lines_to_write.append(json.dumps(event, ensure_ascii=False) + "\n")
                    exported += 1

                if lines_to_write:
                    with open(target_file, "a", encoding="utf-8") as f:
                        f.writelines(lines_to_write)
                        f.flush()
        except Exception as e:
            print(tr(f"⚠️ [JournalManager] 導出 observations 至日誌失敗: {e}", f"⚠️ [JournalManager] Failed to export observations to the journal: {e}"))

        return exported
