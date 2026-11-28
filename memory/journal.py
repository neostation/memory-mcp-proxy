#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""
memory/journal.py - 裝置隔離的 Append-Only 增量記憶日誌管理器
實現 Event Sourcing 事件溯源：每台裝置只寫自己的專屬日誌，保證跨設備同步零衝突 (Zero Conflict)。
支援 PEP 723 規格與 uv run 極速跨平台執行。
"""

from __future__ import annotations

import os
import sys
import json
import time
import uuid
import hmac
import hashlib
import platform
import shutil
from pathlib import Path
from typing import Any, Mapping, Optional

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
            print(f"⚠️ [JournalManager] 導出 observations 至日誌失敗: {e}")

        return exported
