"""FEAT-170：日誌壓縮（journal compaction）。

從本機 journals 與 memory.db 邏輯移除符合固定規則的事件，並把被移除事件的 ID 雜湊
寫入串連校驗的壓縮紀錄（compaction_ledger.jsonl）；mesh 同步時送出端與接收端都依此攔截，避免被其他設備回填。

鎖層級規則（FIX-170J，全專案唯一順序，只准由左往右取得，絕不可反向）：
  C（全局壓縮鎖 .compaction.lock）
    → J（各 journal 的 append 鎖 .<journal>.lock）
      → D（SQLite DB 寫入交易 BEGIN IMMEDIATE）
        → A（錨點葉鎖 .compaction_anchor.lock，持有時不得再取任何鎖）
- 讀取端（CompactedSet.load）不取 C，只取葉鎖 A；同步接收（持 J）與重播（開 D）呼叫 load 均符合層級。
- 寫入端（apply / restore.py / repair_compacted_set）全程持 C，依序執行 J → D → A，彼此互斥且不死結。

- 第一版只支援一條固定規則：`action == "turn_checkpoint"`（維護者決定，issue #1）。
- 預設只乾跑；實際套用必須由呼叫端明確要求（每台設備各自確認）。
- 壓縮紀錄（compaction_ledger.jsonl）為唯一事實來源：只追加、不含原文、每行含遞增 seq、前一行 prev 與 sha256 digest。
- 已壓縮集合檔（compacted_event_hashes.json）為重播結果的快取與錨點（記錄 ledger_seq 與 ledger_head），用來偵測紀錄尾截斷或單獨遺失。
- 集合預設上限 100,000 筆。
- 注意：已從資料庫邏輯刪除；不保證 SSD、檔案系統快照或其他副本的物理抹除。
  含原文的備份目錄可在驗證後刪除；compaction_ledger.jsonl 與 compacted_event_hashes.json 不含原文，切勿刪除。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Optional

from memory.journal import journal_append_lock

# 第一版唯一允許的規則
RULE_TURN_CHECKPOINT = "turn_checkpoint"
SUPPORTED_RULES = (RULE_TURN_CHECKPOINT,)

COMPACTED_SET_NAME = "compacted_event_hashes.json"
COMPACTION_LEDGER_NAME = "compaction_ledger.jsonl"
BACKUP_DIR_NAME = "compaction_backups"
MAX_COMPACTED_HASHES = 100_000
LEDGER_GENESIS_PREV = "0" * 64
CACHE_FORMAT_VERSION = 2

BACKUP_NOTICE = (
    "已從資料庫邏輯刪除；不保證 SSD、快照或其他副本的物理抹除。"
    "含原文的備份目錄可在驗證後刪除；compaction_ledger.jsonl 與 compacted_event_hashes.json 不含原文，切勿刪除"
)
WAL_BUSY_WARNING = "WAL checkpoint 忙碌（尚有其他連線開啟），部分舊頁可能暫留於 WAL 檔，請稍後關閉連線再整理"
COMPACTION_RECOVERY_HINT = (
    "請執行 scripts/journal_compact.py --repair-set --confirm repair-set 以從壓縮紀錄（compaction_ledger.jsonl）重建已壓縮集合"
)

_LOCK_TLS = threading.local()


class CompactedSetError(RuntimeError):
    """已壓縮集合或壓縮紀錄無法讀取、stat 失敗、遺失、尾截斷或格式／串連校驗異常時拋出（嚴格失敗即封閉）。"""


@dataclass(frozen=True)
class LedgerReplayResult:
    hashes: frozenset[str]
    entry_count: int
    head_seq: int
    head_digest: str
    seq_to_digest: Mapping[int, str]
    has_partial_tail: bool = False


def _is_valid_sha256_hex(val: Any) -> bool:
    if not isinstance(val, str) or len(val) != 64:
        return False
    try:
        int(val, 16)
    except ValueError:
        return False
    return True


@contextmanager
def compaction_lock(memory_root: Path) -> Iterator[None]:
    """全局壓縮鎖 C（memory_root/.compaction.lock），沿用 journal_append_lock 並支援同執行緒重入。"""
    root = Path(memory_root).resolve()
    key = ("C", str(root))
    held: dict[tuple[str, str], int] = getattr(_LOCK_TLS, "held", None)
    if held is None:
        held = {}
        _LOCK_TLS.held = held
    if held.get(key, 0) > 0:
        held[key] += 1
        try:
            yield
        finally:
            held[key] -= 1
        return
    with journal_append_lock(root / "compaction"):
        held[key] = 1
        try:
            yield
        finally:
            held.pop(key, None)


@contextmanager
def anchor_lock(memory_root: Path) -> Iterator[None]:
    """錨點葉鎖 A（memory_root/.compaction_anchor.lock）；持有時不得再取 C、J 或 D。"""
    root = Path(memory_root).resolve()
    key = ("A", str(root))
    held: dict[tuple[str, str], int] = getattr(_LOCK_TLS, "held", None)
    if held is None:
        held = {}
        _LOCK_TLS.held = held
    if held.get(key, 0) > 0:
        held[key] += 1
        try:
            yield
        finally:
            held[key] -= 1
        return
    with journal_append_lock(root / "compaction_anchor"):
        held[key] = 1
        try:
            yield
        finally:
            held.pop(key, None)


def event_id_hash(event_id: str) -> str:
    """事件 ID 的雜湊（集合與同步欄位都只用這個值）。"""
    return hashlib.sha256(str(event_id).encode("utf-8", errors="surrogatepass")).hexdigest()


def _ledger_entry_digest(body: Mapping[str, Any]) -> str:
    """計算壓縮紀錄單行（不含 digest 欄位，含 seq 與 prev）的 sha256 校驗碼。"""
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _read_ledger_bytes_snapshot(ledger_path: Path) -> Optional[tuple[tuple[int, int], bytes]]:
    """開啟紀錄檔，以同一個 fd 執行 fstat(inode, size) 並一次讀入全部位元組。"""
    try:
        fd = os.open(ledger_path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise CompactedSetError(f"無法開啟壓縮紀錄: {ledger_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        return (st.st_ino, len(raw_bytes)), raw_bytes
    except OSError as exc:
        raise CompactedSetError(f"無法讀取壓縮紀錄: {ledger_path}: {exc}") from exc
    finally:
        os.close(fd)


def _parse_ledger_bytes(
    raw_bytes: bytes,
    ledger_path: Path,
    *,
    allow_partial_tail: bool = False,
) -> LedgerReplayResult:
    """嚴格重播壓縮紀錄位元組（驗證 seq 連續、prev 串連與每行 digest）。

    allow_partial_tail=True 時（供無 C 鎖讀取端使用）：只重播到最後一個換行符為止的完整行，
    略過正在寫入中的無換行半行；但 0 位元組空檔仍視為錯誤。
    """
    if not raw_bytes:
        raise CompactedSetError(f"壓縮紀錄為空（{ledger_path}），無法證明重建集合完整，拒絕操作")

    has_partial_tail = False
    if allow_partial_tail:
        last_nl = raw_bytes.rfind(b"\n")
        if last_nl == -1:
            # 第一行正寫到一半（尚無換行）：尚無任何完整行
            return LedgerReplayResult(
                hashes=frozenset(),
                entry_count=0,
                head_seq=0,
                head_digest=LEDGER_GENESIS_PREV,
                seq_to_digest={},
                has_partial_tail=True,
            )
        if last_nl + 1 < len(raw_bytes):
            has_partial_tail = True
        raw_bytes = raw_bytes[: last_nl + 1]

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CompactedSetError(f"壓縮紀錄編碼錯誤，無法證明完整: {ledger_path}: {exc}") from exc

    lines = raw_text.splitlines()
    if not lines:
        raise CompactedSetError(f"壓縮紀錄為空（{ledger_path}），無法證明重建集合完整，拒絕操作")

    state: set[str] = set()
    seq_to_digest: dict[int, str] = {}
    expected_seq = 1
    expected_prev = LEDGER_GENESIS_PREV
    last_digest = LEDGER_GENESIS_PREV

    for idx, raw_line in enumerate(lines, 1):
        if not raw_line.strip():
            raise CompactedSetError(f"壓縮紀錄第 {idx} 行為空白，無法證明完整: {ledger_path}")
        try:
            obj = json.loads(raw_line)
        except Exception as exc:
            raise CompactedSetError(
                f"壓縮紀錄第 {idx} 行 JSON 解析失敗，無法證明完整: {ledger_path}: {exc}"
            ) from exc
        if not isinstance(obj, dict):
            raise CompactedSetError(f"壓縮紀錄第 {idx} 行格式錯誤，無法證明完整: {ledger_path}")

        seq = obj.get("seq")
        prev = obj.get("prev")
        op = obj.get("op")
        entry_id = obj.get("id")
        created_at = obj.get("created_at")
        rule = obj.get("rule")
        hashes = obj.get("hashes")
        digest = obj.get("digest")

        if not isinstance(seq, int) or isinstance(seq, bool) or seq != expected_seq:
            raise CompactedSetError(
                f"壓縮紀錄第 {idx} 行 seq 不連續（預期 {expected_seq}，實際 {seq!r}），無法證明完整: {ledger_path}"
            )
        if not _is_valid_sha256_hex(prev) or prev != expected_prev:
            raise CompactedSetError(
                f"壓縮紀錄第 {idx} 行 prev 串連不符，無法證明完整: {ledger_path}"
            )
        if (
            op not in ("compact", "restore")
            or not isinstance(entry_id, str)
            or not entry_id
            or not isinstance(created_at, str)
            or not created_at
            or not isinstance(rule, str)
            or not rule
            or not isinstance(hashes, list)
            or not _is_valid_sha256_hex(digest)
        ):
            raise CompactedSetError(f"壓縮紀錄第 {idx} 行欄位不合法，無法證明完整: {ledger_path}")

        for h in hashes:
            if not _is_valid_sha256_hex(h):
                raise CompactedSetError(f"壓縮紀錄第 {idx} 行含無效雜湊，無法證明完整: {ledger_path}")

        body = {k: v for k, v in obj.items() if k != "digest"}
        expected_digest = _ledger_entry_digest(body)
        if digest != expected_digest:
            raise CompactedSetError(
                f"壓縮紀錄第 {idx} 行 digest 不符（疑似遭竄改或損毀），無法證明完整: {ledger_path}"
            )

        if op == "compact":
            state.update(hashes)
        else:
            state.difference_update(hashes)
        seq_to_digest[seq] = digest
        last_digest = digest
        expected_prev = digest
        expected_seq += 1

    if len(state) > MAX_COMPACTED_HASHES:
        raise CompactedSetError(
            f"壓縮紀錄重播結果筆數超過上限（{len(state)} > {MAX_COMPACTED_HASHES}）: {ledger_path}"
        )

    return LedgerReplayResult(
        hashes=frozenset(state),
        entry_count=len(lines),
        head_seq=len(lines),
        head_digest=last_digest,
        seq_to_digest=seq_to_digest,
        has_partial_tail=has_partial_tail,
    )


def _replay_ledger(memory_root: Path, *, allow_partial_tail: bool = False) -> LedgerReplayResult:
    """讀取並嚴格重播 compaction_ledger.jsonl。"""
    ledger_path = Path(memory_root) / COMPACTION_LEDGER_NAME
    snap = _read_ledger_bytes_snapshot(ledger_path)
    if snap is None:
        raise CompactedSetError(
            f"找不到壓縮紀錄（{ledger_path}），無法證明重建集合完整，拒絕操作"
        )
    _, raw_bytes = snap
    return _parse_ledger_bytes(raw_bytes, ledger_path, allow_partial_tail=allow_partial_tail)


def _append_ledger_entry(
    memory_root: Path,
    op: str,
    rule: str,
    hashes: Iterable[str],
) -> tuple[dict[str, Any], LedgerReplayResult]:
    """持全局鎖 C 追加一筆串連校驗壓縮紀錄（compact 或 restore）並 fsync，回傳新紀錄與最新重播結果。"""
    if op not in ("compact", "restore"):
        raise ValueError(f"unsupported ledger op: {op}")
    sorted_hashes = sorted({h for h in hashes if _is_valid_sha256_hex(h)})
    ledger_path = Path(memory_root) / COMPACTION_LEDGER_NAME

    with compaction_lock(memory_root):
        if ledger_path.exists():
            prev_replay = _replay_ledger(memory_root, allow_partial_tail=False)
            next_seq = prev_replay.head_seq + 1
            prev_digest = prev_replay.head_digest
            new_state = set(prev_replay.hashes)
            seq_map = dict(prev_replay.seq_to_digest)
        else:
            next_seq = 1
            prev_digest = LEDGER_GENESIS_PREV
            new_state = set()
            seq_map = {}

        if op == "compact":
            new_state.update(sorted_hashes)
            if len(new_state) > MAX_COMPACTED_HASHES:
                raise ValueError(
                    f"已壓縮集合超過上限（{len(new_state)} > {MAX_COMPACTED_HASHES}），拒絕寫入"
                )
        else:
            new_state.difference_update(sorted_hashes)

        body = {
            "seq": next_seq,
            "prev": prev_digest,
            "op": op,
            "id": uuid.uuid4().hex,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "rule": rule,
            "hashes": sorted_hashes,
        }
        entry = dict(body)
        entry["digest"] = _ledger_entry_digest(body)
        line = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"

        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        with open(ledger_path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

        seq_map[next_seq] = entry["digest"]
        replay = LedgerReplayResult(
            hashes=frozenset(new_state),
            entry_count=next_seq,
            head_seq=next_seq,
            head_digest=entry["digest"],
            seq_to_digest=seq_map,
        )
        return entry, replay


def _read_anchor_cache(path: Path) -> dict[str, Any]:
    """讀取並嚴格驗證快取與錨點檔（compacted_event_hashes.json）。"""
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except Exception as exc:
        raise CompactedSetError(f"已壓縮集合快取讀取或解析失敗: {path}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("hashes"), list):
        raise CompactedSetError(f"已壓縮集合快取格式錯誤（缺少 hashes 清單）: {path}")
    hashes = data["hashes"]
    if len(hashes) > MAX_COMPACTED_HASHES:
        raise CompactedSetError(
            f"已壓縮集合快取筆數超過上限（{len(hashes)} > {MAX_COMPACTED_HASHES}）: {path}"
        )
    for item in hashes:
        if not _is_valid_sha256_hex(item):
            raise CompactedSetError(f"已壓縮集合快取包含無效雜湊項目: {path}")

    ledger_seq = data.get("ledger_seq")
    ledger_head = data.get("ledger_head")
    if not isinstance(ledger_seq, int) or isinstance(ledger_seq, bool) or ledger_seq < 0:
        raise CompactedSetError(f"已壓縮集合快取缺少有效 ledger_seq 錨點: {path}")
    if ledger_seq > 0 and not _is_valid_sha256_hex(ledger_head):
        raise CompactedSetError(f"已壓縮集合快取缺少有效 ledger_head 錨點: {path}")
    if ledger_seq == 0 and ledger_head not in ("", LEDGER_GENESIS_PREV, None):
        raise CompactedSetError(f"已壓縮集合快取 ledger_head 異常: {path}")

    return {
        "hashes": frozenset(hashes),
        "ledger_seq": ledger_seq,
        "ledger_head": ledger_head or LEDGER_GENESIS_PREV,
    }


def _write_anchor_cache(path: Path, replay: LedgerReplayResult) -> None:
    """原子寫入快取與錨點檔（compacted_event_hashes.json）。"""
    payload = {
        "version": CACHE_FORMAT_VERSION,
        "ledger_seq": replay.head_seq,
        "ledger_head": replay.head_digest,
        "hashes": sorted(replay.hashes),
    }
    _atomic_write_text(path, json.dumps(payload, ensure_ascii=False))


def _stat_ino_size(path: Path, label: str) -> Optional[tuple[int, int]]:
    """stat 檔案回傳 (st_ino, st_size)；不存在回傳 None，其他 OSError 一律 fail-closed 拋 CompactedSetError。"""
    try:
        st = path.stat()
        return (st.st_ino, st.st_size)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise CompactedSetError(f"無法 stat {label}: {path}: {exc}") from exc


def _line_event(raw: str) -> Optional[dict[str, Any]]:
    s = raw.strip()
    if not s:
        return None
    try:
        obj = json.loads(s)
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def line_event_id(raw: str) -> str:
    ev = _line_event(raw)
    return str(ev.get("event_id") or "") if ev else ""


def _matches(rule: str, event: dict[str, Any]) -> bool:
    if rule == RULE_TURN_CHECKPOINT:
        return event.get("action") == RULE_TURN_CHECKPOINT
    raise ValueError(f"unsupported compaction rule: {rule}")


def _read_bytes_optional(path: Path, label: str) -> Optional[bytes]:
    """一次讀入檔案全部位元組；不存在回傳 None，其他 OSError 一律 fail-closed 拋 CompactedSetError。"""
    try:
        fd = os.open(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise CompactedSetError(f"無法開啟 {label}: {path}: {exc}") from exc
    try:
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise CompactedSetError(f"無法讀取 {label}: {path}: {exc}") from exc
    finally:
        os.close(fd)


class CompactedSet:
    """已壓縮事件 ID 雜湊集合（以 compaction_ledger.jsonl 為唯一事實來源，compacted_event_hashes.json 為快取與錨點）。

    - FIX-170J/K：load() 不取壓縮鎖 C（只取葉鎖 A），遵守 C→J→D→A 鎖層級，避免與同步接收（持 J）或重播（開 D）死結。
    - 每次 load() 讀入紀錄與快取位元組，以內容 sha256 作為記憶體快取鍵（防止同長度原地修改漏檢）。
    - 只重播完整行（以換行結尾）；錨點只准前進（持葉鎖 A），寫入失敗只記警告仍回傳本次重播結果。
    """

    def __init__(self, memory_root: Path):
        self.memory_root = Path(memory_root)
        self.path = self.memory_root / COMPACTED_SET_NAME
        self.ledger_path = self.memory_root / COMPACTION_LEDGER_NAME
        self._cache: frozenset[str] = frozenset()
        self._meta: Optional[tuple[Optional[str], Optional[str]]] = None

    def load(self) -> frozenset[str]:
        # FIX-170K：以同 fd 讀入紀錄與快取位元組並用內容 sha256 決定是否命中記憶體快取（防同長度原地修改）
        snap = _read_ledger_bytes_snapshot(self.ledger_path)
        raw_cache = _read_bytes_optional(self.path, "已壓縮集合快取")
        ledger_sha = hashlib.sha256(snap[1]).hexdigest() if snap is not None else None
        cache_sha = hashlib.sha256(raw_cache).hexdigest() if raw_cache is not None else None

        if (ledger_sha, cache_sha) == self._meta:
            return self._cache

        # 情況 1：紀錄不存在
        if snap is None:
            with anchor_lock(self.memory_root):
                cur_cache_bytes = _read_bytes_optional(self.path, "已壓縮集合快取")
                if cur_cache_bytes is None:
                    self._cache = frozenset()
                    self._meta = (None, None)
                    return self._cache
                anchor = _read_anchor_cache(self.path)
                if anchor["ledger_seq"] > 0 or anchor["hashes"]:
                    raise CompactedSetError(
                        f"壓縮紀錄遺失但快取錨點存在（ledger_seq={anchor['ledger_seq']}），不可視為空集合: {self.ledger_path}"
                    )
                self._cache = frozenset()
                self._meta = (None, hashlib.sha256(cur_cache_bytes).hexdigest())
                return self._cache

        # 情況 2：紀錄存在 → 只重播完整行（略過並發寫入中的無換行半行）
        _, raw_bytes = snap
        replay = _parse_ledger_bytes(raw_bytes, self.ledger_path, allow_partial_tail=True)

        # 持葉鎖 A 驗證錨點並依只前進原則更新快取（絕不再取 C / J / D）
        cache_updated = True
        with anchor_lock(self.memory_root):
            cur_cache_bytes = _read_bytes_optional(self.path, "已壓縮集合快取")
            cache_sha = hashlib.sha256(cur_cache_bytes).hexdigest() if cur_cache_bytes is not None else None
            if cur_cache_bytes is not None:
                anchor = _read_anchor_cache(self.path)
                a_seq = anchor["ledger_seq"]
                a_head = anchor["ledger_head"]
                if a_seq > replay.head_seq:
                    # 可能是並發寫入端剛推進了紀錄與錨點：重讀一次紀錄確認是否真的尾截斷
                    fresh_snap = _read_ledger_bytes_snapshot(self.ledger_path)
                    if fresh_snap is None:
                        raise CompactedSetError(
                            f"壓縮紀錄遺失但快取錨點存在（ledger_seq={a_seq}）: {self.ledger_path}"
                        )
                    _, fresh_bytes = fresh_snap
                    ledger_sha = hashlib.sha256(fresh_bytes).hexdigest()
                    replay = _parse_ledger_bytes(fresh_bytes, self.ledger_path, allow_partial_tail=True)
                    if a_seq > replay.head_seq:
                        raise CompactedSetError(
                            f"偵測到壓縮紀錄尾截斷（錨點 seq={a_seq} > 紀錄最新 seq={replay.head_seq}）: {self.ledger_path}"
                        )
                if a_seq > 0 and replay.seq_to_digest.get(a_seq) != a_head:
                    raise CompactedSetError(
                        f"壓縮紀錄第 {a_seq} 筆 digest 與快取錨點不符（疑似紀錄遭改寫）: {self.ledger_path}"
                    )
                if a_seq == replay.head_seq:
                    if anchor["hashes"] != replay.hashes:
                        raise CompactedSetError(
                            f"已壓縮集合快取內容與壓縮紀錄重播結果不符: {self.path}"
                        )
                elif replay.head_seq > a_seq:
                    # 快取落後於紀錄：只准前進更新快取；寫入失敗只記警告，仍回傳本次重播結果
                    try:
                        _write_anchor_cache(self.path, replay)
                        after_bytes = _read_bytes_optional(self.path, "已壓縮集合快取")
                        cache_sha = hashlib.sha256(after_bytes).hexdigest() if after_bytes is not None else None
                    except Exception as exc:
                        cache_updated = False
                        print(f"⚠️ [compaction] 更新已壓縮集合錨點快取失敗（仍以壓縮紀錄為準）: {exc}")
            elif replay.head_seq > 0:
                # 紀錄存在且至少有 1 筆完整紀錄但快取檔不存在：嘗試補建快取
                try:
                    _write_anchor_cache(self.path, replay)
                    after_bytes = _read_bytes_optional(self.path, "已壓縮集合快取")
                    cache_sha = hashlib.sha256(after_bytes).hexdigest() if after_bytes is not None else None
                except Exception as exc:
                    cache_updated = False
                    print(f"⚠️ [compaction] 補建已壓縮集合錨點快取失敗（仍以壓縮紀錄為準）: {exc}")

        self._cache = replay.hashes
        # 若有未完成半行或快取寫入失敗，不快取內容雜湊以確保下次重讀
        self._meta = (ledger_sha, cache_sha) if (cache_updated and not replay.has_partial_tail) else None
        return self._cache

    def contains_event_id(self, event_id: str) -> bool:
        return bool(event_id) and event_id_hash(event_id) in self.load()

    def add(self, hashes: Iterable[str], *, rule: str = RULE_TURN_CHECKPOINT) -> int:
        with compaction_lock(self.memory_root):
            # 若紀錄或快取損毀／尾截斷／遺失，self.load() 會拋出 CompactedSetError，拒絕覆寫
            current = set(self.load())
            new = {h for h in hashes if _is_valid_sha256_hex(h)} - current
            if not new:
                return 0
            total = len(current) + len(new)
            if total > MAX_COMPACTED_HASHES:
                raise ValueError(
                    f"已壓縮集合超過上限（{total} > {MAX_COMPACTED_HASHES}），拒絕寫入"
                )
            # 先寫紀錄（fsync），再持葉鎖 A 更新快取／錨點檔（C → A）
            _, replay = _append_ledger_entry(self.memory_root, "compact", rule, new)
            with anchor_lock(self.memory_root):
                _write_anchor_cache(self.path, replay)
            self._meta = None
            self.load()
            return len(new)


def compaction_status(memory_root: Path) -> dict[str, Any]:
    """回報已壓縮集合與壓縮紀錄狀態（供 memory_status 呈現可見度與復原提示）。"""
    memory_root = Path(memory_root)
    ledger_path = memory_root / COMPACTION_LEDGER_NAME
    cache_path = memory_root / COMPACTED_SET_NAME

    ledger_entries: Optional[int] = 0
    ledger_valid = True
    ledger_error: Optional[str] = None

    try:
        ledger_meta = _stat_ino_size(ledger_path, "壓縮紀錄")
    except CompactedSetError as exc:
        ledger_meta = None
        ledger_entries = None
        ledger_valid = False
        ledger_error = str(exc)

    if ledger_meta is not None:
        try:
            replay = _replay_ledger(memory_root, allow_partial_tail=True)
            ledger_entries = replay.entry_count
        except CompactedSetError as exc:
            ledger_entries = None
            ledger_valid = False
            ledger_error = str(exc)
    elif ledger_valid:
        try:
            cache_meta = _stat_ino_size(cache_path, "已壓縮集合快取")
            if cache_meta is not None:
                anchor = _read_anchor_cache(cache_path)
                if anchor["ledger_seq"] > 0 or anchor["hashes"]:
                    ledger_entries = None
                    ledger_valid = False
                    ledger_error = (
                        f"壓縮紀錄遺失但快取錨點存在（ledger_seq={anchor['ledger_seq']}）: {ledger_path}"
                    )
        except CompactedSetError as exc:
            ledger_entries = None
            ledger_valid = False
            ledger_error = str(exc)

    try:
        hashes = CompactedSet(memory_root).load()
        count: Optional[int] = len(hashes)
        set_error: Optional[str] = None
    except CompactedSetError as exc:
        count = None
        set_error = str(exc)

    err = set_error or ledger_error
    return {
        "count": count,
        "limit": MAX_COMPACTED_HASHES,
        "error": err,
        "recovery_hint": COMPACTION_RECOVERY_HINT if err else None,
        "ledger_entries": ledger_entries,
        "ledger_valid": ledger_valid,
        "ledger_error": ledger_error,
    }


def repair_compacted_set(
    memory_root: Path,
    rule: str = RULE_TURN_CHECKPOINT,
    *,
    confirm: bool = False,
) -> dict[str, Any]:
    """FIX-170F/J：全程持 C，只依 compaction_ledger.jsonl 嚴格重播重建快取與錨點檔（C → A）。"""
    if not confirm:
        raise PermissionError("repair-set requires explicit confirmation")
    if rule not in SUPPORTED_RULES:
        raise ValueError(f"unsupported compaction rule: {rule}")
    memory_root = Path(memory_root)
    with compaction_lock(memory_root):
        replay = _replay_ledger(memory_root, allow_partial_tail=False)
        if len(replay.hashes) > MAX_COMPACTED_HASHES:
            raise ValueError(
                f"重建後的已壓縮集合超過上限（{len(replay.hashes)} > {MAX_COMPACTED_HASHES}）"
            )

        cset_path = memory_root / COMPACTED_SET_NAME
        with anchor_lock(memory_root):
            if cset_path.exists():
                try:
                    anchor = _read_anchor_cache(cset_path)
                except CompactedSetError:
                    anchor = None
                if anchor is not None:
                    a_seq = anchor["ledger_seq"]
                    a_head = anchor["ledger_head"]
                    if a_seq > replay.head_seq:
                        raise CompactedSetError(
                            f"偵測到壓縮紀錄尾截斷（錨點 seq={a_seq} > 紀錄最新 seq={replay.head_seq}），無法證明完整，拒絕修復"
                        )
                    if a_seq > 0 and replay.seq_to_digest.get(a_seq) != a_head:
                        raise CompactedSetError(
                            f"壓縮紀錄第 {a_seq} 筆 digest 與現有錨點不符，無法證明完整，拒絕修復"
                        )

            preserved_path: Optional[str] = None
            if cset_path.exists():
                stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
                backup_name = cset_path.with_name(f"{COMPACTED_SET_NAME}.corrupt-{stamp}")
                idx = 1
                while backup_name.exists():
                    idx += 1
                    backup_name = cset_path.with_name(f"{COMPACTED_SET_NAME}.corrupt-{stamp}-{idx}")
                shutil.copy2(cset_path, backup_name)
                preserved_path = str(backup_name)

            _write_anchor_cache(cset_path, replay)
        return {
            "repaired": True,
            "rule": rule,
            "count": len(replay.hashes),
            "ledger_entries": replay.entry_count,
            "ledger_seq": replay.head_seq,
            "ledger_head": replay.head_digest,
            "preserved_corrupt_path": preserved_path,
        }


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _journal_files(journals_dir: Path) -> list[Path]:
    if not journals_dir.is_dir():
        return []
    return sorted(p for p in journals_dir.iterdir()
                  if p.is_file() and p.suffix == ".jsonl" and not p.name.startswith("."))


def plan(memory_root: Path, rule: str = RULE_TURN_CHECKPOINT) -> dict[str, Any]:
    """乾跑：列出各 journal 將移除的筆數與位元組數，不寫入任何資料。"""
    if rule not in SUPPORTED_RULES:
        raise ValueError(f"unsupported compaction rule: {rule}")
    journals_dir = Path(memory_root) / "journals"
    per_journal: dict[str, dict[str, Any]] = {}
    total_events = total_bytes = 0
    for p in _journal_files(journals_dir):
        ids: list[str] = []
        size = 0
        with open(p, "r", encoding="utf-8", errors="surrogateescape") as f:
            for raw in f:
                ev = _line_event(raw)
                if ev and ev.get("event_id") and _matches(rule, ev):
                    ids.append(str(ev["event_id"]))
                    size += len(raw.encode("utf-8", errors="surrogateescape"))
        if ids:
            per_journal[p.name] = {"events": len(ids), "bytes": size, "event_ids": ids}
            total_events += len(ids)
            total_bytes += size
    return {"rule": rule, "dry_run": True, "total_events": total_events,
            "total_bytes": total_bytes, "journals": per_journal}


_RESTORE_SCRIPT = '''"""FEAT-170 壓縮合併還原腳本（自動產生）。

用法：先停止 memory-mcp-proxy 服務，再執行 `python3 restore.py --apply`；不加 --apply 只列出將還原的項目。
合併還原行為（冪等、全程持全局壓縮鎖 C，遵守 C→J→D→A 鎖層級）：
- 第一步：驗證並重播 compaction_ledger.jsonl；追加串連校驗 restore 紀錄（fsync）。
  若快取檔或紀錄損毀，立即中止並提示改用 `scripts/journal_compact.py --repair-set --confirm repair-set`。
- 第二步：將備份中現有 journal 缺少的事件依 event_id 補回（保留壓縮後新增的所有新事件）。
- 第三步：從備份 memory.db 以 INSERT OR IGNORE 補回被還原事件的 memory_events 與 memory_events_fts（不動現有其他資料；支援 DB-only 備份）。
- 第四步：從 checkpoints.json 移除涉及還原的 journal 水位項目，最後持葉鎖 A 原子更新快取錨點檔 compacted_event_hashes.json。
"""
import hashlib, json, os, sqlite3, sys, tempfile, time, uuid
from contextlib import closing, contextmanager
from pathlib import Path

try:
    import fcntl
    msvcrt = None
except ImportError:
    fcntl = None
    try:
        import msvcrt
    except ImportError:
        msvcrt = None

HERE = Path(__file__).resolve().parent
MEMORY_ROOT = Path({memory_root!r})
COMPACTED_NAME = {compacted_name!r}
LEDGER_NAME = {ledger_name!r}
GENESIS_PREV = "0" * 64
CACHE_VERSION = 2
RULE = {rule!r}
apply = "--apply" in sys.argv


@contextmanager
def _file_lock(lock_path: Path):
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o666)
    locked = False
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        elif msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        locked = True
        yield
    finally:
        if locked:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                elif msvcrt is not None:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
        os.close(fd)


def _is_hex64(val) -> bool:
    if not isinstance(val, str) or len(val) != 64:
        return False
    try:
        int(val, 16)
    except ValueError:
        return False
    return True


def _event_id(raw: str) -> str:
    s = raw.strip()
    if not s:
        return ""
    try:
        obj = json.loads(s)
    except Exception:
        return ""
    return str(obj.get("event_id") or "") if isinstance(obj, dict) else ""


def _eid_hash(eid: str) -> str:
    return hashlib.sha256(str(eid).encode("utf-8", errors="surrogatepass")).hexdigest()


def _entry_digest(body: dict) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _replay_ledger_local(ledger_path: Path):
    lines = ledger_path.read_text(encoding="utf-8").splitlines()
    if not lines:
        raise ValueError("ledger is empty")
    state = set()
    seq_map = {{}}
    exp_seq = 1
    exp_prev = GENESIS_PREV
    last_digest = GENESIS_PREV
    for idx, raw in enumerate(lines, 1):
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise ValueError(f"line {{idx}} not dict")
        seq = obj.get("seq")
        prev = obj.get("prev")
        op = obj.get("op")
        hashes = obj.get("hashes")
        digest = obj.get("digest")
        if seq != exp_seq or prev != exp_prev or op not in ("compact", "restore") or not isinstance(hashes, list) or not _is_hex64(digest):
            raise ValueError(f"line {{idx}} invalid header/chain")
        body = {{k: v for k, v in obj.items() if k != "digest"}}
        if _entry_digest(body) != digest:
            raise ValueError(f"line {{idx}} digest mismatch")
        if op == "compact":
            state.update(hashes)
        else:
            state.difference_update(hashes)
        seq_map[seq] = digest
        last_digest = digest
        exp_prev = digest
        exp_seq += 1
    return state, len(lines), last_digest, seq_map


def _append_restore_ledger(ledger_path: Path, next_seq: int, prev_digest: str, hashes):
    sorted_hashes = sorted(set(hashes))
    body = {{
        "seq": next_seq,
        "prev": prev_digest,
        "op": "restore",
        "id": uuid.uuid4().hex,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "rule": RULE,
        "hashes": sorted_hashes,
    }}
    entry = dict(body)
    entry["digest"] = _entry_digest(body)
    line = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\\n"
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with open(ledger_path, "a", encoding="utf-8", newline="\\n") as f:
        f.write(line)
        f.flush()
        os.fsync(f.fileno())
    return entry["digest"]


def _atomic_write_json(path: Path, obj: dict):
    fd, tmp = tempfile.mkstemp(prefix=f".{{path.name}}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\\n") as f:
            f.write(json.dumps(obj, ensure_ascii=False))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _search_text(payload: dict) -> str:
    return str(
        payload.get("content")
        or payload.get("summary")
        or payload.get("title")
        or payload.get("decision")
        or ""
    )


def _search_tags(payload: dict) -> str:
    tags = payload.get("tags")
    if isinstance(tags, list):
        return " ".join(str(t) for t in tags)
    return str(tags or "")


def _run_restore():
    backup_journals = sorted((HERE / "journals").glob("*.jsonl")) if (HERE / "journals").is_dir() else []
    restore_event_ids = set()
    backup_hashes = set()
    per_file_plan = []

    for src in backup_journals:
        dst = MEMORY_ROOT / "journals" / src.name
        existing_ids = set()
        if dst.exists():
            with open(dst, "r", encoding="utf-8", errors="surrogateescape") as f:
                for raw in f:
                    eid = _event_id(raw)
                    if eid:
                        existing_ids.add(eid)
        to_append = []
        with open(src, "r", encoding="utf-8", errors="surrogateescape") as f:
            for raw in f:
                s = raw.strip()
                if not s:
                    continue
                eid = _event_id(s)
                if eid:
                    restore_event_ids.add(eid)
                    backup_hashes.add(_eid_hash(eid))
                if eid and eid in existing_ids:
                    continue
                if eid:
                    existing_ids.add(eid)
                to_append.append(s + "\\n")
        per_file_plan.append((src.name, dst, to_append))

    backup_db = HERE / "memory.db"
    if backup_db.is_file():
        with closing(sqlite3.connect(str(backup_db), timeout=10)) as bconn:
            has_ev = bconn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_events';"
            ).fetchone()
            if has_ev:
                for (eid,) in bconn.execute(
                    "SELECT event_id FROM memory_events WHERE action = ?;", (RULE,)
                ).fetchall():
                    if eid:
                        restore_event_ids.add(str(eid))
                        backup_hashes.add(_eid_hash(str(eid)))

    # 第一步（已持全局壓縮鎖 C）：驗證快取錨點與壓縮紀錄，先追加 restore 紀錄
    cset_path = MEMORY_ROOT / COMPACTED_NAME
    ledger_path = MEMORY_ROOT / LEDGER_NAME
    pending_anchor = None

    if cset_path.exists():
        try:
            cdata = json.loads(cset_path.read_text(encoding="utf-8"))
            if not isinstance(cdata, dict) or not isinstance(cdata.get("hashes"), list) or not isinstance(cdata.get("ledger_seq"), int):
                raise ValueError("invalid anchor cache")
        except Exception as exc:
            print(
                f"錯誤：已壓縮集合損毀（{{cset_path}}: {{exc}}），已中止還原。請先執行 scripts/journal_compact.py --repair-set --confirm repair-set 修復集合後再重試。",
                file=sys.stderr,
            )
            raise SystemExit(2)

    if ledger_path.exists():
        try:
            cur_state, head_seq, head_digest, seq_map = _replay_ledger_local(ledger_path)
        except Exception as exc:
            print(f"錯誤：壓縮紀錄驗證失敗（{{ledger_path}}: {{exc}}），已中止還原。", file=sys.stderr)
            raise SystemExit(2)
        if cset_path.exists():
            a_seq = cdata["ledger_seq"]
            a_head = cdata.get("ledger_head")
            if a_seq > head_seq or (a_seq > 0 and seq_map.get(a_seq) != a_head):
                print("錯誤：壓縮紀錄與錨點不符（疑似尾截斷或改寫），已中止還原。", file=sys.stderr)
                raise SystemExit(2)
        removed_hashes = sorted(h for h in cur_state if h in backup_hashes)
        remaining = sorted(cur_state - set(removed_hashes))
        print(f"{{'移除' if apply else '將移除'}}已壓縮集合 {{len(removed_hashes)}} 筆雜湊")
        if apply and removed_hashes:
            new_seq = head_seq + 1
            new_head = _append_restore_ledger(ledger_path, new_seq, head_digest, removed_hashes)
            pending_anchor = {{"version": CACHE_VERSION, "ledger_seq": new_seq, "ledger_head": new_head, "hashes": remaining}}
    elif cset_path.exists() and (cdata.get("ledger_seq", 0) > 0 or cdata.get("hashes")):
        print("錯誤：壓縮紀錄遺失但快取錨點存在，已中止還原。", file=sys.stderr)
        raise SystemExit(2)

    # 第二步（C→J）：將備份中缺少的事件補回現有 journal
    total_restored = 0
    for _jname, dst, to_append in per_file_plan:
        total_restored += len(to_append)
        print(f"{{'補回' if apply else '將補回'}} {{len(to_append)}} 筆事件到 {{dst}}")
        if apply and to_append:
            dst.parent.mkdir(parents=True, exist_ok=True)
            with _file_lock(dst.with_name(f".{{dst.name}}.lock")):
                with open(dst, "a", encoding="utf-8", newline="\\n", errors="surrogateescape") as out:
                    for line in to_append:
                        out.write(line)
                    out.flush()
                    os.fsync(out.fileno())

    # 第三步（C→D）：從備份 memory.db 補回被還原事件至現有 memory.db（INSERT OR IGNORE）與 FTS
    target_db = MEMORY_ROOT / "memory.db"
    db_restored = 0
    if backup_db.is_file() and restore_event_ids:
        rows_to_restore = []
        with closing(sqlite3.connect(str(backup_db), timeout=10)) as bconn:
            has_ev = bconn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_events';"
            ).fetchone()
            if has_ev:
                id_list = sorted(restore_event_ids)
                for i in range(0, len(id_list), 500):
                    chunk = id_list[i:i + 500]
                    marks = ",".join("?" * len(chunk))
                    rows_to_restore.extend(
                        bconn.execute(
                            f"SELECT event_id, origin_device, project_namespace, action, timestamp, payload_json, signature, replayed_at "
                            f"FROM memory_events WHERE event_id IN ({{marks}});",
                            chunk,
                        ).fetchall()
                    )
        print(f"{{'補回' if apply else '將補回'}} {{len(rows_to_restore)}} 筆候選資料列至 {{target_db}}（INSERT OR IGNORE）")
        if apply and rows_to_restore and target_db.is_file():
            with closing(sqlite3.connect(str(target_db), timeout=30)) as tconn, tconn:
                tconn.execute("BEGIN IMMEDIATE")
                has_t_ev = tconn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_events';"
                ).fetchone()
                has_t_fts = tconn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_events_fts';"
                ).fetchone()
                if has_t_ev:
                    cur_t = tconn.cursor()
                    for row in rows_to_restore:
                        cur_t.execute(
                            "INSERT OR IGNORE INTO memory_events "
                            "(event_id, origin_device, project_namespace, action, timestamp, payload_json, signature, replayed_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                            row,
                        )
                        if cur_t.rowcount > 0:
                            db_restored += 1
                            if has_t_fts:
                                try:
                                    payload = json.loads(row[5]) if row[5] else {{}}
                                except Exception:
                                    payload = {{}}
                                if isinstance(payload, dict):
                                    text = _search_text(payload)
                                    if text:
                                        cur_t.execute(
                                            "INSERT INTO memory_events_fts(event_id, project_namespace, content, tags) "
                                            "VALUES (?, ?, ?, ?);",
                                            (row[0], row[2], text, _search_tags(payload)),
                                        )

    # 第四步：從 checkpoints.json 移除涉及還原的 journal 水位項目，並持葉鎖 A 更新快取錨點
    cp_path = MEMORY_ROOT / "checkpoints.json"
    touched_journals = {{jname for jname, _dst, _lines in per_file_plan}}
    if cp_path.is_file() and touched_journals:
        try:
            cp_data = json.loads(cp_path.read_text(encoding="utf-8"))
        except Exception:
            cp_data = None
        if isinstance(cp_data, dict):
            to_drop = [k for k in touched_journals if k in cp_data]
            if to_drop:
                print(f"{{'重設' if apply else '將重設'}} checkpoints.json 中 {{len(to_drop)}} 個 journal 水位")
                if apply:
                    for k in to_drop:
                        cp_data.pop(k, None)
                    _atomic_write_json(cp_path, cp_data)

    if apply and pending_anchor is not None:
        with _file_lock(MEMORY_ROOT / ".compaction_anchor.lock"):
            _atomic_write_json(cset_path, pending_anchor)

    if apply:
        print(f"合併還原完成（journal 補回 {{total_restored}} 筆、DB 補回 {{db_restored}} 筆）。")
    else:
        print(f"乾跑完成（journal 將補回 {{total_restored}} 筆）；加 --apply 才實際合併還原。")


with _file_lock(MEMORY_ROOT / ".compaction.lock"):
    _run_restore()
'''


def _backup(memory_root: Path, journal_names: list[str], rule: str = RULE_TURN_CHECKPOINT) -> Path:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    dest = memory_root / BACKUP_DIR_NAME / stamp
    n = 1
    while dest.exists():
        n += 1
        dest = memory_root / BACKUP_DIR_NAME / f"{stamp}-{n}"
    (dest / "journals").mkdir(parents=True)
    for name in journal_names:
        src = memory_root / "journals" / name
        with journal_append_lock(src):
            shutil.copy2(src, dest / "journals" / name)
    db = memory_root / "memory.db"
    if db.exists():
        # 以 SQLite 線上備份 API 複製，WAL 中尚未合併的內容也會包含
        with closing(sqlite3.connect(str(db))) as s, closing(sqlite3.connect(str(dest / "memory.db"))) as d:
            s.backup(d)
    for extra_name in ("checkpoints.json", COMPACTED_SET_NAME):
        src_extra = memory_root / extra_name
        if src_extra.exists():
            shutil.copy2(src_extra, dest / extra_name)
    (dest / "restore.py").write_text(
        _RESTORE_SCRIPT.format(
            memory_root=str(memory_root),
            compacted_name=COMPACTED_SET_NAME,
            ledger_name=COMPACTION_LEDGER_NAME,
            rule=rule,
        ),
        encoding="utf-8",
    )
    return dest


def _rewrite_journal_locked(
    path: Path,
    remove_ids: set[str],
    *,
    remove_hashes: Optional[set[str]] = None,
    skip_if_unchanged: bool = False,
) -> int:
    """_rewrite_journal 的本體；呼叫端須已持有 path 的 journal_append_lock（鎖 J）。"""
    removed = 0
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as src:
        raw_lines = src.readlines()

    kept_lines: list[str] = []
    for raw in raw_lines:
        eid = line_event_id(raw)
        if eid and (eid in remove_ids or (remove_hashes and event_id_hash(eid) in remove_hashes)):
            removed += 1
            continue
        if not raw.strip():
            continue
        kept_lines.append(raw.rstrip("\r\n") + "\n")

    if skip_if_unchanged and removed == 0:
        return 0

    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".compact", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n", errors="surrogateescape") as out:
            for line in kept_lines:
                out.write(line)
            out.flush()
            os.fsync(out.fileno())
        shutil.copymode(path, tmp)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return removed


def _rewrite_journal(
    path: Path,
    remove_ids: set[str],
    *,
    remove_hashes: Optional[set[str]] = None,
    skip_if_unchanged: bool = False,
) -> int:
    """持鎖 J 重寫 journal：移除指定事件後以 os.replace 原子取代，返回移除行數。

    skip_if_unchanged=True 時，若掃描發現沒有任何行命中 remove_ids / remove_hashes，不改寫原檔（保留 inode）。
    """
    with journal_append_lock(path):
        return _rewrite_journal_locked(
            path,
            remove_ids,
            remove_hashes=remove_hashes,
            skip_if_unchanged=skip_if_unchanged,
        )


def _db_event_ids_by_rule(memory_root: Path, rule: str) -> list[str]:
    """查詢 memory.db 中符合壓縮規則的所有 event_id。"""
    if rule not in SUPPORTED_RULES:
        raise ValueError(f"unsupported compaction rule: {rule}")
    db = memory_root / "memory.db"
    if not db.exists():
        return []
    with closing(sqlite3.connect(str(db), timeout=30)) as conn:
        has_events = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_events';").fetchone()
        if not has_events:
            return []
        return [
            str(r[0])
            for r in conn.execute("SELECT event_id FROM memory_events WHERE action = ?;", (rule,)).fetchall()
            if r[0]
        ]


def _delete_db_rows_by_ids(
    memory_root: Path,
    event_ids: Iterable[str],
    *,
    vacuum: bool = False,
) -> tuple[int, bool]:
    """FIX-170H：只刪除明確指定的 event_id 清單（已寫入紀錄者），並執行 FTS optimize、WAL checkpoint 檢查與選用 VACUUM。"""
    db = memory_root / "memory.db"
    if not db.exists():
        return 0, False
    id_list = sorted({str(e) for e in event_ids if e})
    if not id_list and not vacuum:
        return 0, False
    deleted = 0
    wal_busy = False
    with closing(sqlite3.connect(str(db), timeout=30)) as conn:
        if id_list:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                has_events = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_events';").fetchone()
                if not has_events:
                    return 0, False
                has_fts = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_events_fts';").fetchone()
                for i in range(0, len(id_list), 500):
                    chunk = id_list[i:i + 500]
                    marks = ",".join("?" * len(chunk))
                    if has_fts:
                        conn.execute(f"DELETE FROM memory_events_fts WHERE event_id IN ({marks});", chunk)
                    deleted += conn.execute(
                        f"DELETE FROM memory_events WHERE event_id IN ({marks});", chunk
                    ).rowcount
                if has_fts:
                    conn.execute("INSERT INTO memory_events_fts(memory_events_fts) VALUES('optimize');")
        # 交易提交後截斷 WAL 並檢查 busy 狀態（短等待避免其他連線佔用時阻塞 30 秒）
        conn.execute("PRAGMA busy_timeout = 1000;")
        cp_row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        wal_busy = bool(cp_row and cp_row[0])
        if vacuum:
            conn.execute("PRAGMA busy_timeout = 30000;")
            conn.execute("VACUUM;")
    return deleted, wal_busy


def _delete_db_rows(memory_root: Path, event_ids: list[str]) -> int:
    """依事件 ID 列表刪除 DB 資料列（保留相容輔助函式）。"""
    db = memory_root / "memory.db"
    if not db.exists() or not event_ids:
        return 0
    deleted = 0
    with closing(sqlite3.connect(str(db), timeout=30)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        has_fts = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_events_fts';").fetchone()
        for i in range(0, len(event_ids), 500):
            chunk = event_ids[i:i + 500]
            marks = ",".join("?" * len(chunk))
            deleted += conn.execute(f"DELETE FROM memory_events WHERE event_id IN ({marks});", chunk).rowcount
            if has_fts:
                conn.execute(f"DELETE FROM memory_events_fts WHERE event_id IN ({marks});", chunk)
    return deleted


def apply(
    memory_root: Path,
    rule: str = RULE_TURN_CHECKPOINT,
    *,
    confirm: bool = False,
    vacuum: bool = False,
) -> dict[str, Any]:
    """實際套用壓縮。confirm 必須為 True（呼叫端已取得使用者確認）。

    FIX-170J：全程持全局壓縮鎖 C，嚴格遵守 C→J→D→A 鎖層級：
    計畫 → 備份（J）→ 寫串連紀錄（fsync）→ 重寫 journal（J）→ 依明確 event_id 刪 DB（D）→ 更新錨點快取（A）。
    """
    if not confirm:
        raise PermissionError("compaction apply requires explicit confirmation")
    memory_root = Path(memory_root)

    with compaction_lock(memory_root):
        result = plan(memory_root, rule)
        result["dry_run"] = False
        cset = CompactedSet(memory_root)
        # 紀錄損毀、尾截斷、遺失或超限時在此立即失敗即封閉
        existing_hashes = cset.load()
        journal_ids = [eid for j in result["journals"].values() for eid in j["event_ids"]]
        db_ids = _db_event_ids_by_rule(memory_root, rule)
        all_ids = sorted(set(journal_ids) | set(db_ids))

        if not all_ids:
            wal_busy = False
            if vacuum:
                _, wal_busy = _delete_db_rows_by_ids(memory_root, (), vacuum=True)
            result.update(
                backup_dir=None,
                removed_lines=0,
                deleted_rows=0,
                added_hashes=0,
                vacuumed=bool(vacuum),
                wal_checkpoint_busy=wal_busy,
            )
            if wal_busy:
                result["wal_checkpoint_warning"] = WAL_BUSY_WARNING
            return result

        new_hashes = {event_id_hash(e) for e in all_ids} - set(existing_hashes)
        projected = len(existing_hashes) + len(new_hashes)
        if projected > MAX_COMPACTED_HASHES:
            raise ValueError(
                f"已壓縮集合將超過上限（{projected} > {MAX_COMPACTED_HASHES}），請先檢視壓縮策略"
            )

        journal_names = list(result["journals"])
        backup_dir = _backup(memory_root, journal_names, rule=rule)

        # 先寫串連紀錄（fsync 即生效）
        added = 0
        latest_replay: Optional[LedgerReplayResult] = None
        if new_hashes:
            _, latest_replay = _append_ledger_entry(memory_root, "compact", rule, new_hashes)
            added = len(new_hashes)

        # 依鎖層級 C→J→D→A：重寫全部 journal（J，無符合行不改寫保留 inode）→ 依 ID 刪 DB（D）→ 更新錨點快取（A）
        id_set = set(all_ids)
        applied_hashes = {event_id_hash(e) for e in all_ids}
        all_journals = _journal_files(memory_root / "journals")
        removed = sum(
            _rewrite_journal(jp, id_set, remove_hashes=applied_hashes, skip_if_unchanged=True)
            for jp in all_journals
        )
        deleted, wal_busy = _delete_db_rows_by_ids(memory_root, all_ids, vacuum=vacuum)
        if latest_replay is not None:
            with anchor_lock(memory_root):
                _write_anchor_cache(cset.path, latest_replay)

        result.update(
            backup_dir=str(backup_dir),
            removed_lines=removed,
            deleted_rows=deleted,
            added_hashes=added,
            vacuumed=bool(vacuum),
            wal_checkpoint_busy=wal_busy,
            notice=BACKUP_NOTICE,
        )
        if wal_busy:
            result["wal_checkpoint_warning"] = WAL_BUSY_WARNING
        return result
