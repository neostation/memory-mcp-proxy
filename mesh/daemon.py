#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42"]
# ///
"""
mesh/daemon.py - 原生局域網 P2P 多設備增量同步與 Syncthing 風格防衝突引擎
English: LAN peer-to-peer incremental sync engine with conflict-safe merging.
整合：
1. Multi-Key 群組隔離與同 Key 自動免配對加入（~/.agents/conf/*.key）
2. UDP Broadcast / 指定 IP 單播探索與 HMAC 驗證
3. 原生 TCP Socket 端對端加密傳輸
4. memory.db 零衝突事件聯集合併 + 第 1 層憑證遮罩
5. Vector Clock + Git 三方自動合併 + Syncthing .sync-conflict 副本防衝突
6. 多機無先後順序對稱協商 (serve_once 支援多 Peer 收斂)
"""

from __future__ import annotations

try:
    from memory.i18n import tr
except Exception:  # noqa: BLE001  語言模組缺席時維持中文
    def tr(zh: str, en: str) -> str:  # type: ignore[misc]
        return zh

import base64
from collections import OrderedDict
from contextlib import contextmanager, ExitStack
import datetime as dt
import errno
import contextlib
import hashlib
import io
import json
import os
import re
import select
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping, Optional

from memory.journal import JournalManager, journal_append_lock
from memory.compaction import CompactedSet, CompactedSetError, _rewrite_journal_locked, event_id_hash
from memory.replay import ReplayEngine, _retry_on_permission_error
from mesh.discovery import (
    DEFAULT_DISCOVERY_PORT,
    DEFAULT_SYNC_PORT,
    MIN_PROTO_VERSION,
    PROTO_VERSION,
    create_discovery_packet,
    verify_discovery_packet,
)
from mesh.sync_exclude import SyncExcludeManager
from mesh.three_way_merge import three_way_merge_text
from mesh.transport import SecureTransport
from security.notify import prompt_desktop_approval
from security.pairing import DevicePairingManager

# 診斷只輸出固定欄位及統計值；任何診斷錯誤不得影響同步。
_perf_lock = threading.Lock()

def _perf_start():
    try:
        return time.perf_counter()
    except Exception:
        return None

def _perf_end(root, side, step, start, n=None, byte_count=None):
    try:
        if start is None:
            return
        row = {"ts": time.time(), "pid": os.getpid(), "side": side, "step": step,
               "ms": round((time.perf_counter() - start) * 1000, 2),
               "n": n if type(n) is int else None,
               "bytes": byte_count if type(byte_count) is int else None}
        data = (json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8")
        with _perf_lock:
            directory = Path(root) / "logs"
            directory.mkdir(parents=True, exist_ok=True)
            path = directory / "perf_diag.jsonl"
            with journal_append_lock(path):
                if path.exists() and path.stat().st_size + len(data) > 2 * 1024 * 1024:
                    os.replace(path, directory / "perf_diag.jsonl.1")
                with path.open("ab") as out:
                    out.write(data)
    except Exception:
        pass

def _perf_call(root, side, step, func, *args, **kwargs):
    start = _perf_start()
    result = None
    try:
        result = func(*args, **kwargs)
        return result
    finally:
        try:
            n = len(result) if isinstance(result, (dict, list, tuple, set)) else None
            size = len(result) if isinstance(result, (bytes, bytearray)) else None
            _perf_end(root, side, step, start, n, size)
        except Exception:
            pass

# 僅保存雜湊與檔案中繼資料；跨 daemon 共用且限制記憶體用量。
MANIFEST_CACHE_TTL_SECONDS = 600
_SHARED_CACHE_LIMIT = 16384
_shared_cache_generation = 0
_shared_cache_sequence = 0
_shared_cache_active = {}
_seed_locks = [threading.Lock() for _ in range(64)]
_shared_cache_lock = threading.Lock()
_shared_manifest_cache: OrderedDict = OrderedDict()
_shared_seed_cache: OrderedDict = OrderedDict()


def _cache_file_signature(st: os.stat_result) -> tuple[int, ...]:
    identity = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    return identity if os.name == "nt" else identity + (st.st_ctime_ns,)


# LINUX-01：檔案系統時間戳有刻度（Linux 一般約 1～10ms），刻度內同大小的改寫在簽章上看不出差異（即 racy git 問題）。
# 修改時間距今不足此值的檔案先不寫入快取，下次重新讀取；只影響剛被改寫的檔案，成本是多讀一次。
_CACHE_RACY_WINDOW_NS = 100_000_000


def _cache_signature_settled(*stats: os.stat_result) -> bool:
    now = time.time_ns()
    return all(now - max(st.st_mtime_ns, st.st_ctime_ns) >= _CACHE_RACY_WINDOW_NS for st in stats)


def _cache_now() -> float:
    return time.monotonic()


def invalidate_manifest_cache(agents_root=None) -> None:
    """清除指定根目錄或全部的雜湊與合併基準快取。"""
    global _shared_cache_generation
    root = str(Path(agents_root).resolve()) if agents_root is not None else None
    with _shared_cache_lock:
        _shared_cache_generation += 1
        if root is None:
            _shared_manifest_cache.clear()
            _shared_seed_cache.clear()
        else:
            for cache, root_index in ((_shared_manifest_cache, 0), (_shared_seed_cache, 1)):
                for key in list(cache):
                    if key[root_index] == root:
                        del cache[key]


def _cache_generation() -> int:
    with _shared_cache_lock:
        return _shared_cache_generation


def _cache_begin(cache: OrderedDict, key: tuple) -> tuple:
    global _shared_cache_sequence
    with _shared_cache_lock:
        _shared_cache_sequence += 1
        seq = _shared_cache_sequence
        active_key = (id(cache), key)
        count, _ = _shared_cache_active.get(active_key, (0, 0))
        _shared_cache_active[active_key] = (count + 1, seq)
        return (_shared_cache_generation, seq, _cache_now())


def _cache_end(cache: OrderedDict, key: tuple, token: tuple) -> None:
    with _shared_cache_lock:
        active_key = (id(cache), key)
        count, latest = _shared_cache_active[active_key]
        if count == 1:
            del _shared_cache_active[active_key]
        else:
            _shared_cache_active[active_key] = (count - 1, latest)


def _shared_cache_get(cache: OrderedDict, key: tuple):
    with _shared_cache_lock:
        item = cache.get(key)
        if item is None:
            return None
        created, _, value = item
        age = _cache_now() - created
        if age < 0 or age >= MANIFEST_CACHE_TTL_SECONDS:
            del cache[key]
            return None
        cache.move_to_end(key)
        return value


def _shared_cache_put(cache: OrderedDict, key: tuple, value: tuple, token: tuple) -> None:
    generation, sequence, started = token
    with _shared_cache_lock:
        active = _shared_cache_active.get((id(cache), key))
        previous = cache.get(key)
        age = _cache_now() - started
        if (generation != _shared_cache_generation or active is None or sequence < active[1]
            or (previous is not None and sequence < previous[1])
            or age < 0 or age >= MANIFEST_CACHE_TTL_SECONDS):
            return
        cache[key] = (started, sequence, value)
        cache.move_to_end(key)
        while len(cache) > _SHARED_CACHE_LIMIT:
            cache.popitem(last=False)

_PORTABLE_TOP_FILES = frozenset({"AGENTS.md", "AGENTS_zh-TW.md", "agentignore"})
_PORTABLE_PREFIX_DIRS = ("rules", "scripts", "mesh", "hooks")
_PORTABLE_MEMORY_FILES = frozenset({
    "memory/__init__.py",
    "memory/journal.py",
    "memory/replay.py",
    "memory/notes.py",
    "memory/i18n.py",
    "memory/privacy_guard.py",
    "memory/privacy_policy.json",
})
_PORTABLE_ALLOWED_SUFFIXES = frozenset({
    ".py", ".md", ".json", ".sh", ".ps1", ".tsv", ".txt", ".yaml", ".yml", ".toml",
})
_TEXT_MERGE_SUFFIXES = _PORTABLE_ALLOWED_SUFFIXES
_EXCLUDED_FILENAMES = frozenset({
    ".DS_Store", "Thumbs.db", "desktop.ini",
    "config.json", "sync_config.json", "trusted_devices.json",
    "credentials.json", "secrets.json", "auth.json",
})
_EXCLUDED_REL_PATHS = frozenset({
    "hooks/hindsight-hooks/config.json",
    "rules/local_paths.md",
    "LOCAL_PATHS.md",
})
_LOCAL_PATHS_BLOCK_RE = re.compile(
    r"<!-- BEGIN LOCAL_DEVICE_PATHS -->[\s\S]*?<!-- END LOCAL_DEVICE_PATHS -->",
    re.MULTILINE,
)
_LOCAL_PATHS_PLACEHOLDER = (
    "<!-- BEGIN LOCAL_DEVICE_PATHS -->\n"
    "<!-- MACHINE_LOCAL_PATHS_PRESERVED_BY_SYNC -->\n"
    "<!-- END LOCAL_DEVICE_PATHS -->"
)
_FALLBACK_SECRET_PATTERNS = (
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bgsk_[A-Za-z0-9_-]{16,}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----"),
    re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?|ftp)://[^:\s/@]+:[^@\s]+@[^\s]+"),
)


def get_cluster_token(security_root: Path) -> bytes:
    """取得或以隨機數生成本機集群 Token；舊預設值需人工遷移。"""
    import secrets
    import sys
    token_file = security_root / "cluster.token"
    try:
        value = token_file.read_bytes()
    except FileNotFoundError:
        security_root.mkdir(parents=True, exist_ok=True)
        value = secrets.token_bytes(32)
        try:
            fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            value = token_file.read_bytes()
        else:
            with os.fdopen(fd, "wb") as fh:
                fh.write(value)
    if value == hashlib.sha256(b"agent_mesh_sovereign_cluster_v1").digest():
        print(tr("警告：仍使用舊版預設集群金鑰，請在各裝置安全遷移並重新配對。", "Warning: still using the legacy default cluster key; migrate safely and re-pair on every device."), file=sys.stderr)
    return value


DEFAULT_SYNC_ACK_TIMEOUT_S = 120.0


def _sync_ack_timeout_s() -> float:
    """同步交握中等待對端的秒數：發送端等 ACK、接收端等推送封包（BUG-09）。

    Windows 實測接收端套用數百個可攜檔案需 12～23 秒（每檔原子寫入與備份），
    原本固定 10 秒會把仍在處理中的對端誤判為失敗而每次重送。
    以 MEMORY_MCP_SYNC_ACK_TIMEOUT_S 設定，預設 120 秒；未設定、空白或無效值採用預設，範圍 1～3600。
    """
    raw = os.environ.get("MEMORY_MCP_SYNC_ACK_TIMEOUT_S", "")
    try:
        value = float(raw) if raw.strip() else DEFAULT_SYNC_ACK_TIMEOUT_S
    except ValueError:
        return DEFAULT_SYNC_ACK_TIMEOUT_S
    if value != value:
        return DEFAULT_SYNC_ACK_TIMEOUT_S
    return max(0.1, min(3600.0, value))


def send_framed_msg(sock: socket.socket, data: bytes) -> None:
    """發送長度前綴封包 (4 bytes big-endian + data)"""
    sock.sendall(len(data).to_bytes(4, byteorder="big") + data)


def recv_framed_msg(sock: socket.socket, timeout: float = 10.0) -> Optional[bytes]:
    """接收長度前綴封包"""
    sock.settimeout(timeout)
    header = b""
    while len(header) < 4:
        chunk = sock.recv(4 - len(header))
        if not chunk:
            return None
        header += chunk
    length = int.from_bytes(header, byteorder="big")
    if length > 20 * 1024 * 1024:
        raise ValueError(tr(f"封包過大: {length} bytes", f"Packet too large: {length} bytes"))
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(min(length - len(payload), 65536))
        if not chunk:
            return None
        payload += chunk
    return payload


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate vector clock key")
        result[key] = value
    return result


_CLOCK_EXPECTED_UNSET = object()

class VectorClockConflictError(RuntimeError):
    """檔案或時鐘已變更，應重新掃描或走衝突處理。"""
    pass


class VectorClockCorruptError(ValueError):
    """時鐘損毀必須停止同步，且不公開檔案內容或路徑。"""
    code = "vector_clock_corrupt"


class ManifestUnstableError(RuntimeError):
    code = "manifest_unstable"

    def __init__(self):
        super().__init__(self.code)


def _read_vector_clock_with_retry(path: Path) -> str:
    """暫時性共用或 I/O 競爭退避重試；其他錯誤原樣回報。"""
    transient = {errno.EAGAIN, errno.EBUSY, errno.EINTR, getattr(errno, "ESTALE", -1)}
    for attempt in range(20):
        try:
            return path.read_text(encoding="utf-8")
        except OSError as exc:
            if (not isinstance(exc, PermissionError) and exc.errno not in transient) or attempt == 19:
                raise
            time.sleep(min(0.01 * (attempt + 1), 0.2))


class _PreparedPortableWrite:
    def __init__(self, path: Path):
        self.path = path


# DUR-01：代表「此檔案系統／平台不支援該操作」的錯誤碼；只有這些才退回較弱的保證，其餘（含 EIO）一律拋出。
_FSYNC_UNSUPPORTED_ERRNOS = frozenset(
    code for code in (getattr(errno, name, None) for name in ("EINVAL", "ENOTSUP", "EOPNOTSUPP", "ENOTTY"))
    if code is not None
)


def _fsync_fd(fd: int, *, full: bool = False) -> None:
    """DUR-01：把檔案內容落盤。
    macOS 的 fsync 不會清空磁碟快取；full=True 時改用 F_FULLFSYNC（較慢，約數毫秒），
    它會清空整顆磁碟快取，因此也是先前所有寫入（含內容檔）的持久化屏障。
    只用在向量時鐘檔（含 BUG-11/12 的 pending 恢復紀錄），內容檔用一般 fsync。
    F_FULLFSYNC 僅在「不支援」時退回一般 fsync；I/O 錯誤直接拋出。"""
    if full and sys.platform == "darwin":
        import fcntl
        op = getattr(fcntl, "F_FULLFSYNC", None)
        if op is not None:
            try:
                fcntl.fcntl(fd, op)
                return
            except OSError as exc:
                if exc.errno not in _FSYNC_UNSUPPORTED_ERRNOS:
                    raise
    os.fsync(fd)


def _fsync_dir(directory: Path) -> None:
    """DUR-01：POSIX 上在 rename／unlink／mkdir 後 fsync 所在目錄，讓目錄項目在斷電後仍存在。
    檔案系統不支援目錄 fsync 時略過；其他錯誤（含 EIO）拋出，呼叫端依既有流程保留 pending 或回報失敗。
    Windows 無法以此方式開啟目錄，略過：NTFS 以檔案系統日誌保障 rename 的原子性，
    但不保證最近一次 rename 在斷電後一定已落盤（見 README 限制說明）。"""
    if os.name == "nt":
        return
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_UNSUPPORTED_ERRNOS:
            raise
    finally:
        os.close(fd)


_durable_dirs: set[tuple] = set()
_durable_dirs_lock = threading.Lock()


def _dir_identity(path: Path) -> tuple:
    """目錄身分：路徑＋裝置號＋inode（macOS 另加建立時間），同一路徑刪除後重建會得到不同身分。
    LINUX-01 已知限制：Linux 的 os.stat 沒有建立時間，且刪除後立即重建常重用同一 inode，
    此時無法辨識重建、不會重做上層屏障。不改用 ctime（目錄每新增檔案就變，會使每次寫入都多一次 fsync）。"""
    st = os.stat(path)
    return (str(path), st.st_dev, st.st_ino, getattr(st, "st_birthtime", None))


def _mkdir_durable(directory: Path) -> None:
    """DUR-01：建立目錄（含缺少的上層），並確保每一層的目錄項目已持久。
    以「本行程已確認持久的目錄身分」判斷，而非看目錄是否存在：
    上層 fsync 失敗（例如 EIO）時不記入，下次重新 fsync；並行建立各自確認；
    目錄被刪除或改名後在同一路徑重建，身分不同，會重新做屏障。
    每次呼叫都逐層 stat 到根目錄；只對尚未確認的層做一般 fsync（成本很低）。
    Windows 無目錄 fsync（見 _fsync_dir），只建立目錄。"""
    directory.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        return
    # 每次都檢查到根目錄（每層一次 stat），不因某層已確認就停止：
    # 外部重建祖先後把子目錄移回原路徑時，子目錄身分不變，但新祖先仍需要屏障。
    # 一旦某層未確認（新建、重建或身分改變），其下每一層的目錄項目也可能是新的（例如子目錄被移入新祖先），
    # 因此從最上層未確認者開始，往下全部重新確認。
    levels = []
    probe = directory
    while probe != probe.parent:
        levels.append(_dir_identity(probe))
        probe = probe.parent
    levels.reverse()  # 由上而下
    with _durable_dirs_lock:
        first = next((i for i, ident in enumerate(levels) if ident not in _durable_dirs), None)
        chain = [] if first is None else levels[first:]
        # 先撤銷整條鏈的確認，每層成功後才重新記入；中途失敗時其下各層維持未確認，下次重試會補做。
        _durable_dirs.difference_update(chain)
    for ident in chain:  # 由上而下：上層目錄項目先持久，再處理下一層
        _fsync_dir(Path(ident[0]).parent)
        with _durable_dirs_lock:
            _durable_dirs.add(ident)


def _atomic_write_bytes(target: Path, data: bytes | _PreparedPortableWrite) -> None:
    if target.is_symlink():
        raise RuntimeError(f"refuse symlink target: {target}")
    if isinstance(data, _PreparedPortableWrite):
        _retry_on_permission_error(lambda: os.replace(str(data.path), str(target)))
        _fsync_dir(target.parent)
        return
    _mkdir_durable(target.parent)
    fd = -1
    tmp_path: Optional[Path] = None
    try:
        marker = "mesh-clock-" if target.name.startswith("sync_vectors_") else ""
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.{marker}", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            # DUR-01：替換前先把內容落盤；否則斷電後可能出現「新檔名、空內容」
            _fsync_fd(handle.fileno(), full=bool(marker))
        _retry_on_permission_error(lambda: os.replace(str(tmp_path), str(target)))
        tmp_path = None
        _fsync_dir(target.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()


def _disp_path(dest: Path, pending_sha: str) -> Path:
    """BUG-14：移走中的舊檔暫存路徑，由 pending 的新內容雜湊推導。
    pending 先於移走寫入、移走的檔在清除 pending 前刪除，因此「disp 存在 ⇒ pending 存在」，
    崩潰恢復只要依 pending 即可找到 disp，不需掃描孤兒檔或擴充時鐘格式。"""
    return dest.parent / f".{dest.name}.mesh-disp-{pending_sha}.tmp"


def _link_no_clobber(src: Path, dest: Path) -> None:
    """以 os.link 建立 dest（目標已存在則拋 FileExistsError，絕不覆蓋）。"""
    os.link(str(src), str(dest))


def _preserve_displaced(disp: Path, dest: Path) -> Path:
    """BUG-14：disp 內容在移走期間被改動（例如透過已開啟的檔案控制代碼原地寫入），
    把它保留為使用者可見的本機衝突副本，不刪除。以不覆蓋的 link 命名，名稱衝突時加亂數。"""
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    for attempt in range(5):
        extra = "" if attempt == 0 else "-" + uuid.uuid4().hex[:8]
        target = dest.parent / f"{dest.stem}.sync-conflict-{ts}-LOCAL{extra}{dest.suffix}"
        try:
            _link_no_clobber(disp, target)
        except FileExistsError:
            continue
        _fsync_dir(dest.parent)  # 先確認衝突副本名稱已持久，才刪除 disp
        disp.unlink()
        _fsync_dir(dest.parent)
        return target
    raise FileExistsError(tr("無法建立本機衝突副本", "Could not create the local conflict copy"))


_DISPLACED_KEEP_SECONDS = 7 * 86400


_DISPLACED_TS_FORMAT = "%Y%m%dT%H%M%SZ"


def _prune_displaced_archive(archive: Path) -> None:
    """清除保留區中搬入超過保留期限的舊檔（盡力而為）。
    以檔名前綴的「搬入時間」判斷，而非檔案 mtime：很久沒改過的舊檔剛搬入也能保留滿 7 天。
    檔名不符格式者一律不動。"""
    try:
        entries = list(archive.iterdir())
    except OSError:
        return
    now = dt.datetime.now(dt.timezone.utc)
    for entry in entries:
        try:
            moved_at = dt.datetime.strptime(entry.name.split("-", 1)[0], _DISPLACED_TS_FORMAT).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
        if (now - moved_at).total_seconds() < _DISPLACED_KEEP_SECONDS:
            continue
        try:
            if not entry.is_symlink() and entry.is_file():
                entry.unlink()
        except OSError:
            pass


def _finalize_displaced(disp: Path, dest: Path, expected: bytes, archive: Optional[Path] = None) -> None:
    """BUG-14：處理移走的舊檔。
    內容已不是預期舊版（移走期間被寫入）→ 保留為使用者可見的本機衝突副本。
    內容仍為預期 → 不直接刪除，而是改名搬到保留區（archive，同一檔案系統）：
    若仍有程式透過已開啟的控制代碼寫入，資料落在同一個 inode，搬移後仍可找回，不會因刪除而遺失。
    保留區無法使用（未提供或跨檔案系統）時才退回刪除。"""
    try:
        current = disp.read_bytes()
    except FileNotFoundError:
        return
    if disp.is_symlink() or current != expected:
        _preserve_displaced(disp, dest)
        return
    if archive is not None:
        _mkdir_durable(archive)
        # 以不覆蓋的 link 建立保留名（同一 inode），成功後才刪除 disp；名稱碰撞時換名重試，絕不覆蓋既有保留檔
        for _ in range(5):
            kept = archive / f"{dt.datetime.now(dt.timezone.utc).strftime(_DISPLACED_TS_FORMAT)}-{uuid.uuid4().hex}-{dest.name}"
            try:
                _link_no_clobber(disp, kept)
            except FileExistsError:
                continue
            except OSError as exc:
                if exc.errno != errno.EXDEV:
                    raise
                break  # 保留區在不同檔案系統，無法保留同一 inode：退回刪除（README 記載此限制）
            _fsync_dir(archive)  # 先確認保留名已持久，才刪除 disp；失敗照常拋出（disp 仍在）
            disp.unlink()
            _fsync_dir(dest.parent)
            _prune_displaced_archive(archive)
            return
        else:
            raise FileExistsError(tr("無法建立移走舊檔的保留名稱", "Could not reserve a name for moving the old file aside"))
    disp.unlink()


def _restore_displaced(disp: Path, dest: Path, expected: bytes, archive: Optional[Path] = None) -> None:
    """BUG-14：把移走的檔搬回原位，不覆蓋期間出現的新 dest；
    若 dest 已被他人重建，disp 依內容決定刪除（仍為預期舊版）或保留為衝突副本。"""
    try:
        _link_no_clobber(disp, dest)
    except FileExistsError:
        _finalize_displaced(disp, dest, expected, archive)
        _fsync_dir(dest.parent)
        return
    _fsync_dir(dest.parent)  # 先確認搬回的名稱已持久，才刪除 disp
    disp.unlink()
    _fsync_dir(dest.parent)


def _install_no_clobber(staged: Path, dest: Path, expected_old: Optional[bytes], disp: Path,
                        archive: Optional[Path] = None) -> None:
    """BUG-14 方案 A：以「移走 → 驗證 → 不覆蓋安裝」取代直接 os.replace，
    使用者在檢查與替換之間的存檔（原地寫入、原子改名儲存、經已開啟控制代碼寫入）都不會被覆蓋。

    expected_old 為 None 表示原本沒有檔案：直接以 os.link 不覆蓋安裝，使用者先建立則放棄。
    內容不符或使用者在空檔建立新檔時拋 VectorClockConflictError("portable_file_changed")，使用者版本保留。
    Windows 上目標被開啟時，移走會拋 PermissionError（目標未被移動，可安全延後重試）。"""
    if dest.is_symlink():
        raise RuntimeError("refuse symlink target")
    if expected_old is None:
        try:
            _link_no_clobber(staged, dest)
        except FileExistsError:
            raise VectorClockConflictError("portable_file_changed") from None
        _fsync_dir(dest.parent)
        return
    # 1. 移走：之後 dest 路徑暫時不存在（實測 p50 約 0.4–0.7 ms）
    _retry_on_permission_error(lambda: os.replace(str(dest), str(disp)))
    try:
        # DUR-01：disp 的檔名先持久，斷電後 pending 恢復一定找得到舊內容
        _fsync_dir(dest.parent)
        # 2. 驗證：移走的必須仍是預期的舊版（同一路徑被原子改名儲存或原地改寫都會不符）
        if disp.is_symlink() or disp.read_bytes() != expected_old:
            _restore_displaced(disp, dest, expected_old, archive)
            raise VectorClockConflictError("portable_file_changed")
        # 3. 不覆蓋安裝：空檔期間使用者建立了新檔 → 保留使用者檔
        try:
            _link_no_clobber(staged, dest)
        except FileExistsError:
            _finalize_displaced(disp, dest, expected_old, archive)
            _fsync_dir(dest.parent)
            raise VectorClockConflictError("portable_file_changed") from None
        _fsync_dir(dest.parent)  # 先確認新檔名已持久，才處理（搬走／刪除）disp
    except VectorClockConflictError:
        raise
    except BaseException:
        # 其他失敗（例如檔案系統不支援 link）：盡力把舊檔搬回，再拋出原錯誤
        if disp.exists() and not dest.exists():
            try:
                _restore_displaced(disp, dest, expected_old, archive)
            except OSError:
                pass  # 搬回失敗時 disp 仍在，pending 恢復流程會處理
        raise
    # 4. 收尾：移走期間經已開啟控制代碼寫入的內容會落在 disp，保留為衝突副本或搬到保留區，不刪除
    _finalize_displaced(disp, dest, expected_old, archive)
    _fsync_dir(dest.parent)


def _remove_no_clobber(dest: Path, expected: bytes, disp: Path, archive: Optional[Path] = None) -> None:
    """BUG-14：回滾刪除剛安裝的新檔時，同樣先移走再驗證，避免刪掉使用者在其後的修改。"""
    if dest.is_symlink():
        raise VectorClockConflictError("portable_rollback_changed")
    _retry_on_permission_error(lambda: os.replace(str(dest), str(disp)))
    try:
        _fsync_dir(dest.parent)
        ok = not disp.is_symlink() and disp.read_bytes() == expected
    except BaseException:
        _restore_displaced(disp, dest, expected, archive)
        raise
    if not ok:
        _restore_displaced(disp, dest, expected, archive)
        raise VectorClockConflictError("portable_rollback_changed")
    _finalize_displaced(disp, dest, expected, archive)
    _fsync_dir(dest.parent)


@contextmanager
def _staged_portable_write(target: Path, data: bytes):
    """先在鎖外完整寫好同目錄暫存檔，臨界區只執行原子替換。"""
    if target.is_symlink():
        raise ValueError("target is a symlink")
    _mkdir_durable(target.parent)
    fd, name = tempfile.mkstemp(prefix=f".{target.name}.mesh-portable-", suffix=".tmp", dir=str(target.parent))
    staged = Path(name)
    try:
        with os.fdopen(fd, "wb") as out:
            fd = -1
            out.write(data)
            out.flush()
            # DUR-01：暫存檔內容在鎖外先落盤，臨界區只做替換（＋目錄 fsync）
            _fsync_fd(out.fileno())
        def commit():
            _atomic_write_bytes(target, _PreparedPortableWrite(staged))
        commit.staged = staged  # BUG-14：供不覆蓋安裝直接使用暫存檔
        yield commit
    finally:
        if fd >= 0:
            os.close(fd)
        staged.unlink(missing_ok=True)


def _cleanup_stale_portable_tmp(path: Path) -> None:
    """只清除本程式命名、距最後變更超過一天的暫存檔。"""
    name = path.name
    if not name.startswith(".") or ".mesh-portable-" not in name or not name.endswith(".tmp"):
        return
    try:
        if not path.is_symlink() and path.is_file() and time.time() - path.stat().st_mtime > 86400:
            path.unlink()
    except OSError:
        pass


def _is_excluded_part(part: str) -> bool:
    return (
        part.startswith(".")
        or part in {".git", "__pycache__", "node_modules", ".venv", "venv", "_backups", "open-design", "conf"}
        or part in _EXCLUDED_FILENAMES
        or part.endswith((".pyc", ".pyo", ".log", ".err", ".pid", ".key"))
        or ".bak" in part
        or ".sync-conflict-" in part
    )


def _is_portable_rel_path(rel_posix: str, *, include_skills: bool = False) -> bool:
    if rel_posix in _EXCLUDED_REL_PATHS:
        return False
    parts = rel_posix.split("/")
    if any(_is_excluded_part(p) for p in parts):
        return False
    if include_skills and parts[0] == "skills":
        return len(parts) >= 3
    if rel_posix in _PORTABLE_TOP_FILES or rel_posix in _PORTABLE_MEMORY_FILES:
        return True
    if parts[0] in _PORTABLE_PREFIX_DIRS:
        return Path(rel_posix).suffix.casefold() in _PORTABLE_ALLOWED_SUFFIXES
    return False


def _normalize_portable_bytes_for_sync(rel_posix: str, raw: bytes) -> bytes:
    """以 LF 及本機區塊佔位符統一 Markdown 的雜湊、基準與三方合併輸入。"""
    if not rel_posix.lower().endswith(".md"):
        return raw
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _LOCAL_PATHS_BLOCK_RE.sub(_LOCAL_PATHS_PLACEHOLDER, text).encode("utf-8")


def _restore_local_paths_block(
    rel_posix: str,
    merged_or_remote_bytes: bytes,
    local_original_bytes: Optional[bytes],
) -> bytes:
    """寫入同步後的 Markdown 前，還原本機既有的 LOCAL_DEVICE_PATHS 區塊（若本機原無則保留空佔位以免覆寫）。"""
    if not rel_posix.lower().endswith(".md"):
        return merged_or_remote_bytes
    try:
        target_text = merged_or_remote_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return merged_or_remote_bytes

    local_block: Optional[str] = None
    if local_original_bytes is not None:
        try:
            m_local = _LOCAL_PATHS_BLOCK_RE.search(local_original_bytes.decode("utf-8"))
            if m_local:
                local_block = m_local.group(0)
        except UnicodeDecodeError:
            local_block = None

    if local_block is not None:
        if _LOCAL_PATHS_BLOCK_RE.search(target_text):
            updated = _LOCAL_PATHS_BLOCK_RE.sub(lambda _m: local_block, target_text)
        else:
            sep = "" if (not target_text or target_text.endswith("\n\n")) else ("\n" if target_text.endswith("\n") else "\n\n")
            updated = target_text + sep + local_block + "\n"
        return updated.encode("utf-8")

    if _LOCAL_PATHS_BLOCK_RE.search(target_text):
        return _LOCAL_PATHS_BLOCK_RE.sub(_LOCAL_PATHS_PLACEHOLDER, target_text).encode("utf-8")
    return merged_or_remote_bytes


def _compare_vector_clocks(vc_local: Mapping[str, int], vc_remote: Mapping[str, int]) -> str:
    """比較兩個 Vector Clock 因果順序：equal / local_newer / remote_newer / concurrent。"""
    if not vc_local and not vc_remote:
        return "concurrent"
    all_keys = set(vc_local.keys()) | set(vc_remote.keys())
    l_ge_r = all(int(vc_local.get(k, 0)) >= int(vc_remote.get(k, 0)) for k in all_keys)
    r_ge_l = all(int(vc_remote.get(k, 0)) >= int(vc_local.get(k, 0)) for k in all_keys)
    if l_ge_r and r_ge_l:
        return "equal"
    if l_ge_r:
        return "local_newer"
    if r_ge_l:
        return "remote_newer"
    return "concurrent"


def _merge_vector_clocks(vc_a: Mapping[str, int], vc_b: Mapping[str, int], bump_fp: str) -> dict[str, int]:
    merged: dict[str, int] = {}
    for k in set(vc_a.keys()) | set(vc_b.keys()):
        merged[k] = max(int(vc_a.get(k, 0)), int(vc_b.get(k, 0)))
    merged[bump_fp] = int(merged.get(bump_fp, 0)) + 1
    return merged


class MeshDaemon:
    EXCLUDED_SKILLS = {"open-design", "_backups", ".git", "__pycache__"}
    IGNORE_FILE_PATTERNS = {".DS_Store", "Thumbs.db"}
    MAX_SKILL_PACKAGE_BYTES = 15 * 1024 * 1024

    def __init__(
        self,
        cluster_token=None,
        security_root=None,
        memory_root=None,
        skills_root=None,
        discovery_port=DEFAULT_DISCOVERY_PORT,
        sync_port=DEFAULT_SYNC_PORT,
        local_fingerprint=None,
        pairing_mgr=None,
        agents_root=None,
        key_id: Optional[str] = None,
        auto_approve_same_key: bool = False,
        exclude_clock: Optional[Callable[[], float]] = None,
    ):
        self.security_root = security_root or (Path.home() / ".agents" / "security")
        self.memory_root = memory_root or (Path.home() / ".agents" / "memory")
        self.skills_root = skills_root or (Path.home() / ".agents" / "skills")
        self.agents_root = Path(agents_root).resolve() if agents_root else self.memory_root.parent.resolve()
        self.key_id = key_id
        # 舊參數保留介面相容，但不能繞過人工配對。
        self.auto_approve_same_key = False
        # 心跳同步：本機資料狀態摘要（由服務層設定），以及最近偵測到的舊協定設備 {ip: 時間}
        self.local_state = ""
        self.outdated_peers: dict[str, float] = {}

        base_scope = key_id if key_id else "default"
        self.sync_base_dir = self.memory_root / "sync_base" / base_scope
        self.vector_clock_file = self.memory_root / f"sync_vectors_{base_scope}.json"
        # FEAT-170：已壓縮事件 ID 雜湊集合；送出與接收都依此攔截，避免回填
        self.compacted = CompactedSet(Path(self.memory_root))
        self.sync_exclude = SyncExcludeManager(self.agents_root, clock=exclude_clock)
        self._applying_skills_lock = threading.Lock()
        self._applying_skills_counts: Dict[str, int] = {}
        self._applying_skills: set[str] = set()

        self.cluster_token = cluster_token or get_cluster_token(self.security_root)
        if cluster_token is not None and self.cluster_token == hashlib.sha256(b"agent_mesh_sovereign_cluster_v1").digest():
            print(tr("警告：仍使用舊版預設集群金鑰，請在各裝置安全遷移並重新配對。", "Warning: still using the legacy default cluster key; migrate safely and re-pair on every device."), file=sys.stderr)
        self.discovery_port = discovery_port
        self.sync_port = sync_port

        if pairing_mgr is not None:
            self.pairing_mgr = pairing_mgr
        else:
            self.pairing_mgr = DevicePairingManager(
                security_root=self.security_root,
                local_fingerprint=local_fingerprint,
            )
        self.journal_mgr = JournalManager(memory_root=self.memory_root, device_id=self.pairing_mgr.local_fingerprint)
        self.replay_engine = ReplayEngine(memory_root=self.memory_root)
        self.transport = SecureTransport(self.pairing_mgr, self.cluster_token)

        self.seen_nonces = set()
        self.is_running = False
        self._serve_once_mode = False
        self._server_sock = None
        self._udp_sock = None
        self._threads = []
        self._last_sync_times = {}
        self.last_sync_stats: Dict[str, Any] = self._empty_stats()
        self._server_conn_lock = threading.Lock()  # ARCH-01：start() 路徑連線序列化
        self._server_generation = 0  # ARCH-02：每次 start() 遞增，舊世代的排隊連線不得開始同步
        self._server_sock_lock = threading.Lock()  # ARCH-02：保護 _server_sock 的建立／發布／關閉
        self._server_pending = threading.BoundedSemaphore(16)  # ARCH-02：start() 路徑排隊／處理中連線上限
        # BUG-13：掃描結果與打包略過清單改為「每個執行緒各一份」。MeshDaemon 的 TCP 伺服器對每個連線開獨立執行緒，
        # 原本的 daemon 層級共用狀態會被並行掃描互相清空；不用鎖序列化整個同步，因為兩台設備同時互相同步時
        # 各自持鎖去連對方會互相死結。對外的 last_sync_stats 只在掃描／失敗記錄時以小鎖整組原子發布。
        self._scan_tls = threading.local()
        self._stats_publish_lock = threading.Lock()
        self.last_sync_error: Optional[str] = None
        # OPT-05: 記憶體內清單雜湊與 journal 行數快取（不寫入同步目錄）
        self._cache_lock = threading.Lock()
        self._force_manifest_rescan = False
        # (size, mtime_ns, (st_dev, st_ino), 行數, 快取命中次數)
        self._journal_line_cache: dict[str, tuple[int, int, tuple[int, int], int, int]] = {}

    # 本機進度回呼（stage, done, total）；預設 None，完全不影響同步協定與資料。
    progress_cb = None

    def _emit_progress(self, stage: str, done: Any = None, total: Any = None) -> None:
        cb = getattr(self, "progress_cb", None)
        if cb is None:
            return
        try:
            cb(stage, done, total)
        except Exception:
            pass  # 進度顯示出錯絕不能影響同步

    @staticmethod
    def _empty_stats() -> Dict[str, Any]:
        return {
            "incoming_events": 0,
            "outgoing_events": 0,
            "incoming_skills": 0,
            "outgoing_skills": 0,
            "incoming_portable": 0,
            "outgoing_portable": 0,
            "outgoing_portable_applied": 0,
            "outgoing_portable_failed": 0,
            "outgoing_portable_deferred": 0,
            "outgoing_portable_unverified": 0,
            "source_unreadable": 0,
            "source_unreadable_files": [],
            "source_unreadable_truncated": False,
            "source_scan_at": None,
            "merged_auto": 0,
            "conflicts": [],
            "conflict_copies": [],
            "excluded_skills": 0,
            "tombstoned_skills": 0,
            "exclude_config_error": "",
            "exclude_warning": "",
        }

    def _retry_file(self) -> Path:
        scope = hashlib.sha256(str(self.key_id or "default").encode()).hexdigest()[:16]
        return self.memory_root / f".sync_retry_{scope}.json"

    def _read_retry_state(self) -> dict[str, Any]:
        path = self._retry_file()
        with journal_append_lock(path):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else {}
            except FileNotFoundError:
                return {}

    def _record_retry_result(self, peer: str, paths: Mapping[str, str], failures: list[dict[str, str]]) -> None:
        """只保存路徑雜湊與公開狀態；檔案鎖避免多行程覆蓋彼此的重試資料。"""
        path = self._retry_file()
        failure_by_hash = {f["path_hash"]: f for f in failures}
        with journal_append_lock(path):
            try:
                state = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(state, dict):
                    raise ValueError("invalid retry state")
            except FileNotFoundError:
                state = {}
            records = state.setdefault(peer.upper(), {})
            now = time.time()
            for path_hash, content_hash in paths.items():
                failure = failure_by_hash.get(path_hash)
                if failure is None:
                    records.pop(path_hash, None)
                    continue
                previous = records.get(path_hash, {})
                attempt = min(int(previous.get("attempt", 0)) + 1, 8) if previous.get("sha256") == content_hash else 1
                records[path_hash] = {"sha256": content_hash, "attempt": attempt,
                                      "retry_after": now + min(3600, 60 * (2 ** (attempt - 1))),
                                      "stage": failure["stage"], "error_type": failure["error_type"]}
            _atomic_write_bytes(path, json.dumps(state, ensure_ascii=True, sort_keys=True).encode())

    def ensure_observations_exported(self) -> int:
        db_file = self.memory_root / "memory.db"
        if db_file.exists():
            try:
                return self.journal_mgr.export_observations_to_journal(db_file)
            except Exception:
                pass
        return 0

    def _contains_secret(self, raw_bytes: bytes) -> bool:
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return False
        try:
            if str(self.agents_root) not in sys.path:
                sys.path.insert(0, str(self.agents_root))
            from memory.privacy_guard import contains_secret_pattern  # type: ignore

            if contains_secret_pattern(text):
                return True
        except Exception:
            pass
        return any(p.search(text) for p in _FALLBACK_SECRET_PATTERNS)

    def _redact_journal_line(self, line: str) -> str:
        try:
            if str(self.agents_root) not in sys.path:
                sys.path.insert(0, str(self.agents_root))
            from memory.privacy_guard import redact_sensitive_text  # type: ignore

            sanitized, _ = redact_sensitive_text(line)
            return sanitized
        except Exception:
            sanitized = line
            for p in _FALLBACK_SECRET_PATTERNS:
                sanitized = p.sub("[REDACTED:SECRET]", sanitized)
            return sanitized

    def _load_vector_clocks(self) -> dict[str, dict[str, Any]]:
        """檔案不存在才視為空；讀取錯誤和損毀不可重設既有水位。"""
        if self.vector_clock_file.is_symlink():
            raise RuntimeError(tr("vector clock 為符號連結", "vector clock is a symlink"))
        try:
            text = _read_vector_clock_with_retry(self.vector_clock_file)
        except FileNotFoundError:
            if self.vector_clock_file.with_name("." + self.vector_clock_file.name + ".corrupt").exists():
                raise VectorClockCorruptError("vector_clock_corrupt") from None
            return {}
        except UnicodeDecodeError:
            try:
                self._backup_corrupt_vector_clocks()
            except OSError:
                pass  # 原檔未修改；仍以固定代碼告知損毀
            raise VectorClockCorruptError("vector_clock_corrupt") from None
        try:
            data = json.loads(text, object_pairs_hook=_unique_json_object)
            if not isinstance(data, dict):
                raise ValueError(tr("vector clock 格式錯誤", "vector clock format error"))
            for rel, record in data.items():
                if not isinstance(rel, str) or not isinstance(record, dict):
                    raise ValueError(tr("vector clock 記錄損毀", "vector clock record corrupted"))
                vc = record.get("vc")
                if (not isinstance(record.get("sha256"), str) or not isinstance(vc, dict)
                    or any(not isinstance(k, str) or not k or type(v) is not int or v < 0 for k, v in vc.items())):
                    raise ValueError(tr("vector clock 水位損毀", "vector clock watermark corrupted"))
            return data
        except (ValueError, TypeError):
            try:
                self._backup_corrupt_vector_clocks()
            except OSError:
                pass
            raise VectorClockCorruptError("vector_clock_corrupt") from None

    def _backup_corrupt_vector_clocks(self) -> None:
        """保留每份不同的損毀內容；無法確認水位時禁止自動重建。"""
        raw = self.vector_clock_file.read_bytes()
        base = self.vector_clock_file.with_name("." + self.vector_clock_file.name + ".corrupt")
        for attempt in range(3):
            backup = base if attempt == 0 else base.with_name(base.name + "." + uuid.uuid4().hex)
            try:
                fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                if not backup.is_symlink() and backup.read_bytes() == raw:
                    return
                continue
            try:
                with os.fdopen(fd, "wb") as out:
                    fd = -1
                    out.write(raw)
                    out.flush()
                    _fsync_fd(out.fileno(), full=True)  # DUR-01：損毀證據在任何後續動作前先落盤
                _fsync_dir(backup.parent)
            except BaseException:
                backup.unlink(missing_ok=True)
                raise
            finally:
                if fd >= 0:
                    os.close(fd)
            return
        raise FileExistsError(tr("無法建立損毀時鐘備份", "Could not back up the corrupted clock"))

    def _save_vector_clocks(self, clocks: Mapping[str, Any], *, must_exist: bool = False) -> None:
        if must_exist and not self.vector_clock_file.is_file():
            raise FileNotFoundError(tr("vector clock 在更新期間消失", "vector clock disappeared during update"))
        encoded = json.dumps(clocks, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
        _atomic_write_bytes(self.vector_clock_file, encoded)

    def _recover_pending_clocks(self, clocks: dict, on_unreadable=None) -> set[str]:
        """持有時鐘鎖時，依磁碟內容完成或撤銷中斷的寫入。"""
        # 專屬名稱讓時鐘寫入中斷留下的暫存檔可以安全辨識及回收。
        clock_prefix = f".{self.vector_clock_file.name}.mesh-clock-"
        if self.vector_clock_file.parent.is_dir():
            for temp in self.vector_clock_file.parent.iterdir():
                if temp.name.startswith(clock_prefix) and temp.name.endswith('.tmp'):
                    try:
                        if not temp.is_symlink() and temp.is_file() and time.time() - temp.stat().st_mtime > 86400:
                            temp.unlink()
                    except OSError:
                        pass
        dirty = False
        unreadable = set()
        for rel, record in list(clocks.items()):
            pending = record.get("pending")
            if pending is None:
                continue
            if (not _is_portable_rel_path(rel, include_skills=True) or not isinstance(pending, dict)
                    or not isinstance(pending.get("sha256"), str) or not isinstance(pending.get("vc"), dict)
                    or any(not isinstance(k, str) or not k or type(v) is not int or v < 0
                           for k, v in pending["vc"].items())
                    or type(pending.get("previous_missing")) is not bool):
                raise VectorClockCorruptError("vector_clock_corrupt")
            unresolved = (self.skills_root / rel.removeprefix("skills/")
                          if rel.startswith("skills/") else self.agents_root / rel)
            path = None
            try:
                root = self.skills_root.resolve() if rel.startswith("skills/") else self.agents_root.resolve()
                path = unresolved.resolve()
                if unresolved.is_symlink() or not path.is_relative_to(root):
                    raise VectorClockConflictError("portable_file_changed")
                if path.is_symlink():
                    raise VectorClockConflictError("portable_file_changed")
                self._recover_displaced(rel, path, record, pending)
                raw = path.read_bytes()
                actual = hashlib.sha256(_normalize_portable_bytes_for_sync(rel, raw)).hexdigest()[:16]
            except FileNotFoundError:
                actual = None
            except OSError as exc:
                # 不能判定檔案狀態：保留原 pending，其他檔案仍可處理。
                unreadable.add(rel)
                if on_unreadable is not None:
                    on_unreadable(rel, exc)
                continue
            if actual == pending["sha256"]:
                clocks[rel] = {"sha256": pending["sha256"], "vc": pending["vc"]}
            elif pending["previous_missing"]:
                del clocks[rel]
            else:
                clocks[rel] = {"sha256": record["sha256"], "vc": record["vc"]}
            dirty = True
            # 僅清除本程式專用、已超時的暫存檔，避免碰到進行中的寫入。
            if path is not None:
                prefix = f".{path.name}.mesh-portable-"
                try:
                    for temp in path.parent.iterdir() if path.parent.is_dir() else ():
                        if temp.name.startswith(prefix):
                            _cleanup_stale_portable_tmp(temp)
                except OSError:
                    pass  # 暫存檔清理失敗不改變已判定的 pending 狀態
        if dirty:
            self._save_vector_clocks(clocks, must_exist=True)
        return unreadable

    @property
    def _displaced_archive(self) -> Path:
        """BUG-14：被移走舊檔的保留區（與同步根目錄同一檔案系統；保留 7 天）。"""
        return self.memory_root / "backups" / "displaced"

    def _recover_displaced(self, rel: str, path: Path, record: Mapping[str, Any], pending: Mapping[str, Any]) -> None:
        """BUG-14：持有時鐘鎖時處理崩潰遺留的移走檔（disp 存在 ⇒ pending 存在）。
        - 目標不存在（崩潰於移走後、安裝前）：不覆蓋地搬回，之後依磁碟內容照常判定 pending。
        - 目標存在（崩潰於安裝後、刪除前，或使用者在空檔建立了新檔）：disp 若是預期舊版或本次新版就刪除，
          否則（含移走期間被寫入的內容）保留為本機衝突副本。
        I/O 失敗拋出 OSError，呼叫端保留 pending 並記為不可讀，下次再處理。"""
        disp = _disp_path(path, pending["sha256"])
        if disp.is_symlink() or not disp.exists():
            return
        try:
            _link_no_clobber(disp, path)
        except FileExistsError:
            raw = disp.read_bytes()
            sha = hashlib.sha256(_normalize_portable_bytes_for_sync(rel, raw)).hexdigest()[:16]
            if sha in (record.get("sha256"), pending["sha256"]):
                _finalize_displaced(disp, path, raw, self._displaced_archive)
            else:
                _preserve_displaced(disp, path)
            _fsync_dir(path.parent)
            return
        _fsync_dir(path.parent)  # 先確認搬回的名稱已持久，才刪除 disp
        disp.unlink()
        _fsync_dir(path.parent)

    def _scan_state(self) -> dict[str, Any]:
        """目前執行緒的來源掃描狀態；尚未掃描過就建立空狀態。"""
        st = getattr(self._scan_tls, "state", None)
        if st is None:
            st = self._new_scan_state()
            self._scan_tls.state = st
        return st

    @staticmethod
    def _new_scan_state() -> dict[str, Any]:
        return {"seen": set(), "files": [], "scan_at": None}

    def thread_scan_result(self) -> Optional[dict[str, Any]]:
        """目前執行緒最近一次掃描的來源不可讀結果（去敏）；此執行緒尚未掃描過則回傳 None。"""
        st = getattr(self._scan_tls, "state", None)
        if st is None:
            return None
        return self._scan_snapshot(st)

    @staticmethod
    def _scan_snapshot(st: Mapping[str, Any]) -> dict[str, Any]:
        files = list(st["files"])
        total = len(st["seen"])
        return {"source_unreadable": total, "source_unreadable_files": files,
                "source_unreadable_truncated": total > len(files), "source_scan_at": st["scan_at"]}

    def _publish_scan_state(self, st: Mapping[str, Any]) -> None:
        """把目前執行緒的掃描結果整組發布到對外的 last_sync_stats（小鎖、整組更新，避免出現計數與清單不一致的中間狀態）。"""
        snap = self._scan_snapshot(st)
        with self._stats_publish_lock:
            self.last_sync_stats.update(snap)

    @property
    def _last_package_skipped_paths(self) -> set[str]:
        """打包時被略過的路徑；每個執行緒各一份，避免並行打包互相重設。"""
        paths = getattr(self._scan_tls, "skipped_paths", None)
        if paths is None:
            paths = set()
            self._scan_tls.skipped_paths = paths
        return paths

    @_last_package_skipped_paths.setter
    def _last_package_skipped_paths(self, value: set[str]) -> None:
        self._scan_tls.skipped_paths = value

    def _record_source_failure(self, rel: str, exc: OSError) -> None:
        if isinstance(exc, FileNotFoundError):
            return
        path_hash = hashlib.sha256(rel.encode("utf-8", errors="surrogatepass")).hexdigest()
        st = self._scan_state()
        if path_hash in st["seen"]:
            return
        st["seen"].add(path_hash)
        if len(st["files"]) < 100:
            st["files"].append({"path_hash": path_hash,
                "error_type": "PermissionError" if isinstance(exc, PermissionError) else "OSError"})
        self._publish_scan_state(st)

    def _compute_skill_hash(self, skill_dir: Path) -> str:
        files_meta = []
        try:
            for root, dirs, files in os.walk(skill_dir):
                dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__") and not d.startswith(".")]
                for f in files:
                    if f in self.IGNORE_FILE_PATTERNS or f.startswith("._") or f.endswith(".pyc") or ".sync-conflict-" in f:
                        continue
                    full_path = Path(root) / f
                    rel_path = full_path.relative_to(skill_dir).as_posix()
                    try:
                        sz = full_path.stat().st_size
                        if sz > 10 * 1024 * 1024:
                            h = f"{sz}_{full_path.stat().st_mtime}"
                        else:
                            h = hashlib.sha256(full_path.read_bytes()).hexdigest()[:8]
                        files_meta.append(f"{rel_path}:{h}")
                    except OSError:
                        pass
        except Exception:
            return "error"
        if not files_meta:
            return "empty"
        files_meta.sort()
        return hashlib.sha256("|".join(files_meta).encode()).hexdigest()[:12]

    def _is_rel_sync_excluded(self, rel_posix: str) -> bool:
        return self.sync_exclude.is_rel_excluded(rel_posix)

    def _clear_skill_sync_state(self, skill_name: str) -> None:
        """D74：標記技能時先備份至 conf 同層 backups/，再以既有有鎖機制清除向量時鐘與合併基準。"""
        with self.sync_exclude._lock:
            self.sync_exclude.reload_if_changed()
            if self.sync_exclude._skills_paused:
                return
            if skill_name not in self.sync_exclude.tombstoned_skills or (self.skills_root / skill_name).is_dir():
                return
        prefix = f"skills/{skill_name}/"
        exact = f"skills/{skill_name}"
        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_dir = self.agents_root / "backups" / f"tombstone-{ts}"
        with journal_append_lock(self.vector_clock_file):
            clocks = self._load_vector_clocks()
            removed_vc: Dict[str, Any] = {}
            for k in list(clocks.keys()):
                if k == "__pending__" and isinstance(clocks[k], dict):
                    pend = clocks[k]
                    for pk in list(pend.keys()):
                        if pk == exact or pk.startswith(prefix):
                            removed_vc[f"__pending__/{pk}"] = pend.pop(pk)
                elif k == exact or k.startswith(prefix):
                    removed_vc[k] = clocks.pop(k)
            if removed_vc:
                backup_dir.mkdir(parents=True, exist_ok=True)
                _atomic_write_bytes(
                    backup_dir / f"{skill_name}_vector_clocks.json",
                    json.dumps(removed_vc, ensure_ascii=False, indent=2).encode("utf-8"),
                )
                self._save_vector_clocks(clocks, must_exist=self.vector_clock_file.exists())

        skill_base_dir = self.sync_base_dir / "skills" / skill_name
        if skill_base_dir.exists():
            dest_base = backup_dir / "sync_base" / "skills" / skill_name
            try:
                dest_base.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(skill_base_dir, dest_base, dirs_exist_ok=True)
            except OSError:
                self.sync_exclude.last_warning = f"tombstone_base_backup_failed:{skill_name}"
                return
            shutil.rmtree(skill_base_dir, ignore_errors=True)

    @staticmethod
    def _skill_name_from_rel(rel_posix: str) -> Optional[str]:
        norm = rel_posix.replace("\\", "/").lstrip("./")
        if norm.startswith("skills/"):
            parts = norm.split("/", 2)
            if len(parts) >= 2 and parts[1]:
                return parts[1]
        return None

    @contextlib.contextmanager
    def _mark_skills_applying(self, skill_names: Any):
        """D78：批次有鎖記錄正在被套用／解包的技能，確保結束（含例外）必移除。"""
        with contextlib.ExitStack() as stack:
            for s in sorted(set(skill_names)):
                if s:
                    stack.enter_context(self._mark_skill_applying(s))
            yield

    @contextlib.contextmanager
    def _mark_skill_applying(self, skill_name: Optional[str]):
        """D78：有鎖記錄正在被套用／解包的技能，確保結束（含例外）必移除。"""
        if not skill_name:
            yield
            return
        with self._applying_skills_lock:
            self._applying_skills_counts[skill_name] = self._applying_skills_counts.get(skill_name, 0) + 1
            self._applying_skills = set(self._applying_skills_counts.keys())
        try:
            yield
        finally:
            with self._applying_skills_lock:
                cur = self._applying_skills_counts.get(skill_name, 0) - 1
                if cur <= 0:
                    self._applying_skills_counts.pop(skill_name, None)
                else:
                    self._applying_skills_counts[skill_name] = cur
                self._applying_skills = set(self._applying_skills_counts.keys())

    def _snapshot_applying_skills(self) -> set[str]:
        with self._applying_skills_lock:
            return set(self._applying_skills_counts.keys())

    def _refresh_sync_exclude_and_tombstones(self) -> None:
        self.sync_exclude.advance_tombstones(
            self.skills_root,
            builtin_excluded=self.EXCLUDED_SKILLS,
            applying_skills=self._snapshot_applying_skills(),
            on_tombstone=self._clear_skill_sync_state,
        )
        if not self.sync_exclude._skills_paused:
            for s_name in self.sync_exclude.tombstoned_skills:
                try:
                    self._clear_skill_sync_state(s_name)
                except Exception:
                    self.sync_exclude.last_warning = f"tombstone_cleanup_failed:{s_name}"
        self.last_sync_stats["excluded_skills"] = len(self.sync_exclude.excluded_skills)
        self.last_sync_stats["tombstoned_skills"] = len(self.sync_exclude.tombstoned_skills)
        self.last_sync_stats["exclude_config_error"] = self.sync_exclude.last_config_error
        self.last_sync_stats["exclude_warning"] = self.sync_exclude.last_warning

    def _get_local_skills_manifest(self) -> dict[str, str]:
        if not self.skills_root.exists():
            return {}
        manifest = {}
        for d in self.skills_root.iterdir():
            if (d.is_dir() or (d.is_symlink() and d.exists())) and d.name not in self.EXCLUDED_SKILLS:
                if self.sync_exclude.is_skill_excluded(d.name):
                    continue
                manifest[d.name] = self._compute_skill_hash(d)
        return manifest

    def _get_local_portable_manifest(self, *, include_skills: bool = True) -> dict[str, dict[str, Any]]:
        """收集可攜檔案清單並同步更新本地 Vector Clock。"""
        scan_state = self._new_scan_state()
        self._scan_tls.state = scan_state
        self._publish_scan_state(scan_state)
        def record_failure(rel: str, exc: OSError) -> None:
            self._record_source_failure(rel, exc)

        try:
            root_stat = self.agents_root.stat()
        except OSError as exc:
            record_failure(".", exc)
            scan_state["scan_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            self._publish_scan_state(scan_state)
            return {}
        if not stat.S_ISDIR(root_stat.st_mode):
            return {}
        # 即使崩潰發生在時鐘轉正之後，下一次掃描也能清掉過期暫存檔。
        try:
            for candidate in self.agents_root.iterdir():
                _cleanup_stale_portable_tmp(candidate)
        except OSError as exc:
            record_failure(".", exc)
        # BUG-14：pending 恢復（含把崩潰遺留的 disp 搬回原位）必須在收集掃描目標之前，
        # 否則被搬回的頂層檔案不會出現在這次清單中。
        pending = {}
        local_fp = self.pairing_mgr.local_fingerprint.upper()
        with journal_append_lock(self.vector_clock_file):
            expected_clocks = self._load_vector_clocks()
            blocked_pending = self._recover_pending_clocks(expected_clocks, record_failure)
        manifest: dict[str, dict[str, Any]] = {}
        targets: list[Path] = []
        for top in _PORTABLE_TOP_FILES:
            p = self.agents_root / top
            try:
                if stat.S_ISREG(p.lstat().st_mode): targets.append(p)
            except OSError as exc:
                record_failure(top, exc)
        for mem_rel in _PORTABLE_MEMORY_FILES:
            p = self.agents_root / mem_rel
            try:
                if stat.S_ISREG(p.lstat().st_mode): targets.append(p)
            except OSError as exc:
                record_failure(mem_rel, exc)
        prefixes = (("skills",) + _PORTABLE_PREFIX_DIRS) if include_skills else _PORTABLE_PREFIX_DIRS
        for prefix in prefixes:
            d = self.skills_root if prefix == "skills" else (self.agents_root / prefix)
            try:
                if stat.S_ISDIR(d.lstat().st_mode): targets.append(d)
            except OSError as exc:
                record_failure(prefix, exc)


        def _record_entry(rel: str, sha: str, mtime_sec: int, fp: Path, signature: tuple) -> None:
            pending[rel] = (sha, mtime_sec, fp, signature)

        def _process_portable_file(rel: str, fp: Path, *, force: bool = False) -> None:
            if not _is_portable_rel_path(rel, include_skills=include_skills) or self._is_rel_sync_excluded(rel):
                return
            if rel in blocked_pending:
                return
            try:
                st = fp.stat()
            except OSError as exc:
                record_failure(rel, exc)
                return
            signature = _cache_file_signature(st)
            key = (str(self.agents_root), rel)
            cached = None if (self._force_manifest_rescan or force) else _shared_cache_get(_shared_manifest_cache, key)
            if cached is not None and cached[0] == signature:
                if cached[2]:
                    return
                # 快取信任期內不重讀；若對端需要此檔，打包讀取失敗時再記錄。
                _record_entry(rel, cached[1], int(st.st_mtime), fp, signature)
                return
            token = _cache_begin(_shared_manifest_cache, key)
            try:
                try:
                    raw = fp.read_bytes()
                except OSError as exc:
                    record_failure(rel, exc)
                    return
                secret = self._contains_secret(raw)
                sha = "" if secret else hashlib.sha256(_normalize_portable_bytes_for_sync(rel, raw)).hexdigest()[:16]
                try:
                    stable_after_read = _cache_file_signature(fp.stat()) == signature
                    if stable_after_read and _cache_signature_settled(st):
                        _shared_cache_put(_shared_manifest_cache, key, (signature, sha, secret), token)
                except OSError:
                    stable_after_read = False
                if secret and not stable_after_read:
                    _record_entry(rel, sha, int(st.st_mtime), fp, signature)
                    return
                if not secret:
                    _record_entry(rel, sha, int(st.st_mtime), fp, signature)
            finally:
                _cache_end(_shared_manifest_cache, key, token)

        for entry in targets:
            if entry.is_file():
                rel = entry.relative_to(self.agents_root).as_posix()
                _process_portable_file(rel, entry)
                continue
            base_root = self.agents_root if entry != self.skills_root else self.skills_root.parent
            def on_walk_error(exc):
                try:
                    failed_path = Path(exc.filename)
                    rel = ("skills/" + failed_path.relative_to(self.skills_root).as_posix()
                           if entry == self.skills_root else failed_path.relative_to(base_root).as_posix())
                except (TypeError, ValueError):
                    rel = entry.name
                record_failure(rel, exc)
            for root, dirs, files in os.walk(entry, onerror=on_walk_error):
                dirs[:] = [d for d in dirs if not _is_excluded_part(d) and not (Path(root) / d).is_symlink()]
                for fname in files:
                    fp = Path(root) / fname
                    _cleanup_stale_portable_tmp(fp)
                    if fp.is_symlink():
                        continue
                    rel = ("skills/" + fp.relative_to(self.skills_root).as_posix()) if entry == self.skills_root else fp.relative_to(base_root).as_posix()
                    _process_portable_file(rel, fp)

        # 快照失效時先放鎖再重讀，避免將較舊內容宣稱為較新的修改。
        deadline = time.monotonic() + 5.0
        while True:
            retry = []
            with journal_append_lock(self.vector_clock_file):
                clocks = self._load_vector_clocks()
                blocked_pending.update(self._recover_pending_clocks(clocks, record_failure))
                must_exist = bool(clocks)
                clocks_dirty = False
                for rel, (sha, mtime_sec, fp, signature) in pending.items():
                    if rel in blocked_pending:
                        continue
                    rec = clocks.get(rel)
                    try:
                        stable = not fp.is_symlink() and _cache_file_signature(fp.stat()) == signature
                    except OSError:
                        stable = False
                    if not stable or rec != expected_clocks.get(rel):
                        retry.append((rel, fp, rec))
                        continue
                    if not isinstance(rec, dict) or rec.get("sha256") != sha:
                        prev_vc = dict(rec.get("vc", {})) if isinstance(rec, dict) else {}
                        prev_vc[local_fp] = int(prev_vc.get(local_fp, 0)) + 1
                        clocks[rel] = {"sha256": sha, "vc": prev_vc}
                        clocks_dirty = True
                    manifest[rel] = {"sha256": sha, "mtime": mtime_sec, "vc": clocks[rel]["vc"]}
                if clocks_dirty:
                    self._save_vector_clocks(clocks, must_exist=must_exist)
            if not retry:
                break
            if time.monotonic() >= deadline:
                raise ManifestUnstableError()
            time.sleep(0.01)
            pending = {}
            expected_clocks = {rel: rec for rel, _, rec in retry}
            for rel, fp, _ in retry:
                _process_portable_file(rel, fp, force=True)
                if rel not in pending and rel not in blocked_pending and fp.exists() and hashlib.sha256(rel.encode("utf-8", errors="surrogatepass")).hexdigest() not in scan_state["seen"]:
                    raise ManifestUnstableError()
        scan_state["scan_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._publish_scan_state(scan_state)
        return manifest

    def _update_vector_clock_record(self, rel_posix: str, data: bytes, vc: Mapping[str, int], *, expected_record=_CLOCK_EXPECTED_UNSET, apply=None, rollback=None) -> None:
        if any(not isinstance(k, str) or not k or type(v) is not int or v < 0 for k, v in vc.items()):
            raise ValueError("invalid vector clock")
        new_sha = hashlib.sha256(data).hexdigest()[:16]
        with journal_append_lock(self.vector_clock_file):
            clocks = self._load_vector_clocks()
            blocked_pending = self._recover_pending_clocks(clocks)
            if rel_posix in blocked_pending:
                raise VectorClockConflictError("pending_unreadable")
            must_exist = bool(clocks)
            previous = clocks.get(rel_posix)
            if expected_record is not _CLOCK_EXPECTED_UNSET and previous != expected_record:
                raise VectorClockConflictError("vector_clock_changed")
            if previous and previous.get("sha256") != new_sha and expected_record is _CLOCK_EXPECTED_UNSET:
                raise VectorClockConflictError("vector_clock_changed")
            if previous and previous.get("sha256") == new_sha:
                next_vc = dict(previous.get("vc", {}))
                for device, value in vc.items():
                    next_vc[device] = max(next_vc.get(device, 0), value)
            else:
                next_vc = dict(vc)
            pending_written = False
            final_write_started = False
            try:
                if apply is not None:
                    clocks[rel_posix] = {**(previous or {"sha256": "", "vc": {}}),
                                         "pending": {"sha256": new_sha, "vc": next_vc,
                                                     "previous_missing": previous is None}}
                    self._save_vector_clocks(clocks, must_exist=must_exist)
                    pending_written = True
                    apply()
                clocks[rel_posix] = {"sha256": new_sha, "vc": next_vc}
                final_write_started = True
                self._save_vector_clocks(clocks, must_exist=must_exist or apply is not None)
            except BaseException:
                if apply is not None and final_write_started:
                    # 不變條件：磁碟與時鐘不一致時必須保有 pending 供恢復。
                    # 轉正可能已生效，即使呼叫拋錯也不能再回復目標檔；
                    # 讀回實際狀態，若暫時無法讀取，同樣維持原狀等待重掃。
                    try:
                        observed = self._load_vector_clocks().get(rel_posix)
                    except Exception:
                        observed = None
                    if observed is not None and observed not in (
                        {"sha256": new_sha, "vc": next_vc},
                        {**(previous or {"sha256": "", "vc": {}}),
                         "pending": {"sha256": new_sha, "vc": next_vc,
                                     "previous_missing": previous is None}},
                    ):
                        raise VectorClockConflictError("vector_clock_changed")
                    raise
                if rollback is not None:
                    rollback()
                if pending_written:
                    if previous is None:
                        clocks.pop(rel_posix, None)
                    else:
                        clocks[rel_posix] = previous
                    self._save_vector_clocks(clocks, must_exist=True)
                raise

    def _apply_portable_with_clock(self, rel, normalized, vc, expected_record, dest_file, final_bytes, checked_apply):
        try:
            previous_bytes = dest_file.read_bytes()
        except FileNotFoundError:
            previous_bytes = None
        with ExitStack() as stack:
            commit = stack.enter_context(_staged_portable_write(dest_file, final_bytes))
            restore = (stack.enter_context(_staged_portable_write(dest_file, previous_bytes))
                       if previous_bytes is not None else None)
            installed = [None]
            replace_started = [False]
            # BUG-14：移走暫存路徑由 pending 雜湊推導（與 _update_vector_clock_record 的 new_sha 相同算法）
            disp = _disp_path(dest_file, hashlib.sha256(normalized).hexdigest()[:16])
            def apply():
                def replace():
                    # replace 可能成功後才拋錯；進入前即記錄不確定狀態。
                    replace_started[0] = True
                    _install_no_clobber(commit.staged, dest_file, previous_bytes, disp, self._displaced_archive)
                    installed[0] = _cache_file_signature(dest_file.stat())
                checked_apply(replace)
            def rollback():
                if installed[0] is None:
                    if replace_started[0]:
                        # 不能證明檔案仍為舊版，留下 pending 供重掃判定。
                        raise VectorClockConflictError("portable_replace_unknown")
                    try:
                        current_bytes = dest_file.read_bytes()
                    except FileNotFoundError:
                        current_bytes = None
                    if dest_file.is_symlink() or current_bytes != previous_bytes:
                        raise VectorClockConflictError("portable_rollback_changed")
                    return
                if dest_file.is_symlink() or _cache_file_signature(dest_file.stat()) != installed[0]:
                    raise VectorClockConflictError("portable_rollback_changed")
                # BUG-14：回滾同樣「移走 → 驗證 → 不覆蓋安裝／刪除」，不覆蓋使用者在安裝後的修改
                try:
                    if restore is None:
                        _remove_no_clobber(dest_file, final_bytes, disp, self._displaced_archive)
                    else:
                        _install_no_clobber(restore.staged, dest_file, final_bytes, disp, self._displaced_archive)
                except VectorClockConflictError:
                    raise VectorClockConflictError("portable_rollback_changed") from None
                try:
                    current_bytes = dest_file.read_bytes()
                except FileNotFoundError:
                    current_bytes = None
                if dest_file.is_symlink() or current_bytes != previous_bytes:
                    raise VectorClockConflictError("portable_rollback_changed")
            self._update_vector_clock_record(rel, normalized, vc, expected_record=expected_record,
                                             apply=apply, rollback=rollback)

    def _resolve_local_portable_path(self, rel_posix: str) -> Path:
        if rel_posix.startswith("skills/"):
            return (self.skills_root / rel_posix.removeprefix("skills/")).resolve()
        return (self.agents_root / rel_posix).resolve()

    def _read_merge_base(self, rel_posix: str) -> Optional[str]:
        base_file = self.sync_base_dir / rel_posix
        if not base_file.is_file() or base_file.is_symlink():
            return None
        try:
            return base_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return None

    def _write_merge_base(self, rel_posix: str, data: bytes) -> None:
        _mkdir_durable(self.sync_base_dir)  # DUR-01
        base_file = self.sync_base_dir / rel_posix
        base_resolved = self.sync_base_dir.resolve()
        dest = base_file.resolve()
        if not str(dest).startswith(str(base_resolved)):
            return
        _atomic_write_bytes(dest, data)

    def _seed_identical_bases(
        self,
        local_manifest: Mapping[str, Mapping[str, Any]],
        peer_manifest: Optional[Mapping[str, Mapping[str, Any]]],
    ) -> None:
        if not peer_manifest:
            return
        for rel, l_meta in local_manifest.items():
            p_meta = peer_manifest.get(rel)
            if p_meta and l_meta["sha256"] == p_meta.get("sha256"):
                with _seed_locks[hash((str(self.sync_base_dir.resolve()), rel)) % len(_seed_locks)]:
                    local_path = self._resolve_local_portable_path(rel)
                    if local_path.is_file():
                        try:
                            base_file = self.sync_base_dir / rel
                            key = (str(self.sync_base_dir.resolve()), str(self.agents_root), rel)
                            local_sig = _cache_file_signature(local_path.stat())
                            cached = None if self._force_manifest_rescan else _shared_cache_get(_shared_seed_cache, key)
                            if cached and not base_file.is_symlink():
                                try:
                                    base_sig = _cache_file_signature(base_file.stat())
                                except OSError:
                                    base_sig = None
                                if cached == (l_meta["sha256"], local_sig, base_sig):
                                    continue
                            token = _cache_begin(_shared_seed_cache, key)
                            try:
                                norm = _normalize_portable_bytes_for_sync(rel, local_path.read_bytes())
                                if hashlib.sha256(norm).hexdigest()[:16] != l_meta["sha256"]:
                                    continue
                                if base_file.is_file() and not base_file.is_symlink():
                                    base_before = _cache_file_signature(base_file.stat())
                                    previous_norm = _normalize_portable_bytes_for_sync(rel, base_file.read_bytes())
                                else:
                                    base_before, previous_norm = None, None
                                if previous_norm != norm:
                                    self._write_merge_base(rel, norm)
                                    if base_file.is_symlink():
                                        continue
                                    base_before = _cache_file_signature(base_file.stat())
                                    previous_norm = _normalize_portable_bytes_for_sync(rel, base_file.read_bytes())
                                base_st_now = None if base_file.is_symlink() else base_file.stat()
                                local_st_now = local_path.stat()
                                if (previous_norm == norm and base_st_now is not None
                                    and _cache_file_signature(base_st_now) == base_before
                                    and _cache_file_signature(local_st_now) == local_sig
                                    and _cache_signature_settled(base_st_now, local_st_now)):
                                    _shared_cache_put(_shared_seed_cache, key,
                                                      (l_meta["sha256"], local_sig, base_before), token)
                            finally:
                                _cache_end(_shared_seed_cache, key, token)
                        except OSError:
                            pass

    def _select_server_portable_paths(
        self,
        local_manifest: Mapping[str, Mapping[str, Any]],
        peer_manifest: Optional[Mapping[str, Mapping[str, Any]]],
    ) -> list[str]:
        if peer_manifest is None:
            return []
        selected: list[str] = []
        for rel, l_meta in local_manifest.items():
            p_meta = peer_manifest.get(rel)
            if p_meta is None or l_meta["sha256"] != p_meta.get("sha256"):
                selected.append(rel)
        return sorted(selected)

    def _package_portable_files(self, rel_paths: Iterable[str]) -> Optional[str]:
        paths = [r for r in rel_paths if _is_portable_rel_path(r, include_skills=True) and not self._is_rel_sync_excluded(r)]
        self._last_package_skipped_paths = set()
        if not paths:
            return None
        buf = io.BytesIO()
        written = 0
        try:
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for rel in paths:
                    try:
                        full = self._resolve_local_portable_path(rel)
                        if not stat.S_ISREG(full.stat().st_mode) or full.is_symlink():
                            self._last_package_skipped_paths.add(rel)
                            continue
                        raw = full.read_bytes()
                    except OSError as exc:
                        self._last_package_skipped_paths.add(rel)
                        self._record_source_failure(rel, exc)
                        continue
                    if not self._contains_secret(raw):
                        zf.writestr(rel, _normalize_portable_bytes_for_sync(rel, raw))
                        written += 1
            if written == 0:
                return None
            val = buf.getvalue()
            if len(val) > self.MAX_SKILL_PACKAGE_BYTES:
                return None
            return base64.b64encode(val).decode("ascii")
        except Exception:
            return None

    def _write_conflict_copy(self, dest_file: Path, remote_bytes: bytes, peer_fp: str, timestamp: str) -> Path:
        """Syncthing 風格：主檔保持不壞，把對端衝突版本存成 .sync-conflict-... 副本（同對端同內容不重複寫檔）。"""
        remote_sha = hashlib.sha256(remote_bytes).hexdigest()
        prefix = f"{dest_file.stem}.sync-conflict-"
        suffix = f"-{peer_fp}{dest_file.suffix}"
        if dest_file.parent.is_dir():
            for existing in sorted(dest_file.parent.iterdir()):
                if (
                    not existing.is_file()
                    or existing.is_symlink()
                    or not existing.name.startswith(prefix)
                    or not existing.name.endswith(suffix)
                ):
                    continue
                try:
                    if hashlib.sha256(existing.read_bytes()).hexdigest() == remote_sha:
                        return existing
                except OSError:
                    continue
        ts_clean = timestamp.replace("T", "-").rstrip("Z")
        conflict_name = f"{dest_file.stem}.sync-conflict-{ts_clean}-{peer_fp}{dest_file.suffix}"
        conflict_path = dest_file.parent / conflict_name
        _atomic_write_bytes(conflict_path, remote_bytes)
        return conflict_path

    def _reconcile_client_portable(
        self,
        b64_pkg: Optional[str],
        local_manifest: Mapping[str, Mapping[str, Any]],
        peer_manifest: Optional[Mapping[str, Mapping[str, Any]]],
        peer_fp: str,
    ) -> tuple[int, list[str], int, list[str], list[str], int, dict[str, dict[str, int]], list[dict[str, str]]]:
        """Client 端結合 Vector Clock + Git 三方分析合併 + Syncthing .sync-conflict 處理差異檔。"""
        peer_blobs: dict[str, bytes] = {}
        if b64_pkg:
            try:
                raw_zip = base64.b64decode(b64_pkg)
                with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
                    for member in zf.infolist():
                        if member.is_dir():
                            continue
                        rel_posix = Path(member.filename).as_posix()
                        if Path(member.filename).is_absolute() or ".." in Path(member.filename).parts:
                            continue
                        if _is_portable_rel_path(rel_posix, include_skills=True) and not self._is_rel_sync_excluded(rel_posix):
                            peer_blobs[rel_posix] = zf.read(member)
            except Exception:
                # 整份封包毀損時不能宣稱成功同步。
                raise

        timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_dir = self.memory_root / "backups" / f"p2p_sync_{timestamp}"
        local_fp = self.pairing_mgr.local_fingerprint.upper()
        applying_skill_names = [s for s in (self._skill_name_from_rel(r) for r in peer_blobs) if s]
        with self._mark_skills_applying(applying_skill_names):
            return self._reconcile_client_portable_inner(
                peer_blobs, local_manifest, peer_manifest, peer_fp, timestamp, backup_dir, local_fp
            )

    def _reconcile_client_portable_inner(
        self,
        peer_blobs: Dict[str, bytes],
        local_manifest: Mapping[str, Mapping[str, Any]],
        peer_manifest: Optional[Mapping[str, Mapping[str, Any]]],
        peer_fp: str,
        timestamp: str,
        backup_dir: Path,
        local_fp: str,
    ) -> Tuple[int, list[str], int, list[str], list[str], int, dict[str, dict[str, int]], list[dict[str, Any]]]:

        incoming_count = 0
        incoming_skill_names: set[str] = set()
        merged_auto_count = 0
        conflicts: list[str] = []
        conflict_copies: list[str] = []
        push_back_paths: list[str] = []
        updated_vcs: dict[str, dict[str, int]] = {}

        incoming_failures: list[dict[str, str]] = []
        for rel, remote_bytes in sorted(peer_blobs.items()):
            try:
                if self._contains_secret(remote_bytes):
                    raise ValueError("protected content")
                dest_file = self._resolve_local_portable_path(rel)
                root_guard = self.skills_root.resolve() if rel.startswith("skills/") else self.agents_root.resolve()
                if not str(dest_file).startswith(str(root_guard)):
                    continue

                local_meta = local_manifest.get(rel)
                expected_record = ({"sha256": local_meta["sha256"], "vc": dict(local_meta.get("vc", {}))}
                                   if local_meta is not None else None)
                l_vc = dict(local_manifest.get(rel, {}).get("vc", {}))
                p_vc = dict((peer_manifest or {}).get(rel, {}).get("vc", {}))
                remote_norm = _normalize_portable_bytes_for_sync(rel, remote_bytes)

                try:
                    local_stat = dest_file.stat()
                except FileNotFoundError:
                    local_stat = None
                if local_stat is not None and not stat.S_ISREG(local_stat.st_mode):
                    raise ValueError("target is not a regular file")
                original_signature = _cache_file_signature(local_stat) if local_stat is not None else None
                def checked_apply(commit=None):
                    try:
                        current = dest_file.stat()
                    except FileNotFoundError:
                        current = None
                    if (dest_file.is_symlink() or (current is None) != (original_signature is None)
                        or (current is not None and _cache_file_signature(current) != original_signature)):
                        raise VectorClockConflictError("portable_file_changed")
                    if commit is not None:
                        commit()
                if local_stat is None:
                    final_bytes = _restore_local_paths_block(rel, remote_norm, None)
                    self._apply_portable_with_clock(rel, remote_norm, p_vc or {peer_fp: 1}, expected_record,
                                                    dest_file, final_bytes, checked_apply)
                    self._write_merge_base(rel, remote_norm)
                    incoming_count += 1
                    if rel.startswith("skills/") and len(rel.split("/")) >= 2:
                        incoming_skill_names.add(rel.split("/")[1])
                    continue

                local_bytes = dest_file.read_bytes()
                local_norm = _normalize_portable_bytes_for_sync(rel, local_bytes)
                if expected_record is None or hashlib.sha256(local_norm).hexdigest()[:16] != expected_record["sha256"]:
                    raise VectorClockConflictError("portable_file_changed")
                if local_norm == remote_norm:
                    merged_vc = _merge_vector_clocks(l_vc, p_vc, local_fp) if l_vc != p_vc else (l_vc or p_vc)
                    if merged_vc:
                        self._update_vector_clock_record(rel, local_norm, merged_vc, expected_record=expected_record, apply=checked_apply)
                    self._write_merge_base(rel, local_norm)
                    continue

                # 1. 先比對 Vector Clock（僅單方更新直接 Fast-Forward，無需三方合併也不怕時鐘誤差）
                vc_order = _compare_vector_clocks(l_vc, p_vc)
                if vc_order == "remote_newer":
                    final_bytes = _restore_local_paths_block(rel, remote_norm, local_bytes)
                    b_dst = backup_dir / rel
                    b_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(str(dest_file), str(b_dst))
                    self._apply_portable_with_clock(rel, remote_norm, p_vc, expected_record,
                                                    dest_file, final_bytes, checked_apply)
                    self._write_merge_base(rel, remote_norm)
                    incoming_count += 1
                    if rel.startswith("skills/") and len(rel.split("/")) >= 2:
                        incoming_skill_names.add(rel.split("/")[1])
                    continue
                if vc_order == "local_newer":
                    push_back_paths.append(rel)
                    updated_vcs[rel] = l_vc
                    continue

                # 2. 雙邊併發分歧（concurrent）：嘗試 Git 式三方自動合併，失敗改以 Syncthing 衝突副本保底
                is_text = Path(rel).suffix.casefold() in _TEXT_MERGE_SUFFIXES
                if is_text:
                    try:
                        local_text = local_norm.decode("utf-8")
                        remote_text = remote_norm.decode("utf-8")
                    except UnicodeDecodeError:
                        is_text = False

                if is_text:
                    base_text = self._read_merge_base(rel)
                    if base_text is not None:
                        base_text = _normalize_portable_bytes_for_sync(rel, base_text.encode("utf-8")).decode("utf-8")
                    res = three_way_merge_text(base_text, local_text, remote_text)
                    if not res.has_conflict:
                        merged_norm_bytes = res.merged_text.encode("utf-8")
                        merged_vc = _merge_vector_clocks(l_vc, p_vc, local_fp)
                        if res.strategy == "ff_local":
                            self._update_vector_clock_record(rel, local_norm, merged_vc, expected_record=expected_record, apply=checked_apply)
                            push_back_paths.append(rel)
                            updated_vcs[rel] = merged_vc
                        elif res.strategy == "ff_remote":
                            final_bytes = _restore_local_paths_block(rel, remote_norm, local_bytes)
                            b_dst = backup_dir / rel
                            b_dst.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(str(dest_file), str(b_dst))
                            self._apply_portable_with_clock(rel, remote_norm, merged_vc, expected_record,
                                                            dest_file, final_bytes, checked_apply)
                            self._write_merge_base(rel, remote_norm)
                            incoming_count += 1
                            if rel.startswith("skills/") and len(rel.split("/")) >= 2:
                                incoming_skill_names.add(rel.split("/")[1])
                            updated_vcs[rel] = merged_vc
                        else:  # auto_merged
                            final_bytes = _restore_local_paths_block(rel, merged_norm_bytes, local_bytes)
                            b_dst = backup_dir / rel
                            b_dst.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(str(dest_file), str(b_dst))
                            self._apply_portable_with_clock(rel, merged_norm_bytes, merged_vc, expected_record,
                                                            dest_file, final_bytes, checked_apply)
                            incoming_count += 1
                            merged_auto_count += 1
                            if rel.startswith("skills/") and len(rel.split("/")) >= 2:
                                incoming_skill_names.add(rel.split("/")[1])
                            push_back_paths.append(rel)
                            updated_vcs[rel] = merged_vc
                        continue

                # 3. 真衝突（無法自動合併或二進位檔）：主檔保持本機完整可用，另存 Syncthing 衝突副本
                c_path = self._write_conflict_copy(dest_file, remote_bytes, peer_fp, timestamp)
                conflicts.append(rel)
                conflict_copies.append(str(c_path))

            except VectorClockCorruptError:
                raise
            except Exception as exc:
                incoming_failures.append({"path_hash": hashlib.sha256(rel.encode("utf-8", errors="surrogatepass")).hexdigest(),
                                          "stage": "client_reconcile", "error_type": type(exc).__name__})

        # 4. 本機有但 Peer 完全沒有的檔案 -> 推送給 Peer
        if peer_manifest is not None:
            for rel in sorted(local_manifest.keys()):
                if rel not in peer_manifest:
                    push_back_paths.append(rel)
                    l_vc = dict(local_manifest.get(rel, {}).get("vc", {}))
                    updated_vcs[rel] = l_vc

        return (
            incoming_count,
            sorted(set(push_back_paths)),
            merged_auto_count,
            conflicts,
            conflict_copies,
            len(incoming_skill_names),
            updated_vcs,
            incoming_failures,
        )

    def _unpack_portable_files_server(
        self,
        b64_pkg: Optional[str],
        updated_vcs: Optional[Mapping[str, Mapping[str, int]]] = None,
        *, return_details: bool = False, expected_manifest=None,
    ) -> Any:
        """逐檔套用；任何單檔失敗只回報去敏識別，不影響其他檔案。"""
        report: dict[str, Any] = {"applied": 0, "skipped": 0, "failed_count": 0, "failed": []}
        if not b64_pkg:
            return report if return_details else 0
        timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_dir = self.memory_root / "backups" / f"p2p_sync_{timestamp}"
        # 整份封包無法解碼時不能給出成功 ACK。
        raw_zip = base64.b64decode(b64_pkg, validate=True)
        with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
            applying_skill_names = [
                s for s in (self._skill_name_from_rel(Path(m.filename).as_posix()) for m in zf.infolist() if not m.is_dir()) if s
            ]
            with self._mark_skills_applying(applying_skill_names):
                return self._unpack_portable_files_server_inner(
                    zf, report, timestamp, backup_dir, updated_vcs, return_details, expected_manifest
                )

    def _unpack_portable_files_server_inner(
        self,
        zf: zipfile.ZipFile,
        report: dict[str, Any],
        timestamp: str,
        backup_dir: Path,
        updated_vcs: Optional[Mapping[str, Mapping[str, int]]],
        return_details: bool,
        expected_manifest: Any,
    ) -> Any:
        if True:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                rel_posix = Path(member.filename).as_posix()
                rel_hash = hashlib.sha256(rel_posix.encode("utf-8", errors="surrogatepass")).hexdigest()
                path_length = None
                stage = "path_validation"
                try:
                    if Path(member.filename).is_absolute() or ".." in Path(member.filename).parts:
                        raise ValueError("invalid path")
                    if not _is_portable_rel_path(rel_posix, include_skills=True) or self._is_rel_sync_excluded(rel_posix):
                        raise ValueError("unsupported path")
                    stage = "path_resolution"
                    dest_file = self._resolve_local_portable_path(rel_posix)
                    path_length = len(str(dest_file))
                    root_guard = self.skills_root.resolve() if rel_posix.startswith("skills/") else self.agents_root.resolve()
                    if not dest_file.is_relative_to(root_guard):
                        raise ValueError("path outside sync root")
                    stage = "archive_read"
                    data = zf.read(member)
                    stage = "secret_check"
                    if self._contains_secret(data):
                        raise ValueError("protected content")
                    remote_norm = _normalize_portable_bytes_for_sync(rel_posix, data)
                    local_original: Optional[bytes] = None
                    if expected_manifest is None:
                        with journal_append_lock(self.vector_clock_file):
                            expected_record = self._load_vector_clocks().get(rel_posix)
                    else:
                        meta = expected_manifest.get(rel_posix)
                        expected_record = ({"sha256": meta["sha256"], "vc": dict(meta.get("vc", {}))} if meta is not None else None)
                    stage = "existing_file"
                    try:
                        current_stat = dest_file.stat()
                    except FileNotFoundError:
                        current_stat = None
                    original_signature = _cache_file_signature(current_stat) if current_stat is not None else None
                    def checked_apply(commit=None):
                        try:
                            current = dest_file.stat()
                        except FileNotFoundError:
                            current = None
                        if (dest_file.is_symlink() or (current is None) != (original_signature is None)
                            or (current is not None and _cache_file_signature(current) != original_signature)):
                            raise VectorClockConflictError("portable_file_changed")
                        if commit is not None:
                            commit()
                    if current_stat is not None:
                        if not stat.S_ISREG(current_stat.st_mode) or dest_file.is_symlink():
                            raise ValueError("target is not a regular file")
                        local_original = dest_file.read_bytes()
                        local_norm = _normalize_portable_bytes_for_sync(rel_posix, local_original)
                        if expected_record is not None and hashlib.sha256(local_norm).hexdigest()[:16] != expected_record["sha256"]:
                            raise VectorClockConflictError("portable_file_changed")
                        if expected_manifest is not None and expected_record is None:
                            raise VectorClockConflictError("portable_file_changed")
                        if local_norm == remote_norm:
                            stage = "vector_write"
                            same_vc = (updated_vcs or {}).get(rel_posix)
                            if same_vc is None:
                                same_vc = dict((expected_record or {}).get("vc", {}))
                                if not same_vc:
                                    same_vc[self.pairing_mgr.local_fingerprint.upper()] = 1
                            self._update_vector_clock_record(rel_posix, local_norm, same_vc, expected_record=expected_record, apply=checked_apply)
                            stage = "base_write"
                            self._write_merge_base(rel_posix, local_norm)
                            report["skipped"] += 1
                            continue
                        stage = "backup"
                        b_dst = backup_dir / rel_posix
                        b_dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(str(dest_file), str(b_dst))
                    final_bytes = _restore_local_paths_block(rel_posix, remote_norm, local_original)
                    stage = "destination_write"
                    stage = "vector_write" if updated_vcs and rel_posix in updated_vcs else "destination_write"
                    incoming_vc = (updated_vcs or {}).get(rel_posix)
                    if incoming_vc is None:
                        incoming_vc = dict((expected_record or {}).get("vc", {}))
                        fp = self.pairing_mgr.local_fingerprint.upper()
                        incoming_vc[fp] = incoming_vc.get(fp, 0) + 1
                    self._apply_portable_with_clock(rel_posix, remote_norm, incoming_vc, expected_record,
                                                    dest_file, final_bytes, checked_apply)
                    stage = "base_write"
                    self._write_merge_base(rel_posix, remote_norm)
                    report["applied"] += 1
                except VectorClockCorruptError:
                    raise
                except Exception as exc:
                    failure = {"path_hash": rel_hash, "stage": stage,
                               "error_type": type(exc).__name__}
                    report["failed"].append(failure)
                    report["failed_count"] += 1
                    if os.environ.get("MEMORY_MCP_SYNC_DIAGNOSTICS", "").strip().lower() in ("1", "true", "yes", "on"):
                        print(json.dumps({"event": "mesh_sync_receive_error", "stage": stage,
                                          "relative_path_sha256": rel_hash, "target_path_length": path_length,
                                          "error_type": type(exc).__name__, "winerror": getattr(exc, "winerror", None)}),
                              file=sys.stderr, flush=True)
        return report if return_details else report["applied"]

    def _package_skill(self, skill_name: str):
        if not skill_name or skill_name in self.EXCLUDED_SKILLS or self.sync_exclude.is_skill_excluded(skill_name):
            return None
        skill_dir = self.skills_root / skill_name
        if not skill_dir.exists():
            return None
        buf = io.BytesIO()
        try:
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for root, dirs, files in os.walk(skill_dir):
                    dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__") and not d.startswith(".")]
                    for f in files:
                        if f in self.IGNORE_FILE_PATTERNS or f.startswith("._") or f.endswith(".pyc") or ".sync-conflict-" in f:
                            continue
                        full_path = Path(root) / f
                        rel_path = full_path.relative_to(skill_dir).as_posix()
                        zf.write(full_path, arcname=rel_path)
            val = buf.getvalue()
            if len(val) > self.MAX_SKILL_PACKAGE_BYTES:
                return None
            return base64.b64encode(val).decode("ascii")
        except Exception:
            return None

    def _unpack_skill(self, skill_name: str, b64_pkg: str) -> bool:
        if not skill_name or skill_name in self.EXCLUDED_SKILLS or self.sync_exclude.is_skill_excluded(skill_name) or "/" in skill_name or "\\" in skill_name or ".." in skill_name:
            return False
        with self._mark_skill_applying(skill_name):
            return self._unpack_skill_inner(skill_name, b64_pkg)

    def _unpack_skill_inner(self, skill_name: str, b64_pkg: str) -> bool:
        target_dir = self.skills_root / skill_name
        try:
            raw_zip = base64.b64decode(b64_pkg)
            _mkdir_durable(target_dir)  # DUR-01
            with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
                for member in zf.infolist():
                    member_path = Path(member.filename)
                    if member_path.is_absolute() or ".." in member_path.parts:
                        continue
                    dest_file = (target_dir / member_path).resolve()
                    if not str(dest_file).startswith(str(target_dir.resolve())):
                        continue
                    if member.is_dir():
                        _mkdir_durable(dest_file)
                    else:
                        _mkdir_durable(dest_file.parent)
                        with zf.open(member) as src:
                            _atomic_write_bytes(dest_file, src.read())
            return True
        except Exception as e:
            print(f"[DEBUG] _unpack_skill crashed: {e}")
            return False

    def _read_journal_event_ids(self, journal_name: str) -> set[str]:
        p = self.journal_mgr.journals_dir / journal_name
        if not p.is_file():
            return set()
        ids: set[str] = set()
        try:
            for raw in p.read_text(encoding="utf-8").splitlines():
                s = raw.strip()
                if not s:
                    continue
                try:
                    eid = json.loads(s).get("event_id")
                    if eid:
                        ids.add(str(eid))
                except Exception:
                    pass
        except OSError:
            pass
        return ids

    def _get_all_journal_event_ids(self) -> dict[str, list[str]]:
        return {p.name: sorted(self._read_journal_event_ids(p.name)) for p in self.journal_mgr.list_all_journals()}

    def _read_journal_lines_for_peer(
        self,
        journal_name: str,
        from_line: int,
        peer_event_ids: Optional[set[str]] = None,
        peer_compacted: Optional[set[str]] = None,
    ) -> list[str]:
        p = self.journal_mgr.journals_dir / journal_name
        # FEAT-170：本機或對端已壓縮的事件一律不送出
        blocked = set(self.compacted.load()) | set(peer_compacted or ())
        if not p.exists():
            return []
        try:
            lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
        except Exception:
            return []

        if peer_event_ids is not None:
            out: list[str] = []
            for raw in lines:
                s = raw.strip()
                if not s:
                    continue
                try:
                    eid = str(json.loads(s).get("event_id") or "")
                except Exception:
                    eid = ""
                if eid and blocked and event_id_hash(eid) in blocked:
                    continue
                if not eid or eid not in peer_event_ids:
                    out.append(self._redact_journal_line(s) + "\n")
            return out

        out = []
        for line in lines[from_line:]:
            if not line.strip():
                continue
            if blocked:
                try:
                    eid = str(json.loads(line).get("event_id") or "")
                except Exception:
                    eid = ""
                if eid and event_id_hash(eid) in blocked:
                    continue
            out.append(self._redact_journal_line(line.rstrip("\r\n")) + "\n")
        return out

    def _append_journal_lines(self, journal_name: str, lines: list[str]) -> int:
        if not lines:
            return 0
        p = self.journal_mgr.journals_dir / journal_name
        # 「讀已有 event_id → 去重 → 追加」須在同一把鎖內，否則並行同步會重複寫入；
        # 鎖同時序列化 Windows 上非原子的 append（BUG-05）
        with journal_append_lock(p):
            return self._append_journal_lines_locked(p, journal_name, lines)

    def _append_journal_lines_locked(self, p: Path, journal_name: str, lines: list[str]) -> int:
        """_append_journal_lines 的本體；呼叫端須持有 p 的 journal_append_lock。"""
        existing_ids = self._read_journal_event_ids(journal_name)
        blocked = self.compacted.load()
        existed_before = p.exists()
        orig_size = p.stat().st_size if existed_before else 0
        added = 0
        written_ids: set[str] = set()
        try:
            with open(p, "a", encoding="utf-8", newline="\n") as f:
                for raw in lines:
                    s = raw.strip()
                    if not s:
                        continue
                    try:
                        eid = str(json.loads(s).get("event_id") or "")
                    except Exception:
                        eid = ""
                    if eid and eid in existing_ids:
                        continue
                    # FEAT-170：拒收本機已壓縮的事件
                    if eid and blocked and event_id_hash(eid) in blocked:
                        continue
                    if eid:
                        existing_ids.add(eid)
                        written_ids.add(eid)
                    f.write(s + "\n")
                    added += 1
                if added > 0:
                    f.flush()
                    os.fsync(f.fileno())

            # FIX-170L / FIX-170N：寫入並 fsync 後仍在同一把 J 鎖內複查已壓縮集合；
            # 若有新寫入事件已進入集合則立即原子重寫移除並扣除新增筆數。
            # 與寫入流程共用單一 try：寫入、flush、fsync、複查 load、移除重寫任一步失敗皆統一回滾。
            if written_ids:
                recheck_blocked = self.compacted.load()
                late_blocked = {eid for eid in written_ids if event_id_hash(eid) in recheck_blocked}
                if late_blocked:
                    removed = _rewrite_journal_locked(p, late_blocked, skip_if_unchanged=True)
                    added = max(0, added - removed)
            return added
        except Exception as write_exc:
            # FIX-170M / FIX-170N：寫入／flush／fsync／寫入後複查／移除重寫任一步失敗時，
            # 一律於持 J 鎖下截回原長度（新建檔則刪除）並 fsync，記錄錯誤後回傳 0。
            rollback_ok = False
            try:
                if not existed_before:
                    if p.exists():
                        p.unlink()
                else:
                    with open(p, "r+b") as rf:
                        rf.truncate(orig_size)
                        rf.flush()
                        os.fsync(rf.fileno())
                rollback_ok = True
            except Exception as rb_exc:
                print(f"❌ [MeshDaemon] journal 寫入失敗後截回失敗 ({p.name}): {rb_exc}")

            if rollback_ok:
                print(f"❌ [MeshDaemon] journal 寫入失敗已截回原狀 ({p.name}): {write_exc}")
                return 0

            # 截回本身失敗時改執行寫入後複查移除已壓縮事件；複查或重寫也失敗則拋出例外中止本輪同步
            if written_ids and p.exists():
                recheck_blocked = self.compacted.load()
                late_blocked = {eid for eid in written_ids if event_id_hash(eid) in recheck_blocked}
                if late_blocked:
                    _rewrite_journal_locked(p, late_blocked, skip_if_unchanged=True)
            print(f"❌ [MeshDaemon] journal 寫入與截回失敗，已完成複查清理 ({p.name}): {write_exc}")
            return 0

    # BUG-04：讀取期間檔案持續變動時，最多重新計數的次數
    _JOURNAL_COUNT_ATTEMPTS = 3

    @staticmethod
    def _journal_cache_max_hits() -> int:
        """快取最多連續命中次數；0 表示每次重新計數。"""
        try:
            return max(0, int(os.environ.get("MEMORY_MCP_JOURNAL_CACHE_MAX_HITS", "100")))
        except ValueError:
            return 100

    @staticmethod
    def _journal_meta(p: Path) -> tuple[int, int, tuple[int, int]]:
        """(size, mtime_ns, (st_dev, st_ino))：以 inode 辨識是否仍是同一個檔案。"""
        st = p.stat()
        return (st.st_size, st.st_mtime_ns, (st.st_dev, st.st_ino))

    @staticmethod
    def _count_journal_lines(p: Path) -> int:
        count = 0
        ends_nl = False
        nonempty = False
        with open(p, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                nonempty = True
                count += chunk.count(b"\n")
                ends_nl = chunk.endswith(b"\n")
        if nonempty and not ends_nl:
            count += 1
        return count

    def _get_local_journal_checkpoints(self) -> dict[str, int]:
        """回報本機各 journal 的行數，供對端決定要從哪一行開始傳送（mesh 協定 checkpoints）。

        保證（BUG-04）：回傳值等於「本次呼叫期間某一時刻」該 journal 的實際行數（快照一致性），
        或在取不到一致快照時保守回報 0。回傳之後檔案若再被截短或改寫，回傳值自然會過時——
        這是任何實作（包括未加快取、每次整份計數的原始版本 518da01）都存在的時間窗口，
        journal 依設計只追加，截短與改寫不屬正常操作。
        - 對端只會傳送「我回報行數之後」的事件：多報會讓對端少送，少報只會重送；
          接收端以 event_id 去重（journal 每行皆由 append_event 寫入、必有 event_id）。
        - 檔案有任何變動（大小、mtime、inode 不同）就整份重新計數，不採可被原地改寫繞過的增量計數；
          實測整份計數 5 萬行（約 24 MB）約 10 ms，且只在 journal 變動時發生。
        - 讀取前後 metadata 不一致代表讀到的不是一致快照：重試；重試仍不穩定則保守回報 0。
        - 同 inode 原地改寫後還原中繼資料，最遲在設定的命中次數後重新計數；無法即時偵測。
        """
        result = {}
        for p in self.journal_mgr.list_all_journals():
            try:
                key = str(p)
                meta = self._journal_meta(p)
                with self._cache_lock:
                    cached = self._journal_line_cache.get(key)
                    if cached is not None and cached[:3] == meta and cached[4] < self._journal_cache_max_hits():
                        self._journal_line_cache[key] = (*cached[:4], cached[4] + 1)
                        result[p.name] = cached[3]
                        continue

                stable_count: Optional[int] = None
                for _ in range(self._JOURNAL_COUNT_ATTEMPTS):
                    count = self._count_journal_lines(p)
                    after = self._journal_meta(p)
                    if after == meta:
                        stable_count = count
                        break
                    meta = after  # 讀取期間有變動：以最新狀態重試

                if stable_count is None:
                    # 持續變動、取不到一致快照：保守回報 0（對端重送，接收端去重），且不寫入快取
                    result[p.name] = 0
                    continue
                with self._cache_lock:
                    self._journal_line_cache[key] = (*meta, stable_count, 0)
                result[p.name] = stable_count
            except Exception:
                result[p.name] = 0
        return result

    def _auto_trust_sender_if_same_key(self, raw_bytes: bytes, peer_ip: str) -> None:
        """保留舊介面；持有相同金鑰不再構成配對授權。"""
        return

    def _handle_sync_client(self, conn: socket.socket, addr: tuple[str, int]):
        print(f"[DEBUG] Accepted connection from {addr}")
        _perf_total = None
        try:
            _perf_call(self.agents_root, "server", "export_observations", self.ensure_observations_exported)
            _perf_total = _perf_start()
            raw = _perf_call(self.agents_root, "server", "recv_query", recv_framed_msg, conn, timeout=10.0)
            print(f"[DEBUG] received raw: {bool(raw)}")
            if not raw:
                return

            self._auto_trust_sender_if_same_key(raw, addr[0])
            sender_fp, query = _perf_call(self.agents_root, "server", "decrypt_query", self.transport.decrypt_payload, raw)
            if query.get("type") != "watermark_query":
                return
            if self.key_id and query.get("key_id") != self.key_id:
                return
            # FIX-170A：TCP 同步版本檢查；缺少或低於 MIN_PROTO_VERSION 一律中止並列入 outdated
            q_proto = query.get("proto")
            if not isinstance(q_proto, int) or isinstance(q_proto, bool) or q_proto < MIN_PROTO_VERSION:
                self.outdated_peers[addr[0]] = time.time()
                print(tr(
                    f"⚠️ [MeshDaemon] 拒絕舊版協定同步請求 (peer={addr[0]}, proto={q_proto!r} < {MIN_PROTO_VERSION})",
                    f"⚠️ [MeshDaemon] Rejected outdated sync query (peer={addr[0]}, proto={q_proto!r} < {MIN_PROTO_VERSION})",
                ))
                return
            # FIX-170A：已壓縮集合損毀時失敗即封閉，中止本輪不送也不收 journal
            try:
                local_compacted = self.compacted.load()
            except CompactedSetError as exc:
                print(tr(
                    f"❌ [MeshDaemon] 已壓縮集合讀取失敗，中止本輪同步: {exc}",
                    f"❌ [MeshDaemon] Failed to load compacted set, aborting sync: {exc}",
                ))
                return

            peer_checkpoints = query.get("checkpoints", {})
            peer_event_ids_map = query.get("journal_event_ids") or {}
            peer_compacted = set(query.get("compacted_event_hashes") or [])
            peer_skills = query.get("skills_manifest", {})
            peer_portable = query.get("portable_manifest")

            _deltas_start = _perf_start()
            deltas_for_peer = []
            for j_file in self.journal_mgr.list_all_journals():
                peer_line = peer_checkpoints.get(j_file.name, 0)
                peer_ids = set(peer_event_ids_map[j_file.name]) if j_file.name in peer_event_ids_map else None
                new_lines = self._read_journal_lines_for_peer(j_file.name, peer_line, peer_ids, peer_compacted)
                if new_lines:
                    deltas_for_peer.append({"journal": j_file.name, "lines": new_lines})
            self.last_sync_stats["outgoing_events"] += sum(len(d["lines"]) for d in deltas_for_peer)

            self._refresh_sync_exclude_and_tombstones()
            _perf_end(self.agents_root, "server", "compute_deltas", _deltas_start)
            my_skills = _perf_call(self.agents_root, "server", "own_mf_skills", self._get_local_skills_manifest, )
            server_skills_packages = {}
            skills_needed_from_peer = []
            for s_name, s_hash in my_skills.items():
                if peer_skills.get(s_name) != s_hash and peer_portable is None:
                    pkg = self._package_skill(s_name)
                    if pkg:
                        server_skills_packages[s_name] = pkg
            for s_name in peer_skills:
                if s_name not in my_skills and s_name not in self.EXCLUDED_SKILLS and not self.sync_exclude.is_skill_excluded(s_name) and peer_portable is None:
                    skills_needed_from_peer.append(s_name)

            my_portable = _perf_call(self.agents_root, "server", "own_mf_portable", self._get_local_portable_manifest, include_skills=True)
            _perf_call(self.agents_root, "server", "seed_bases", self._seed_identical_bases, my_portable, peer_portable)
            _select_start = _perf_start()
            to_send_portable = self._select_server_portable_paths(my_portable, peer_portable)
            server_portable_pkg = self._package_portable_files(to_send_portable)
            _perf_end(self.agents_root, "server", "select_package_portable", _select_start)

            my_status = _perf_call(self.agents_root, "server", "own_mf_checkpoints", self._get_local_journal_checkpoints, )
            my_event_ids = _perf_call(self.agents_root, "server", "own_mf_event_ids", self._get_all_journal_event_ids, )
            resp_payload: Dict[str, Any] = {
                "type": "sync_response",
                "proto": PROTO_VERSION,
                "key_id": self.key_id,
                "deltas": deltas_for_peer,
                "my_checkpoints": my_status,
                "my_journal_event_ids": my_event_ids,
                "compacted_event_hashes": sorted(local_compacted),
                "skills_packages": server_skills_packages,
                "skills_requested": skills_needed_from_peer,
                "portable_manifest": my_portable,
                "portable_packages": server_portable_pkg,
            }
            encrypted_response = _perf_call(self.agents_root, "server", "encrypt_response", self.transport.encrypt_payload, sender_fp, resp_payload)
            _perf_call(self.agents_root, "server", "send_response", send_framed_msg, conn, encrypted_response)
            self.last_sync_stats["outgoing_skills"] += len(server_skills_packages)

            portable_result = {"applied": 0, "skipped": 0, "failed_count": 0, "failed": []}
            raw_push = _perf_call(self.agents_root, "server", "wait_push", recv_framed_msg, conn, timeout=_sync_ack_timeout_s())  # 發送端打包可能很慢（Windows 實測逾 20 秒），等待推送不可過短（BUG-09）
            _apply_start = _perf_start()
            if raw_push:
                _, push_payload = self.transport.decrypt_payload(raw_push)
                if push_payload.get("type") == "delta_push":
                    incoming_deltas = push_payload.get("deltas", [])
                    total_incoming = 0
                    for d in incoming_deltas:
                        total_incoming += self._append_journal_lines(d.get("journal"), d.get("lines", []))

                    if total_incoming > 0:
                        self.replay_engine.replay_all_journals()
                    self.last_sync_stats["incoming_events"] += total_incoming

                    incoming_skills = push_payload.get("skills_packages", {})
                    skills_unpacked = 0
                    for s_name, s_b64 in incoming_skills.items():
                        if self._unpack_skill(s_name, s_b64):
                            skills_unpacked += 1
                    self.last_sync_stats["incoming_skills"] += skills_unpacked

                    portable_result = self._unpack_portable_files_server(
                        push_payload.get("portable_packages"),
                        push_payload.get("updated_vcs"),
                        return_details=True, expected_manifest=my_portable,
                    )
                    self.last_sync_stats["incoming_portable"] += portable_result["applied"]
                    if push_payload.get("merged_auto"):
                        self.last_sync_stats["merged_auto"] += int(push_payload["merged_auto"])
                    if push_payload.get("conflicts"):
                        self.last_sync_stats["conflicts"] = list(push_payload["conflicts"])

            _perf_end(self.agents_root, "server", "apply_push", _apply_start)
            _perf_call(self.agents_root, "server", "send_ack", send_framed_msg, conn, self.transport.encrypt_payload(sender_fp, {"type": "ack", "portable_result": portable_result}))

        except (VectorClockCorruptError, ManifestUnstableError) as exc:
            self.last_sync_error = exc.code
        except Exception:
            pass
        finally:
            _perf_end(self.agents_root, "server", "total", _perf_total)
            try:
                conn.close()
            except OSError:
                pass

    def _handle_sync_client_serialized(self, conn, addr, generation=None):
        """ARCH-01：直接啟動 MeshDaemon.start() 時，同一個 daemon 的多條連線逐一處理，
        避免共用的 last_sync_stats／掃描狀態被並行連線交錯寫成混合快照。
        正式服務路徑（BackgroundP2PSyncManager）每條連線自建 daemon 並在 _sync_lock 內執行，不經此處。"""
        try:
            with self._server_conn_lock:
                if not self.is_running or (generation is not None and generation != self._server_generation):
                    # ARCH-02：停止後（含停止後立即重啟）才輪到的排隊連線直接關閉，不再開始同步。
                    # 設計語意：stop() 不中斷已通過此檢查的同步（與停止時已在進行中的同步相同），
                    # 否則 stop() 必須等待同步結束。
                    conn.close()
                    return
                self._handle_sync_client(conn, addr)
        finally:
            self._server_pending.release()

    def _run_sync_server(self, generation=None, ready: Optional[threading.Event] = None):
        # ARCH-02：世代在伺服器執行緒建立時就固定，舊伺服器迴圈不會把連線標成新世代
        if generation is None:
            generation = self._server_generation
        # ARCH-02：socket 先建在區域變數；只有世代仍相符時才在小鎖下發布到 self._server_sock。
        # 延遲啟動的舊伺服器執行緒不會覆寫新伺服器的 socket，也不會搶先綁定埠。
        try:
            with self._server_sock_lock:
                if not self.is_running or generation != self._server_generation:
                    return
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind(("0.0.0.0", self.sync_port))
                    sock.listen(32)  # ARCH-02：backlog 大於排隊上限 16，突發連線由上限邏輯拒絕而非核心 RST
                    sock.settimeout(1.0)
                except Exception as e:
                    sock.close()
                    print(tr(f"❌ [MeshDaemon] TCP 同步伺服器綁定失敗 ({self.sync_port}): {e}", f"❌ [MeshDaemon] TCP sync server failed to bind ({self.sync_port}): {e}"))
                    return
                self._server_sock = sock
        finally:
            # 已開始監聽、綁定失敗或世代已過期，都通知 start() 不必再等
            if ready is not None:
                ready.set()

        try:
            self._serve_accept_loop(sock, generation)
        finally:
            # 自己建立的 socket 一律由自己關閉；只在仍是目前發布者時才清除共用參照
            with self._server_sock_lock:
                if self._server_sock is sock:
                    self._server_sock = None
            try:
                sock.close()
            except OSError:
                pass

    def _serve_accept_loop(self, sock, generation):
        while self.is_running and generation == self._server_generation:
            try:
                conn, addr = sock.accept()
                # ARCH-02：排隊中的連線數有上限，超過時直接拒絕，避免無上限累積執行緒
                if not self._server_pending.acquire(blocking=False):
                    try:
                        conn.close()
                    except OSError:
                        pass
                    continue
                try:
                    t = threading.Thread(target=self._handle_sync_client_serialized,
                                         args=(conn, addr, generation), daemon=True)
                    t.start()
                except Exception:
                    # 執行緒建立／啟動失敗：釋放名額並關閉連線，伺服器迴圈繼續運作
                    self._server_pending.release()
                    try:
                        conn.close()
                    except OSError:
                        pass
                    continue
            except socket.timeout:
                continue
            except OSError:
                break

    def sync_with_peer(self, peer_ip: str, peer_port: int, peer_fp: str) -> bool:
        """主動與指定 Peer 發起雙向增量與 Syncthing 風格防衝突合併"""
        self.last_sync_error = None
        if not self.pairing_mgr.is_trusted(peer_fp):
            return False

        _perf_total = _perf_start()
        _perf_call(self.agents_root, "client", "export_observations", self.ensure_observations_exported)
        self.last_sync_stats = self._empty_stats()
        self._refresh_sync_exclude_and_tombstones()

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(15.0)
        try:
            self._emit_progress("connect")
            sock.connect((peer_ip, peer_port))
            self._emit_progress("exchange")

            my_status = _perf_call(self.agents_root, "client", "mf_checkpoints", self._get_local_journal_checkpoints, )
            my_event_ids = _perf_call(self.agents_root, "client", "mf_event_ids", self._get_all_journal_event_ids, )
            my_skills = _perf_call(self.agents_root, "client", "mf_skills", self._get_local_skills_manifest, )
            my_portable = _perf_call(self.agents_root, "client", "mf_portable", self._get_local_portable_manifest, include_skills=True)
            _query_start = _perf_start()
            retry_state = self._read_retry_state().get(peer_fp.upper(), {})
            if not isinstance(retry_state, dict):
                raise ValueError("invalid retry state")
            local_hashes = {hashlib.sha256(rel.encode("utf-8", errors="surrogatepass")).hexdigest(): rel for rel in my_portable}
            active_retries = {h: rec for h, rec in retry_state.items() if h in local_hashes and isinstance(rec, dict)
                              and rec.get("sha256") == my_portable[local_hashes[h]]["sha256"]}
            # FIX-170A：發起同步前先讀已壓縮集合，損毀時失敗即封閉，不送也不收
            try:
                local_compacted = self.compacted.load()
            except CompactedSetError as exc:
                print(tr(
                    f"❌ [MeshDaemon] 已壓縮集合讀取失敗，中止同步: {exc}",
                    f"❌ [MeshDaemon] Failed to load compacted set, aborting sync: {exc}",
                ))
                return False
            query_payload = {
                "type": "watermark_query",
                "proto": PROTO_VERSION,
                "key_id": self.key_id,
                "checkpoints": my_status,
                "journal_event_ids": my_event_ids,
                "compacted_event_hashes": sorted(local_compacted),
                "skills_manifest": my_skills,
                "portable_manifest": my_portable,
            }
            _perf_end(self.agents_root, "client", "build_query", _query_start)
            encrypted_query = _perf_call(self.agents_root, "client", "encrypt_query", self.transport.encrypt_payload, peer_fp, query_payload)
            _perf_call(self.agents_root, "client", "send_query", send_framed_msg, sock, encrypted_query)

            raw_resp = _perf_call(self.agents_root, "client", "recv_response", recv_framed_msg, sock, timeout=20.0)
            if not raw_resp:
                return False

            _, resp = _perf_call(self.agents_root, "client", "decrypt_response", self.transport.decrypt_payload, raw_resp)
            if self.key_id and resp.get("key_id") != self.key_id:
                return False
            # FIX-170A：檢查對端回應協定版本，缺少或低於 MIN_PROTO_VERSION 即中止並列入 outdated
            r_proto = resp.get("proto")
            if not isinstance(r_proto, int) or isinstance(r_proto, bool) or r_proto < MIN_PROTO_VERSION:
                self.outdated_peers[peer_ip] = time.time()
                print(tr(
                    f"⚠️ [MeshDaemon] 拒絕舊版協定同步回應 (peer={peer_ip}, proto={r_proto!r} < {MIN_PROTO_VERSION})",
                    f"⚠️ [MeshDaemon] Rejected outdated sync response (peer={peer_ip}, proto={r_proto!r} < {MIN_PROTO_VERSION})",
                ))
                return False
            self._emit_progress("apply_in")

            _apply_start = _perf_start()
            peer_deltas = resp.get("deltas", [])
            peer_checkpoints = resp.get("my_checkpoints", {})
            peer_event_ids_map = resp.get("my_journal_event_ids") or {}
            peer_compacted = set(resp.get("compacted_event_hashes") or [])
            incoming_skills = resp.get("skills_packages", {})
            skills_requested = resp.get("skills_requested", [])
            peer_portable = resp.get("portable_manifest")
            incoming_portable_pkg = resp.get("portable_packages")

            total_incoming = 0
            for d in peer_deltas:
                total_incoming += self._append_journal_lines(d.get("journal"), d.get("lines", []))

            if total_incoming > 0:
                _perf_call(self.agents_root, "client", "replay", self.replay_engine.replay_all_journals)
            self.last_sync_stats["incoming_events"] += total_incoming

            skills_unpacked = 0
            for s_name, s_b64 in incoming_skills.items():
                if self._unpack_skill(s_name, s_b64):
                    skills_unpacked += 1
            self.last_sync_stats["incoming_skills"] += skills_unpacked

            _seed_start = _perf_start()
            self._seed_identical_bases({rel: meta for rel, meta in my_portable.items()
                                       if hashlib.sha256(rel.encode("utf-8", errors="surrogatepass")).hexdigest() not in active_retries}, peer_portable)
            _perf_end(self.agents_root, "client", "seed_bases", _seed_start)
            (
                inc_p,
                push_back_paths,
                merged_auto,
                conflicts,
                conflict_copies,
                inc_skill_cnt,
                updated_vcs,
                incoming_failures,
            ) = _perf_call(self.agents_root, "client", "reconcile", self._reconcile_client_portable,
                incoming_portable_pkg, my_portable, peer_portable, peer_fp,
            )
            now = time.time()
            for path_hash, record in active_retries.items():
                if float(record.get("retry_after", 0)) <= now:
                    rel = local_hashes[path_hash]
                    push_back_paths.append(rel)
                    updated_vcs.setdefault(rel, dict(my_portable[rel].get("vc", {})))
            push_back_paths = sorted(set(push_back_paths))
            deferred = {h for h, rec in active_retries.items() if float(rec.get("retry_after", 0)) > now}
            push_back_paths = [rel for rel in push_back_paths
                               if hashlib.sha256(rel.encode("utf-8", errors="surrogatepass")).hexdigest() not in deferred
                               and not self._is_rel_sync_excluded(rel)]
            self.last_sync_stats["outgoing_portable_deferred"] = len(deferred)
            self.last_sync_stats["incoming_portable"] += inc_p
            self.last_sync_stats["incoming_skills"] += inc_skill_cnt
            self.last_sync_stats["incoming_portable_failed"] = len(incoming_failures)
            self.last_sync_stats["incoming_access_denied"] = sum(f["error_type"] == "PermissionError" for f in incoming_failures)
            self.last_sync_stats["incoming_portable_failures"] = incoming_failures
            self.last_sync_stats["merged_auto"] += merged_auto
            self.last_sync_stats["conflicts"] = conflicts
            self.last_sync_stats["conflict_copies"] = conflict_copies

            _perf_end(self.agents_root, "client", "apply_in", _apply_start)
            _build_start = _perf_start()
            deltas_for_peer = []
            for j_file in self.journal_mgr.list_all_journals():
                peer_line = peer_checkpoints.get(j_file.name, 0)
                peer_ids = set(peer_event_ids_map[j_file.name]) if j_file.name in peer_event_ids_map else None
                new_lines = self._read_journal_lines_for_peer(j_file.name, peer_line, peer_ids, peer_compacted)
                if new_lines:
                    deltas_for_peer.append({"journal": j_file.name, "lines": new_lines})
            self.last_sync_stats["outgoing_events"] += sum(len(d["lines"]) for d in deltas_for_peer)

            client_skills_packages = {}
            for s_name in skills_requested:
                pkg = self._package_skill(s_name)
                if pkg:
                    client_skills_packages[s_name] = pkg
            self.last_sync_stats["outgoing_skills"] += len(client_skills_packages)

            client_portable_pkg = _perf_call(self.agents_root, "client", "package_portable", self._package_portable_files, push_back_paths)
            skipped_sources = getattr(self, "_last_package_skipped_paths", set())
            # 清單只是候選；打包失敗時沒有傳送任何檔案，不得宣稱同步成功。
            if push_back_paths and not client_portable_pkg and not set(push_back_paths) <= skipped_sources:
                return False
            packaged_paths = set()
            if client_portable_pkg:
                with zipfile.ZipFile(io.BytesIO(base64.b64decode(client_portable_pkg))) as zf:
                    packaged_paths = set(zf.namelist())
                if set(push_back_paths) - packaged_paths - skipped_sources or packaged_paths - set(push_back_paths):
                    return False
            push_back_paths = sorted(packaged_paths)
            updated_vcs = {rel: vc for rel, vc in updated_vcs.items() if rel in packaged_paths}

            push_payload = {
                "type": "delta_push",
                "deltas": deltas_for_peer,
                "skills_packages": client_skills_packages,
                "portable_packages": client_portable_pkg,
                "updated_vcs": updated_vcs,
                "merged_auto": merged_auto,
                "conflicts": conflicts,
            }
            _perf_end(self.agents_root, "client", "build_push", _build_start)
            self._emit_progress("send_out", 0, len(push_back_paths))
            _perf_call(self.agents_root, "client", "send_push", send_framed_msg, sock, self.transport.encrypt_payload(peer_fp, push_payload))
            self._emit_progress("confirm")

            raw_ack = _perf_call(self.agents_root, "client", "recv_ack", recv_framed_msg, sock, timeout=_sync_ack_timeout_s())
            if not raw_ack:
                return False
            ack_sender, ack = self.transport.decrypt_payload(raw_ack)
            if ack_sender.upper() != peer_fp.upper() or ack.get("type") != "ack":
                return False
            paths = packaged_paths if client_portable_pkg else set()
            path_map = {hashlib.sha256(rel.encode("utf-8", errors="surrogatepass")).hexdigest(): rel for rel in paths}
            result = ack.get("portable_result")
            if result is None:
                # 舊版 ACK 沒有逐檔結果；接受連線，但不能聲稱任何檔案已落地。
                self.last_sync_stats["outgoing_portable_unverified"] = len(paths)
            else:
                if not isinstance(result, dict):
                    return False
                applied, skipped, failed_count = (result.get(k) for k in ("applied", "skipped", "failed_count"))
                failures = result.get("failed")
                if (any(type(v) is not int or v < 0 for v in (applied, skipped, failed_count))
                    or not isinstance(failures, list) or len(failures) != failed_count
                    or applied + skipped + failed_count != len(paths)):
                    return False
                failure_hashes = set()
                for item in failures:
                    if (not isinstance(item, dict) or item.get("path_hash") not in path_map
                        or not isinstance(item.get("stage"), str) or not re.fullmatch(r"[a-z_]{1,40}", item["stage"])
                        or not isinstance(item.get("error_type"), str) or not re.fullmatch(r"[A-Za-z_]{1,60}", item["error_type"])):
                        return False
                    failure_hashes.add(item["path_hash"])
                if len(failure_hashes) != failed_count:
                    return False
                if path_map:
                    self._record_retry_result(peer_fp, {h: my_portable[rel]["sha256"] for h, rel in path_map.items()}, failures)
                self.last_sync_stats["outgoing_portable"] = applied
                self.last_sync_stats["outgoing_portable_applied"] = applied
                self.last_sync_stats["outgoing_portable_skipped"] = skipped
                self.last_sync_stats["outgoing_portable_failures"] = failures
                if not skipped:
                    self.last_sync_stats["outgoing_skills"] += len({rel.split("/")[1] for h, rel in path_map.items() if h not in failure_hashes and rel.startswith("skills/") and len(rel.split("/")) >= 3})
            current = self._read_retry_state().get(peer_fp.upper(), {})
            current = {h: rec for h, rec in current.items() if h in local_hashes and isinstance(rec, dict)
                       and rec.get("sha256") == my_portable[local_hashes[h]]["sha256"]}
            self.last_sync_stats["outgoing_portable_failed"] = len(current)
            self.last_sync_stats["outgoing_access_denied"] = sum(rec.get("error_type") == "PermissionError" for rec in current.values())
            self.last_sync_stats["outgoing_portable_failures"] = [
                {"path_hash": h, "stage": rec.get("stage"), "error_type": rec.get("error_type")}
                for h, rec in sorted(current.items())
            ]
            self._last_sync_times[peer_fp] = time.time()
            return True

        except (VectorClockCorruptError, ManifestUnstableError) as exc:
            self.last_sync_error = exc.code
            return False
        except Exception as e:
            print(f"[DEBUG] sync_with_peer crashed: {type(e).__name__}")
            return False
        finally:
            _perf_end(self.agents_root, "client", "total", _perf_total)
            try:
                sock.close()
            except OSError:
                pass

    def serve_once(
        self,
        timeout: float = 120.0,
        *,
        active_probe_candidates: Optional[list[tuple[str, str, int]]] = None,
        direct_probe_ips: Optional[list[str]] = None,
        multi_peer_grace: float = 0.0,
    ) -> tuple[bool, Optional[str]]:
        """開立接收窗口（支援多台同 Key 設備與指紋防死鎖協商）。"""
        # ARCH-02：serve_once() 與 start() 互斥；進入時在 _server_sock_lock 下完成
        # 「標記執行中→遞增世代→綁定→發布 socket」，stop() 無法插在綁定與發布之間。
        # 持有自己的 socket 區域參照，stop() 清除共用參照後不會 AttributeError。
        with self._server_sock_lock:
            if self.is_running:
                raise RuntimeError(tr("MeshDaemon 已在執行中，serve_once() 不可與 start() 並用", "MeshDaemon is already running; serve_once() cannot be used with start()"))
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("0.0.0.0", self.sync_port))
                sock.listen(5)
                sock.settimeout(0.5)
            except Exception:
                sock.close()
                raise
            self.last_sync_stats = self._empty_stats()
            self._refresh_sync_exclude_and_tombstones()
            self._server_generation += 1
            generation = self._server_generation
            self.is_running = True
            self._serve_once_mode = True
            self._server_sock = sock

        local_fp = self.pairing_mgr.local_fingerprint.upper()
        candidates = list(active_probe_candidates or [])
        probe_ips = list(direct_probe_ips or [])
        deadline = time.time() + timeout
        last_probe = 0.0
        handled_peers: set[str] = set()
        handled = False
        role: Optional[str] = None
        grace_deadline: Optional[float] = None

        try:
            t_disc = threading.Thread(target=self._run_discovery_listener, args=(generation,), daemon=True)
            t_disc.start()
            self.broadcast_hello()
            while self.is_running and time.time() < deadline:
                if grace_deadline is not None and time.time() >= grace_deadline:
                    break
                try:
                    conn, addr = sock.accept()
                    self._handle_sync_client(conn, addr)
                    handled = True
                    role = "server"
                    if multi_peer_grace <= 0:
                        break
                    grace_deadline = min(deadline, time.time() + multi_peer_grace)
                    continue
                except socket.timeout:
                    pass
                except OSError:
                    # socket 已被 stop() 關閉：結束接收窗口
                    break

                now = time.time()
                if (candidates or probe_ips) and (now - last_probe) >= 1.5:
                    last_probe = now
                    discovered = self.discover_peers(
                        timeout=0.6,
                        direct_ips=probe_ips + [ip for _, ip, _ in candidates],
                    )
                    merged_targets: list[tuple[str, str, int]] = []
                    for fp, info in discovered.items():
                        if self.pairing_mgr.is_trusted(fp):
                            merged_targets.append((fp.upper(), info["ip"], int(info["sync_port"])))
                    for fp, ip, port in candidates:
                        if all(item[0] != fp.upper() for item in merged_targets):
                            merged_targets.append((fp.upper(), ip, port))

                    for fp, ip, port in merged_targets:
                        if fp in handled_peers:
                            continue
                        if local_fp > fp:
                            if self.sync_with_peer(ip, port, fp):
                                self.pairing_mgr.update_device_ip(fp, ip)
                                handled_peers.add(fp)
                                handled = True
                                role = "client"
                                if multi_peer_grace <= 0:
                                    break
                                grace_deadline = min(deadline, time.time() + multi_peer_grace)
                    if handled and multi_peer_grace <= 0:
                        break
        finally:
            # 只在世代仍是自己時才停止（stop 內於同一把鎖原子檢查）；之後已 stop／start 的新伺服器不受影響
            self.stop(generation)
            with self._server_sock_lock:
                if generation == self._server_generation:
                    self._serve_once_mode = False
            try:
                sock.close()
            except OSError:
                pass
        return handled, role

    def handle_discovered_peer(self, peer_ip: str, peer_port: int, peer_fp: str):
        if not self.pairing_mgr.is_trusted(peer_fp):
            sas_code = DevicePairingManager.calculate_sas(self.pairing_mgr.local_fingerprint, peer_fp)
            approved = prompt_desktop_approval(
                device_name=f"Peer_{peer_fp}", fingerprint=peer_fp, sas_code=sas_code,
            )
            if approved:
                self.pairing_mgr.approve_device(peer_fp, f"Peer_{peer_fp}", ip=peer_ip)
            else:
                return
        else:
            self.pairing_mgr.update_device_ip(peer_fp, peer_ip)

        now = time.time()
        last_sync = self._last_sync_times.get(peer_fp, 0)
        if now - last_sync > 15:
            self.sync_with_peer(peer_ip, peer_port, peer_fp)

    def broadcast_hello(self):
        packet = create_discovery_packet(
            device_id=self.pairing_mgr.local_fingerprint,
            token=self.cluster_token,
            sync_port=self.sync_port,
            pkt_type="hello",
            key_id=self.key_id,
            state=self.local_state,
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.sendto(packet, ("<broadcast>", self.discovery_port))
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def discover_peers(self, timeout: float = 1.5, direct_ips: Optional[list[str]] = None) -> dict[str, dict[str, Any]]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.3)

        found: dict[str, dict[str, Any]] = {}
        probe_pkt = create_discovery_packet(
            device_id=self.pairing_mgr.local_fingerprint,
            token=self.cluster_token,
            sync_port=self.sync_port,
            pkt_type="probe",
            key_id=self.key_id,
            state=self.local_state,
        )

        try:
            sock.sendto(probe_pkt, ("<broadcast>", self.discovery_port))
        except Exception:
            pass

        targets = set(direct_ips or [])
        for fp, info in self.pairing_mgr.load_trusted_devices().items():
            known_ip = info.get("ip")
            if known_ip and known_ip not in ("127.0.0.1", "0.0.0.0", "localhost"):
                targets.add(known_ip)

        for tip in targets:
            try:
                sock.sendto(probe_pkt, (tip, self.discovery_port))
            except Exception:
                pass

        start_time = time.time()
        while time.time() - start_time < timeout:
            remaining = max(0.05, timeout - (time.time() - start_time))
            try:
                r, _, _ = select.select([sock], [], [], remaining)
                if not r:
                    break
                data, addr = sock.recvfrom(4096)
                valid, pkt, verr = verify_discovery_packet(
                    data, self.cluster_token, expected_key_id=self.key_id,
                )
                if not valid and verr == "outdated_protocol":
                    self.outdated_peers[addr[0]] = time.time()
                    continue
                if valid and pkt:
                    peer_fp = str(pkt.get("device_id", "")).upper()
                    peer_port = pkt.get("sync_port", DEFAULT_SYNC_PORT)
                    if peer_fp and peer_fp != self.pairing_mgr.local_fingerprint.upper():
                        found[peer_fp] = {"ip": addr[0], "sync_port": peer_port, "state": str(pkt.get("state") or "")}
                        # 有金鑰即群組成員：HMAC 已證明對方持有群組金鑰
                        if self.key_id:  # 只對明確設定的群組金鑰自動信任；舊版預設金鑰維持人工核准
                            self.pairing_mgr.auto_trust_key_holder(peer_fp, addr[0], group=str(self.key_id))
                        if self.pairing_mgr.is_trusted(peer_fp):
                            self.pairing_mgr.update_device_ip(peer_fp, addr[0])
            except (socket.timeout, OSError):
                break

        try:
            sock.close()
        except OSError:
            pass
        return found

    def _run_discovery_listener(self, generation: Optional[int] = None, ready: Optional[threading.Event] = None):
        # ARCH-02：與 TCP 伺服器相同——區域 socket、世代相符才在鎖下發布、結束時只清自己的參照
        if generation is None:
            generation = self._server_generation
        try:
            with self._server_sock_lock:
                if not self.is_running or generation != self._server_generation:
                    return
                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    udp.bind(("0.0.0.0", self.discovery_port))
                    udp.settimeout(1.0)
                except Exception as e:
                    udp.close()
                    print(tr(f"❌ [MeshDaemon] UDP 探針監聽綁定失敗 ({self.discovery_port}): {e}", f"❌ [MeshDaemon] UDP discovery listener failed to bind ({self.discovery_port}): {e}"))
                    return
                self._udp_sock = udp
        finally:
            if ready is not None:
                ready.set()

        try:
            while self.is_running and generation == self._server_generation:
                try:
                    data, addr = udp.recvfrom(4096)
                    valid, pkt, _ = verify_discovery_packet(
                        data, self.cluster_token, seen_nonces=self.seen_nonces, expected_key_id=self.key_id,
                    )
                    if valid and pkt:
                        peer_fp = str(pkt.get("device_id", "")).upper()
                        peer_port = pkt.get("sync_port", DEFAULT_SYNC_PORT)
                        pkt_type = pkt.get("type", "hello")
                        peer_ip = addr[0]

                        if peer_fp and peer_fp != self.pairing_mgr.local_fingerprint.upper():
                            if self.key_id:
                                self.pairing_mgr.auto_trust_key_holder(peer_fp, peer_ip, group=str(self.key_id))
                            if self.pairing_mgr.is_trusted(peer_fp):
                                self.pairing_mgr.update_device_ip(peer_fp, peer_ip)

                            if pkt_type in ("hello", "probe"):
                                try:
                                    reply_pkt = create_discovery_packet(
                                        device_id=self.pairing_mgr.local_fingerprint,
                                        token=self.cluster_token,
                                        sync_port=self.sync_port,
                                        pkt_type="probe_reply",
                                        key_id=self.key_id,
                                        state=self.local_state,
                                    )
                                    udp.sendto(reply_pkt, addr)
                                except Exception:
                                    pass

                            if pkt_type != "probe_reply" and self.is_running and not self._serve_once_mode:
                                threading.Thread(
                                    target=self.handle_discovered_peer,
                                    args=(peer_ip, peer_port, peer_fp),
                                    daemon=True,
                                ).start()
                except socket.timeout:
                    continue
                except OSError:
                    break
        finally:
            with self._server_sock_lock:
                if self._udp_sock is udp:
                    self._udp_sock = None
            try:
                udp.close()
            except OSError:
                pass

    def _run_heartbeat_loop(self, generation: Optional[int] = None):
        # ARCH-02：舊世代的心跳執行緒在 stop／start 後自行結束，不與新世代重複廣播
        if generation is None:
            generation = self._server_generation

        def alive() -> bool:
            return self.is_running and generation == self._server_generation

        while alive():
            self.broadcast_hello()
            for _ in range(30):
                if not alive():
                    break
                time.sleep(1)

    def start(self, background: bool = True):
        # ARCH-02：生命週期轉換（start／stop／serve_once 進出）一律在 _server_sock_lock 內完成，並以世代區分。
        with self._server_sock_lock:
            if self.is_running:
                return
            self.is_running = True
            self._serve_once_mode = False  # start() 為常駐模式；舊 serve_once 殘留的模式旗標不得影響本世代
            self._server_generation += 1
            generation = self._server_generation

        server_ready = threading.Event()
        disc_ready = threading.Event()
        try:
            t_server = threading.Thread(target=self._run_sync_server, args=(generation, server_ready), daemon=True)
            t_disc = threading.Thread(target=self._run_discovery_listener, args=(generation, disc_ready), daemon=True)
            t_hb = threading.Thread(target=self._run_heartbeat_loop, args=(generation,), daemon=True)
            threads = [t_server, t_disc, t_hb]  # 區域清單：並行的另一次 start() 不會讓這裡啟動到別的世代的執行緒
            for t in threads:
                t.start()
            with self._server_sock_lock:
                if generation == self._server_generation:
                    self._threads = threads
        except Exception:
            # 執行緒啟動失敗：只停止本世代（已啟動的執行緒會因 is_running／世代不符自行結束）
            self.stop(generation)
            raise
        # 等伺服器開始監聽（或綁定失敗）才返回，呼叫端不會在監聽前連線而被拒；最多 2 秒
        server_ready.wait(timeout=2.0)
        disc_ready.wait(timeout=2.0)
        with self._server_sock_lock:
            listening = self._server_sock is not None and generation == self._server_generation
            # 探索監聽為輔助功能：綁定失敗不阻止 TCP 同步，但如實回報；即時狀態可查 discovery_listening
            discovery_ok = self._udp_sock is not None and generation == self._server_generation

        if not listening:
            # TCP 綁定失敗或逾時：停止本世代，讓呼叫端可直接重試 start()
            self.stop(generation)
            raise RuntimeError(tr(f"MeshDaemon TCP 同步伺服器未就緒（綁定失敗或逾時），Port: {self.sync_port}", f"MeshDaemon TCP sync server not ready (bind failed or timed out), Port: {self.sync_port}"))
        self.broadcast_hello()
        if discovery_ok:
            print(tr(f"🌐 [MeshDaemon] 守護程序已就緒 (Fingerprint: {self.pairing_mgr.local_fingerprint}, Port: {self.sync_port})", f"🌐 [MeshDaemon] Daemon ready (Fingerprint: {self.pairing_mgr.local_fingerprint}, Port: {self.sync_port})"))
        else:
            print(tr(f"⚠️ [MeshDaemon] TCP 同步已就緒，但 UDP 探索監聽未啟動 (Fingerprint: {self.pairing_mgr.local_fingerprint}, Port: {self.sync_port}, Discovery: {self.discovery_port})", f"⚠️ [MeshDaemon] TCP sync ready, but UDP discovery is not listening (Fingerprint: {self.pairing_mgr.local_fingerprint}, Port: {self.sync_port}, Discovery: {self.discovery_port})"))

        if not background:
            try:
                while self.is_running and generation == self._server_generation:
                    time.sleep(1)
            except KeyboardInterrupt:
                self.stop(generation)

    @property
    def discovery_listening(self) -> bool:
        """ARCH-02：UDP 探索監聽目前是否確實在執行（即時由持有的 socket 判斷，stop／執行緒退出後即為 False）。"""
        with self._server_sock_lock:
            return self.is_running and self._udp_sock is not None

    def stop(self, generation: Optional[int] = None):
        """停止 daemon。指定 generation 時，只有世代仍相符才停止（檢查與停止在同一把鎖內原子完成），
        已被 stop／start 取代的舊呼叫者不會停掉新伺服器。"""
        with self._server_sock_lock:
            if generation is not None and generation != self._server_generation:
                return
            self.is_running = False
            sock, self._server_sock = self._server_sock, None
            udp, self._udp_sock = self._udp_sock, None
            # 在鎖內關閉：stop() 返回前埠已釋放，緊接著的 start() 不會因舊 socket 仍佔用而綁定失敗
            for owned in (sock, udp):
                if owned:
                    # LINUX-01：Linux 上由別的執行緒 close() 不會喚醒阻塞中的 accept()／recvfrom()，
                    # 核心會保留監聽直到該呼叫逾時返回，緊接的 start() 便綁定失敗（Address already in use）。
                    # 先 shutdown() 立即喚醒並停止監聽；macOS／Windows 對未連線 socket 可能回報錯誤，忽略即可。
                    try:
                        owned.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    try:
                        owned.close()
                    except OSError:
                        pass
        print(tr("🛑 [MeshDaemon] 守護程序已安全停止。", "🛑 [MeshDaemon] Daemon stopped safely."))
