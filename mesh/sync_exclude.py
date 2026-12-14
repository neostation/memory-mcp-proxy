"""FEAT-05：技能刪除標記（Tombstone）與同步排除清單管理模組（D71–D75）。
English: skill deletion tombstones and sync exclusion lists.

僅使用 Python 標準函式庫；所有檔案寫入採原子替換，POSIX 環境設定 0600 權限。
"""

from __future__ import annotations

try:
    from memory.i18n import tr
except Exception:  # noqa: BLE001  語言模組缺席時維持中文
    def tr(zh: str, en: str) -> str:  # type: ignore[misc]
        return zh

import argparse
import contextlib
import datetime as dt
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

if os.name == "nt":
    import msvcrt
else:
    import fcntl

EXCLUDE_VERSION = 1
TOMBSTONE_VERSION = 1
DEFAULT_ABSENCE_SECONDS = 120.0
DEFAULT_ABSENCE_ROUNDS = 2
DEFAULT_REINSTALL_ROUNDS = 2
MASS_ABSENCE_MIN_COUNT = 3
MASS_ABSENCE_MIN_RATIO = 0.5


def _iso_from_ts(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _CrossProcessLockTimeout(OSError):
    """跨程序檔案鎖逾時。"""


@contextlib.contextmanager
def _cross_process_lock(lock_path: Path, *, retries: int = 80, delay: float = 0.025) -> Iterator[None]:
    """跨平台（POSIX fcntl / Windows msvcrt）有限重試非阻塞檔案鎖。"""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600 if os.name != "nt" else 0o666)
    try:
        acquired = False
        for attempt in range(max(1, retries)):
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError:
                if attempt + 1 < retries:
                    time.sleep(delay)
        if not acquired:
            raise _CrossProcessLockTimeout(tr(f"無法取得跨程序鎖: {lock_path.name}", f"Could not acquire the cross-process lock: {lock_path.name}"))
        try:
            yield
        finally:
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(fd)


def _atomic_write_json(path: Path, payload: Dict[str, Any], *, retries: int = 5, delay: float = 0.05) -> bool:
    """原子寫入 JSON 設定檔（遇 Windows 獨佔鎖定時有限重試，失敗回傳 False 且不留暫存檔）。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    except OSError:
        return False
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        for attempt in range(max(1, retries)):
            try:
                os.replace(tmp_path, path)
                if os.name != "nt":
                    os.chmod(path, 0o600)
                return True
            except OSError:
                if attempt + 1 < retries:
                    time.sleep(delay)
                else:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                    return False
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return False


def _backup_corrupt_file(path: Path, ts: float) -> bool:
    """保留損毀或版本不符的設定檔為 .corrupt 副本，並驗證副本位元組與原檔一致。"""
    if not path.exists():
        return True
    try:
        orig_bytes = path.read_bytes()
    except OSError:
        return False
    stamp = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    corrupt_path = path.with_name(f"{path.name}.corrupt.{stamp}")
    if corrupt_path.exists():
        corrupt_path = path.with_name(f"{path.name}.corrupt.{stamp}.{os.getpid()}")
    try:
        os.replace(path, corrupt_path)
        if os.name != "nt":
            os.chmod(corrupt_path, 0o600)
        if not corrupt_path.is_file() or corrupt_path.read_bytes() != orig_bytes:
            return False
        return True
    except OSError:
        return False


def _compute_skill_hash_prefix(skill_dir: Path) -> Optional[str]:
    """計算技能目錄內容雜湊前綴；若目錄無任何檔案則回傳 None（空殼）。"""
    files_meta: List[str] = []
    try:
        for p in sorted(skill_dir.rglob("*")):
            if p.is_file() and not p.is_symlink():
                rel = p.relative_to(skill_dir).as_posix()
                h = hashlib.sha256(p.read_bytes()).hexdigest()[:16]
                files_meta.append(f"{rel}:{h}")
    except OSError:
        return None
    if not files_meta:
        return None
    return hashlib.sha256("|".join(files_meta).encode("utf-8")).hexdigest()[:12]


class SyncExcludeManager:
    """集中管理 sync_exclude.json 與 skill_tombstones.json 之載入、過濾與狀態機推進。"""

    def __init__(
        self,
        agents_root: Path,
        *,
        clock: Optional[Callable[[], float]] = None,
        mass_absence_min_count: int = MASS_ABSENCE_MIN_COUNT,
        mass_absence_min_ratio: float = MASS_ABSENCE_MIN_RATIO,
    ) -> None:
        self.agents_root = Path(agents_root)
        self.conf_dir = self.agents_root / "conf"
        self.exclude_file = self.conf_dir / "sync_exclude.json"
        self.tombstone_file = self.conf_dir / "skill_tombstones.json"
        self._clock: Callable[[], float] = clock or time.time
        self._mass_absence_min_count = int(mass_absence_min_count)
        self._mass_absence_min_ratio = float(mass_absence_min_ratio)
        self._lock = threading.RLock()

        self._exclude_cache_key: Optional[Tuple[int, int]] = None
        self._exclude_data: Dict[str, Any] = self._empty_exclude()
        self._tombstone_cache_key: Optional[Tuple[int, int]] = None
        self._tombstone_data: Dict[str, Any] = self._empty_tombstones()
        self._has_loaded_exclude: bool = False
        self._has_loaded_tombstone: bool = False
        self._skills_paused: bool = False
        self._lock_file = self.conf_dir / ".sync_exclude.lock"
        self.last_config_error: str = ""
        self.last_warning: str = ""

    @staticmethod
    def _empty_exclude() -> Dict[str, Any]:
        return {"version": EXCLUDE_VERSION, "skills": [], "paths": []}

    @staticmethod
    def _empty_tombstones() -> Dict[str, Any]:
        return {
            "version": TOMBSTONE_VERSION,
            "seen": {},
            "absent": {},
            "reinstall_streak": {},
            "tombstones": {},
        }

    def _load_json_safe(
        self,
        path: Path,
        expected_version: int,
        empty_factory: Callable[[], Dict[str, Any]],
        prev_data: Optional[Dict[str, Any]] = None,
        *,
        backup_on_corrupt: bool = False,
    ) -> Tuple[Dict[str, Any], bool]:
        """載入 JSON 設定檔；區分暫時性 OSError（保留上一次成功設定不改名）與內容損毀（備份 .corrupt）。"""
        if not path.exists():
            return empty_factory(), False
        try:
            raw = path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict) or parsed.get("version") != expected_version:
                raise ValueError("invalid_schema_or_version")
            return parsed, False
        except OSError as exc:
            self.last_config_error = f"{path.name}: transient_read_error: {exc}"
            return (dict(prev_data) if prev_data is not None else empty_factory()), True
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            self.last_config_error = f"{path.name}: corrupt: {exc}"
            if backup_on_corrupt:
                if not _backup_corrupt_file(path, self._clock()):
                    self.last_config_error = f"{path.name}: corrupt_backup_failed"
                    return (dict(prev_data) if prev_data is not None else empty_factory()), True
                return empty_factory(), False
            return (dict(prev_data) if prev_data is not None else empty_factory()), True

    def reload_if_changed(self) -> None:
        """依檔案 mtime_ns 與 size 快取重載設定檔；損毀時安全失敗，啟動即遇暫時性讀取錯誤則暫停技能同步（D81）。"""
        with self._lock:
            self.last_config_error = ""
            paused = False
            # 1. sync_exclude.json
            if not self.exclude_file.exists():
                self._exclude_cache_key = None
                self._exclude_data = self._empty_exclude()
                self._has_loaded_exclude = True
            else:
                try:
                    st = self.exclude_file.stat()
                    key: Optional[Tuple[int, int]] = (st.st_mtime_ns, st.st_size)
                except OSError:
                    key = None
                if key is None or key != self._exclude_cache_key:
                    data, transient = self._load_json_safe(
                        self.exclude_file, EXCLUDE_VERSION, self._empty_exclude, self._exclude_data
                    )
                    if transient:
                        paused = True
                    else:
                        skills = [str(s) for s in data.get("skills", []) if isinstance(s, str) and s.strip()]
                        paths = [str(p) for p in data.get("paths", []) if isinstance(p, str) and p.strip()]
                        self._exclude_data = {"version": EXCLUDE_VERSION, "skills": skills, "paths": paths}
                        if not transient:
                            self._has_loaded_exclude = True
                    self._exclude_cache_key = None if (self.last_config_error or transient) else key

            # 2. skill_tombstones.json
            if not self.tombstone_file.exists():
                self._tombstone_cache_key = None
                self._tombstone_data = self._empty_tombstones()
                self._has_loaded_tombstone = True
            else:
                try:
                    st = self.tombstone_file.stat()
                    key = (st.st_mtime_ns, st.st_size)
                except OSError:
                    key = None
                if key is None or key != self._tombstone_cache_key:
                    data, transient = self._load_json_safe(
                        self.tombstone_file, TOMBSTONE_VERSION, self._empty_tombstones, self._tombstone_data
                    )
                    if transient:
                        paused = True
                    else:
                        self._tombstone_data = {
                            "version": TOMBSTONE_VERSION,
                            "seen": dict(data.get("seen") or {}) if isinstance(data.get("seen"), dict) else {},
                            "absent": dict(data.get("absent") or {}) if isinstance(data.get("absent"), dict) else {},
                            "reinstall_streak": dict(data.get("reinstall_streak") or {}) if isinstance(data.get("reinstall_streak"), dict) else {},
                            "tombstones": dict(data.get("tombstones") or {}) if isinstance(data.get("tombstones"), dict) else {},
                        }
                        if not transient:
                            self._has_loaded_tombstone = True
                    self._tombstone_cache_key = None if (self.last_config_error or transient) else key

            self._skills_paused = paused
            if paused:
                self.last_warning = tr("因暫時性讀取錯誤，本輪暫停技能同步", "Skill sync paused for this round due to a temporary read error")

    @property
    def excluded_skills(self) -> Set[str]:
        return set(self._exclude_data.get("skills", []))

    @property
    def excluded_paths(self) -> List[str]:
        return list(self._exclude_data.get("paths", []))

    @property
    def tombstoned_skills(self) -> Set[str]:
        return set(self._tombstone_data.get("tombstones", {}).keys())

    def is_skill_excluded(self, skill_name: str) -> bool:
        """判斷技能是否被排除清單或刪除標記命中（D81 暫停狀態下所有技能一律視為排除）。"""
        with self._lock:
            if self._skills_paused:
                return True
            return skill_name in self.excluded_skills or skill_name in self.tombstoned_skills

    def is_rel_excluded(self, rel_posix: str) -> bool:
        """判斷相對 agents_root 的 POSIX 路徑是否被排除清單或刪除標記命中。"""
        with self._lock:
            norm = rel_posix.replace("\\", "/").lstrip("./")
            if norm.startswith("skills/"):
                if self._skills_paused:
                    return True
                parts = norm.split("/", 2)
                if len(parts) >= 2 and self.is_skill_excluded(parts[1]):
                    return True
            for pat in self.excluded_paths:
                pat_norm = pat.replace("\\", "/").lstrip("./")
                if fnmatch.fnmatch(norm, pat_norm):
                    return True
                if pat_norm.endswith("/**") and norm.startswith(pat_norm[:-3].rstrip("/") + "/"):
                    return True
            return False

    def advance_tombstones(
        self,
        skills_root: Path,
        *,
        builtin_excluded: Iterable[str] = (),
        applying_skills: Optional[Set[str]] = None,
        on_tombstone: Optional[Callable[[str], None]] = None,
    ) -> List[str]:
        """推進自動標記狀態機，回傳本輪新標記的技能名稱清單（D73/D77/D80/D81/D82/D83）。"""
        # D83：先在鎖外掃描技能目錄並計算雜湊，避免持鎖期間做完整 I/O
        if not skills_root.exists():
            with self._lock:
                self.last_warning = ""
                self.reload_if_changed()
            return []
        try:
            entries = list(skills_root.iterdir())
        except OSError:
            with self._lock:
                self.last_warning = ""
                self.reload_if_changed()
            return []

        builtin_set = set(builtin_excluded)
        present_hashes: Dict[str, str] = {}
        shell_skills: Set[str] = set()
        for d in entries:
            if not (d.is_dir() or (d.is_symlink() and d.exists())):
                continue
            if d.name in builtin_set:
                continue
            h = _compute_skill_hash_prefix(d)
            if h is None:
                shell_skills.add(d.name)
            else:
                present_hashes[d.name] = h

        with self._lock:
            self.last_warning = ""
            self.reload_if_changed()
            if self._skills_paused:
                return []

            applying_set = set(applying_skills or ())
            now = self._clock()
            now_iso = _iso_from_ts(now)

            seen = dict(self._tombstone_data.get("seen", {}))
            absent = dict(self._tombstone_data.get("absent", {}))
            reinstall_streak = dict(self._tombstone_data.get("reinstall_streak", {}))
            tombstones = dict(self._tombstone_data.get("tombstones", {}))
            dirty = False
            newly_tombstoned: List[str] = []

            # D77 保護 1：根目錄存在且可讀，但完全沒有任何技能目錄且 seen 非空 -> 疑似未掛載，本輪不做缺席判斷
            if seen and not present_hashes and not shell_skills:
                self.last_warning = "skills_root_empty_suspect_unmounted"
                return []

            # 1. 處理本機存在的技能（更新 seen 或處理自動標記重新安裝）
            for s_name, h in present_hashes.items():
                if s_name in absent:
                    del absent[s_name]
                    dirty = True
                if s_name in tombstones:
                    reason = tombstones[s_name].get("reason", "auto")
                    if reason == "manual":
                        continue
                    streak = int(reinstall_streak.get(s_name, 0)) + 1
                    if streak >= DEFAULT_REINSTALL_ROUNDS:
                        del tombstones[s_name]
                        reinstall_streak.pop(s_name, None)
                        seen[s_name] = {"hash": h, "last_seen": now_iso}
                    else:
                        reinstall_streak[s_name] = streak
                    dirty = True
                else:
                    prev = seen.get(s_name)
                    if not isinstance(prev, dict) or prev.get("hash") != h or prev.get("last_seen") != now_iso:
                        seen[s_name] = {"hash": h, "last_seen": now_iso}
                        dirty = True

            # 2. D77 保護 2：計算本輪同時缺席的曾見過技能，達門檻（>= 3 且 >= 50%）則本輪不標記且不累加
            absent_candidates = [
                s_name
                for s_name in seen
                if s_name not in present_hashes
                and s_name not in shell_skills
                and s_name not in applying_set
                and s_name not in tombstones
                and not (skills_root / s_name).exists()
            ]
            if (
                seen
                and len(absent_candidates) >= self._mass_absence_min_count
                and (len(absent_candidates) / len(seen)) >= self._mass_absence_min_ratio
            ):
                self.last_warning = f"mass_absence_guard_triggered:{len(absent_candidates)}/{len(seen)}"
                if dirty:
                    def _update_seen_only(fresh: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], None]:
                        f_seen = dict(fresh.get("seen", {}))
                        f_seen.update(seen)
                        return {
                            "version": TOMBSTONE_VERSION,
                            "seen": f_seen,
                            "absent": dict(fresh.get("absent", {})),
                            "reinstall_streak": dict(fresh.get("reinstall_streak", {})),
                            "tombstones": dict(fresh.get("tombstones", {})),
                        }, None
                    self._mutate_config_locked("tombstone", _update_seen_only)
                return []

            def _apply_advance(fresh: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], List[str]]:
                f_seen = dict(fresh.get("seen", {}))
                f_absent = dict(fresh.get("absent", {}))
                f_streak = dict(fresh.get("reinstall_streak", {}))
                f_tombs = dict(fresh.get("tombstones", {}))
                f_dirty = False
                f_newly: List[str] = []

                for k, v in seen.items():
                    if f_seen.get(k) != v:
                        f_seen[k] = v
                        f_dirty = True

                for s_name, h_pref in present_hashes.items():
                    if s_name in f_absent:
                        f_absent.pop(s_name, None)
                        f_dirty = True
                    if s_name in f_tombs and isinstance(f_tombs[s_name], dict) and f_tombs[s_name].get("reason") != "manual":
                        if h_pref is not None:
                            rec = f_streak.get(s_name, 0)
                            cnt = (int(rec.get("count", 0)) if isinstance(rec, dict) else int(rec)) + 1
                            if cnt >= DEFAULT_REINSTALL_ROUNDS:
                                f_tombs.pop(s_name, None)
                                f_streak.pop(s_name, None)
                            else:
                                f_streak[s_name] = cnt
                            f_dirty = True
                    elif s_name in f_streak:
                        f_streak.pop(s_name, None)
                        f_dirty = True

                for s_name in absent_candidates:
                    # 鎖內再確認目錄是否真的不存在（避免鎖外計算雜湊期間被重建或刪除）
                    if (skills_root / s_name).is_dir():
                        continue
                    rec = f_absent.get(s_name)
                    if not isinstance(rec, dict):
                        f_absent[s_name] = {"first_absent_ts": now, "first_absent_at": now_iso, "count": 1}
                        f_dirty = True
                    else:
                        first_ts = float(rec.get("first_absent_ts", now))
                        count = int(rec.get("count", 0)) + 1
                        if count >= DEFAULT_ABSENCE_ROUNDS and (now - first_ts) >= DEFAULT_ABSENCE_SECONDS:
                            f_tombs[s_name] = {"deleted_at": now_iso, "reason": "auto"}
                            f_absent.pop(s_name, None)
                            f_streak.pop(s_name, None)
                            f_newly.append(s_name)
                            f_dirty = True
                        else:
                            f_absent[s_name] = {"first_absent_ts": first_ts, "first_absent_at": rec.get("first_absent_at", now_iso), "count": count}
                            f_dirty = True

                if not f_dirty:
                    return None, []
                return {
                    "version": TOMBSTONE_VERSION,
                    "seen": f_seen,
                    "absent": f_absent,
                    "reinstall_streak": f_streak,
                    "tombstones": f_tombs,
                }, f_newly

            err, f_newly = self._mutate_config_locked("tombstone", _apply_advance)
            if err:
                return []
            if on_tombstone is not None and f_newly:
                for s_name in f_newly:
                    try:
                        on_tombstone(s_name)
                    except Exception:
                        self.last_warning = f"tombstone_cleanup_failed:{s_name}"
            return f_newly or []

    def _mutate_config_locked(
        self,
        kind: str,
        mutator: Callable[[Dict[str, Any]], Tuple[Optional[Dict[str, Any]], Any]],
    ) -> Tuple[Optional[str], Any]:
        """D84：所有設定檔修改的單一「鎖內重新讀取再修改」通道。"""
        target_file = self.exclude_file if kind == "exclude" else self.tombstone_file
        expected_ver = EXCLUDE_VERSION if kind == "exclude" else TOMBSTONE_VERSION
        empty_factory = self._empty_exclude if kind == "exclude" else self._empty_tombstones
        try:
            with _cross_process_lock(self._lock_file):
                fresh_data, transient = self._load_json_safe(
                    target_file, expected_ver, empty_factory, None, backup_on_corrupt=True
                )
                if transient:
                    if "corrupt_backup_failed" in self.last_config_error:
                        self.last_warning = f"{kind}_corrupt_backup_failed"
                        self._skills_paused = True
                        return "corrupt_backup_failed", None
                    self.last_warning = tr("因暫時性讀取錯誤，本輪暫停技能同步", "Skill sync paused for this round due to a temporary read error")
                    self._skills_paused = True
                    return "read_error_paused", None
                new_data, result = mutator(fresh_data)
                if new_data is None:
                    return None, result
                if not _atomic_write_json(target_file, new_data):
                    self.last_warning = f"{kind}_write_busy_skipped"
                    return "write_busy", None
                try:
                    st = target_file.stat()
                    cache_key: Optional[Tuple[int, int]] = (st.st_mtime_ns, st.st_size)
                except OSError:
                    cache_key = None
                if kind == "exclude":
                    self._exclude_data = new_data
                    self._has_loaded_exclude = True
                    self._exclude_cache_key = cache_key
                else:
                    self._tombstone_data = new_data
                    self._has_loaded_tombstone = True
                    self._tombstone_cache_key = cache_key
                return None, result
        except _CrossProcessLockTimeout:
            self.last_warning = f"{kind}_lock_busy_skipped"
            return "lock_busy", None

    def add_exclude(self, item: str, *, is_path: bool = False, apply: bool = False) -> Dict[str, Any]:
        with self._lock:
            key = "paths" if is_path else "skills"

            def _mut(fresh: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], bool]:
                data = {"version": EXCLUDE_VERSION, "skills": list(fresh["skills"]), "paths": list(fresh["paths"])}
                changed = item not in data[key]
                if changed and apply:
                    data[key].append(item)
                    return data, True
                return None, changed

            err, changed = self._mutate_config_locked("exclude", _mut)
            if err:
                return {"ok": False, "action": "exclude-add", "target": item, "kind": key, "changed": False, "applied": False, "error": err}
            return {"ok": True, "action": "exclude-add", "target": item, "kind": key, "changed": bool(changed), "applied": apply}

    def remove_exclude(self, item: str, *, is_path: bool = False, apply: bool = False) -> Dict[str, Any]:
        with self._lock:
            key = "paths" if is_path else "skills"

            def _mut(fresh: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], bool]:
                data = {"version": EXCLUDE_VERSION, "skills": list(fresh["skills"]), "paths": list(fresh["paths"])}
                changed = item in data[key]
                if changed and apply:
                    data[key] = [x for x in data[key] if x != item]
                    return data, True
                return None, changed

            err, changed = self._mutate_config_locked("exclude", _mut)
            if err:
                return {"ok": False, "action": "exclude-remove", "target": item, "kind": key, "changed": False, "applied": False, "error": err}
            return {"ok": True, "action": "exclude-remove", "target": item, "kind": key, "changed": bool(changed), "applied": apply}

    def add_manual_tombstone(self, skill_name: str, *, apply: bool = False) -> Dict[str, Any]:
        with self._lock:
            def _mut(fresh: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], None]:
                data = dict(fresh)
                tombstones = dict(data.get("tombstones", {}))
                tombstones[skill_name] = {"deleted_at": _iso_from_ts(self._clock()), "reason": "manual"}
                data["tombstones"] = tombstones
                return (data if apply else None), None

            err, _ = self._mutate_config_locked("tombstone", _mut)
            if err:
                return {"ok": False, "action": "tombstone-add", "skill": skill_name, "applied": False, "error": err}
            return {"ok": True, "action": "tombstone-add", "skill": skill_name, "applied": apply}

    def clear_tombstone(self, skill_name: str, *, apply: bool = False) -> Dict[str, Any]:
        with self._lock:
            def _mut(fresh: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], bool]:
                data = dict(fresh)
                tombstones = dict(data.get("tombstones", {}))
                changed = skill_name in tombstones
                if changed and apply:
                    del tombstones[skill_name]
                    data["tombstones"] = tombstones
                    return data, True
                return None, changed

            err, changed = self._mutate_config_locked("tombstone", _mut)
            if err:
                return {"ok": False, "action": "tombstone-clear", "skill": skill_name, "changed": False, "applied": False, "error": err}
            return {"ok": True, "action": "tombstone-clear", "skill": skill_name, "changed": bool(changed), "applied": apply}

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            self.reload_if_changed()
            tombstones = [
                {"skill": k, "deleted_at": v.get("deleted_at"), "reason": v.get("reason")}
                for k, v in sorted(self._tombstone_data.get("tombstones", {}).items())
            ]
            return {
                "ok": True,
                "excluded_skills": sorted(self._exclude_data.get("skills", [])),
                "excluded_paths": sorted(self._exclude_data.get("paths", [])),
                "tombstones": tombstones,
                "config_error": self.last_config_error,
                "warning": self.last_warning,
                "skills_paused": self._skills_paused,
            }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=tr("FEAT-05 技能刪除標記與同步排除清單管理 CLI", "Manage skill tombstones and sync exclusions"))
    parser.add_argument("--agents-home", type=Path, default=Path.home() / ".agents", help=tr("agents 家目錄路徑", "Path to the agents home directory"))
    parser.add_argument("--apply", action="store_true", help=tr("實際寫入設定（預設僅乾跑預覽）", "Actually write the settings (default: dry-run preview)"))
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_add = sub.add_parser("exclude-add", help=tr("新增排除技能或路徑樣式", "Add an excluded skill or path pattern"))
    p_add.add_argument("target", help=tr("技能名稱或相對路徑樣式", "Skill name or relative path pattern"))
    p_add.add_argument("--path", action="store_true", help=tr("將 target 視為相對路徑樣式", "Treat target as a relative path pattern"))

    p_rm = sub.add_parser("exclude-remove", help=tr("移除排除技能或路徑樣式", "Remove an excluded skill or path pattern"))
    p_rm.add_argument("target", help=tr("技能名稱或相對路徑樣式", "Skill name or relative path pattern"))
    p_rm.add_argument("--path", action="store_true", help=tr("將 target 視為相對路徑樣式", "Treat target as a relative path pattern"))

    sub.add_parser("tombstone-list", help=tr("列出目前刪除標記", "List current tombstones"))
    p_tc = sub.add_parser("tombstone-clear", help=tr("清除指定技能之刪除標記", "Clear the tombstone for a skill"))
    p_tc.add_argument("skill", help=tr("技能名稱", "Skill name"))

    sub.add_parser("status", help=tr("顯示目前排除與標記狀態", "Show current exclusions and tombstones"))

    args = parser.parse_args(argv)
    mgr = SyncExcludeManager(args.agents_home)
    if args.cmd == "exclude-add":
        out = mgr.add_exclude(args.target, is_path=args.path, apply=args.apply)
    elif args.cmd == "exclude-remove":
        out = mgr.remove_exclude(args.target, is_path=args.path, apply=args.apply)
    elif args.cmd == "tombstone-list":
        st = mgr.get_status()
        out = {"ok": True, "tombstones": st["tombstones"], "config_error": st["config_error"]}
    elif args.cmd == "tombstone-clear":
        out = mgr.clear_tombstone(args.skill, apply=args.apply)
    else:
        out = mgr.get_status()
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
