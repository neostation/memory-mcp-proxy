#!/usr/bin/env python3
"""BUG-15 測試：驗證 _msvcrt_lock_with_backoff 退避序列、成功即返回與逾時拋出原 OSError。"""

from __future__ import annotations

import errno
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import memory.journal as journal_mod


class TestBug15LockBackoff(unittest.TestCase):
    def test_backoff_sequence_and_early_success(self) -> None:
        sleeps: list[float] = []
        now = [0.0]
        attempts = [0]

        def fake_locking(_fd: int, _mode: int, _nbytes: int) -> None:
            attempts[0] += 1
            if attempts[0] <= 6:
                raise OSError(errno.EACCES, "locked")

        def fake_sleep(sec: float) -> None:
            sleeps.append(round(sec * 1000.0, 3))
            now[0] += sec

        with tempfile.TemporaryFile() as tf:
            journal_mod._msvcrt_lock_with_backoff(
                tf.fileno(),
                timeout=10.0,
                _locking=fake_locking,
                _sleep=fake_sleep,
                _monotonic=lambda: now[0],
            )
        self.assertEqual(attempts[0], 7)
        self.assertEqual(sleeps, [5.0, 10.0, 20.0, 40.0, 50.0, 50.0])

    def test_timeout_raises_original_oserror(self) -> None:
        now = [0.0]
        err = OSError(errno.EACCES, "still locked")

        def always_locked(_fd: int, _mode: int, _nbytes: int) -> None:
            raise err

        def fake_sleep(sec: float) -> None:
            now[0] += sec

        with tempfile.TemporaryFile() as tf, self.assertRaises(OSError) as ctx:
            journal_mod._msvcrt_lock_with_backoff(
                tf.fileno(),
                timeout=0.1,
                _locking=always_locked,
                _sleep=fake_sleep,
                _monotonic=lambda: now[0],
            )
        self.assertIs(ctx.exception, err)

    def test_non_contention_oserror_eio_raises_immediately_without_sleep(self) -> None:
        sleeps: list[float] = []
        err = OSError(errno.EIO, "io error")

        def io_fail(_fd: int, _mode: int, _nbytes: int) -> None:
            raise err

        with tempfile.TemporaryFile() as tf, self.assertRaises(OSError) as ctx:
            journal_mod._msvcrt_lock_with_backoff(
                tf.fileno(),
                timeout=10.0,
                _locking=io_fail,
                _sleep=lambda s: sleeps.append(s),
                _monotonic=lambda: 0.0,
            )
        self.assertIs(ctx.exception, err)
        self.assertEqual(sleeps, [], "非鎖競爭 OSError(EIO) 必須立即拋出，不得呼叫 sleep")


if __name__ == "__main__":
    unittest.main()
