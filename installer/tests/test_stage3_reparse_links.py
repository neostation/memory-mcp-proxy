"""INST-02 B 組：Windows 重解析點（含 Junction）連結判定與全模組盤點測試（D38）。"""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.fs_ops import atomic_write_bytes, read_file_once  # noqa: E402
from memory_installer.policy import PolicyViolationError, assert_no_symlink_components, is_link_or_reparse  # noqa: E402


class TestStage3ReparseLinks(unittest.TestCase):
    def test_simulated_windows_reparse_point_treated_as_link_across_fs_ops(self) -> None:
        """D38：即使 Path.is_symlink() 為 False，帶 FILE_ATTRIBUTE_REPARSE_POINT (0x0400) 也必須視為連結並拒絕寫入／讀取。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            junc_dir = home / "skills_junction"
            junc_dir.mkdir()
            target_file = junc_dir / "SKILL.md"
            target_file.write_text("# skill\n", encoding="utf-8")

            orig_lstat = Path.lstat

            def fake_lstat(self: Path, *args, **kwargs):
                st = orig_lstat(self, *args, **kwargs)
                if self == junc_dir:
                    return SimpleNamespace(st_mode=st.st_mode, st_file_attributes=0x0400)
                return SimpleNamespace(st_mode=st.st_mode, st_file_attributes=0)

            with mock.patch.object(Path, "is_symlink", return_value=False), mock.patch.object(Path, "lstat", fake_lstat):
                self.assertTrue(is_link_or_reparse(junc_dir))
                self.assertFalse(is_link_or_reparse(target_file))
                with self.assertRaises(PolicyViolationError):
                    assert_no_symlink_components(target_file, anchor=home)
                with self.assertRaises(PolicyViolationError):
                    read_file_once(target_file, anchor=home)
                with self.assertRaises(PolicyViolationError):
                    atomic_write_bytes(target_file, b"overwrite", anchor=home)

    def test_no_raw_is_symlink_outside_is_link_or_reparse(self) -> None:
        """盤點確認 memory_installer 與 tools 內除共用連結判斷函式外無其他直接使用 .is_symlink() 或 S_ISLNK()。"""
        offenders = []
        for scan_dir in (INSTALLER_DIR / "memory_installer", INSTALLER_DIR / "tools"):
            for py in sorted(scan_dir.rglob("*.py")):
                text = py.read_text(encoding="utf-8")
                if ".is_symlink()" in text:
                    if py.name != "policy.py" or text.count(".is_symlink()") != 1:
                        offenders.append(f"{py}:is_symlink")
                if "S_ISLNK" in text and py.name != "policy.py":
                    offenders.append(f"{py}:S_ISLNK")
        self.assertEqual(offenders, [], f"發現未統一使用 is_link_or_reparse / is_stat_link_or_reparse 的檔案: {offenders}")


if __name__ == "__main__":
    unittest.main()
