"""階段 2 丙：AGENTS.md 觸發區塊（D31）插入、更新、移除、位元組不變與回滾測試。"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.trigger import TRIGGER_BEGIN, TRIGGER_END, execute_trigger  # noqa: E402


class TestStage2Trigger(unittest.TestCase):
    def test_insert_update_idempotent_remove_and_preserve_outside_bytes_crlf_and_lf(self) -> None:
        for nl in (b"\n", b"\r\n"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                agents = home / ".agents"
                agents.mkdir(parents=True)
                agents_md = agents / "AGENTS.md"

                prefix = (
                    b"# Global Policy" + nl
                    + b"<!-- BEGIN LOCAL_DEVICE_PATHS -->" + nl
                    + b"PROJECT_DIR=/Volumes/Projects" + nl
                    + b"<!-- END LOCAL_DEVICE_PATHS -->" + nl
                    + b"body line 1" + nl
                )
                agents_md.write_bytes(prefix)

                # 1) 預設乾跑不得改動 AGENTS.md
                dry = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "trigger", "--home-dir", str(home)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(dry.returncode, 0, dry.stderr)
                self.assertEqual(agents_md.read_bytes(), prefix)

                # 2) 套用插入，驗證區塊外位元組完全不變且含同步提示與必要內容
                ins = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "trigger", "--apply", "--home-dir", str(home)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(ins.returncode, 0, ins.stderr)
                ins_json = json.loads(ins.stdout)
                self.assertEqual(ins_json["status"], "inserted")
                self.assertIn("此變更會隨同步散布到其他設備", ins_json["sync_notice"])

                raw1 = agents_md.read_bytes()
                self.assertTrue(raw1.startswith(prefix), "插入後前段位元組必須完全不變")
                self.assertEqual(raw1.count(TRIGGER_BEGIN.encode("utf-8")), 1)
                self.assertEqual(raw1.count(TRIGGER_END.encode("utf-8")), 1)
                text1 = raw1.decode("utf-8")
                for kw in ("記憶安裝", "記憶升級", "記憶修復", "記憶安裝狀態", "嚴禁預授權"):
                    self.assertIn(kw, text1)

                # 3) 重複執行應為 unchanged 且位元組完全不變
                idem = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "trigger", "--apply", "--home-dir", str(home)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(idem.returncode, 0, idem.stderr)
                self.assertEqual(json.loads(idem.stdout)["status"], "unchanged")
                self.assertEqual(agents_md.read_bytes(), raw1)

                # 4) 變更區塊內容後執行更新（加上尾端保留內容驗證兩側位元組皆不變）
                suffix = nl + b"# Trailing Section" + nl + b"keep=true" + nl
                b_idx = raw1.index(TRIGGER_BEGIN.encode("utf-8"))
                e_idx = raw1.index(TRIGGER_END.encode("utf-8")) + len(TRIGGER_END.encode("utf-8"))
                modified_inside = (
                    raw1[:b_idx]
                    + TRIGGER_BEGIN.encode("utf-8") + nl + b"old content" + nl + TRIGGER_END.encode("utf-8")
                    + suffix
                )
                agents_md.write_bytes(modified_inside)
                upd = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "trigger", "--apply", "--home-dir", str(home)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(upd.returncode, 0, upd.stderr)
                self.assertEqual(json.loads(upd.stdout)["status"], "updated")
                raw2 = agents_md.read_bytes()
                self.assertTrue(raw2.startswith(prefix))
                self.assertTrue(raw2.endswith(suffix))

                # 5) 移除區塊後回到原本前段與後段位元組
                rem = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "trigger", "--remove", "--apply", "--home-dir", str(home)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(rem.returncode, 0, rem.stderr)
                self.assertEqual(json.loads(rem.stdout)["status"], "removed")
                raw3 = agents_md.read_bytes()
                self.assertNotIn(TRIGGER_BEGIN.encode("utf-8"), raw3)
                self.assertIn(b"LOCAL_DEVICE_PATHS", raw3)
                self.assertIn(b"# Trailing Section", raw3)

    def test_duplicate_blocks_rejected_and_rollback_restores_original(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            agents_md = agents / "AGENTS.md"

            # 1) 重複區塊必須拒絕（exit_code=2）且不改檔
            dup = (
                f"{TRIGGER_BEGIN}\na\n{TRIGGER_END}\n"
                f"{TRIGGER_BEGIN}\nb\n{TRIGGER_END}\n"
            ).encode("utf-8")
            agents_md.write_bytes(dup)
            res_dup = execute_trigger(home_dir=home, agents_home=agents, apply=True)
            self.assertFalse(res_dup["ok"])
            self.assertEqual(res_dup["exit_code"], 2)
            self.assertEqual(agents_md.read_bytes(), dup)

            # 2) 寫入後發生異常必須回滾回原始 AGENTS.md 位元組
            orig = b"# Original Header\nkeep_me=1\n"
            agents_md.write_bytes(orig)
            res_rb = execute_trigger(
                home_dir=home,
                agents_home=agents,
                apply=True,
                fault_hook=lambda _s: (_ for _ in ()).throw(RuntimeError("injected fault")),
            )
            self.assertFalse(res_rb["ok"])
            self.assertTrue(res_rb["rolled_back"])
            self.assertEqual(agents_md.read_bytes(), orig)


if __name__ == "__main__":
    unittest.main()
