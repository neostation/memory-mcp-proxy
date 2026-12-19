"""階段 2 丙：AGENTS.md 觸發區塊（D31）插入、更新、移除、位元組不變與回滾測試。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.trigger import TRIGGER_BEGIN, TRIGGER_END, execute_trigger  # noqa: E402

# 1.7.1 以前寫入 AGENTS.md 的舊版中文區塊（用來驗證升級為英文區塊）
_LEGACY_ZH_BLOCK = (
    f"{TRIGGER_BEGIN}\n"
    "## 記憶安裝與維護觸發（Memory Install Trigger）\n"
    "- **觸發語句**：「記憶安裝」、「記憶升級」、「記憶修復」、「記憶安裝狀態」。\n"
    f"{TRIGGER_END}"
)


def _han_outside_quotes(text: str) -> str:
    """去掉「」引號內的觸發語句後，回傳仍含漢字的字元（用來確認英文區塊的說明不是中文）。"""
    import re

    stripped = re.sub(r"「[^」]*」", "", text)
    return "".join(ch for ch in stripped if "\u4e00" <= ch <= "\u9fff")


class TestTriggerEnglishBlock(unittest.TestCase):
    """AGENTS.md 為英文主檔：觸發區塊說明為英文，觸發語句同時列出英文與中文。"""

    @staticmethod
    def _setup(tmp: str) -> tuple:
        home = Path(tmp) / "home"
        agents = home / ".agents"
        agents.mkdir(parents=True)
        en = agents / "AGENTS.md"
        en.write_bytes(b"# Policy\nbody\n")
        return home, agents, en

    @staticmethod
    def _block(raw: bytes) -> str:
        text = raw.decode("utf-8")
        return text[text.index(TRIGGER_BEGIN):text.index(TRIGGER_END)]

    def test_block_is_english_with_bilingual_trigger_phrases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, agents, en = self._setup(tmp)
            res = execute_trigger(home_dir=home, agents_home=agents, apply=True)
            self.assertTrue(res["ok"], res)
            blk = self._block(en.read_bytes())
            self.assertEqual(_han_outside_quotes(blk), "", "英文區塊除觸發語句外不得含中文")
            for kw in ("install memory", "repair memory", "記憶安裝", "記憶修復", "never pre-authorize"):
                self.assertIn(kw, blk)

    def test_mixed_newlines_follow_majority_and_existing_block(self) -> None:
        """回歸：檔案多數為 LF、只有本機區塊是 CRLF（Windows 同步後的常態）時，觸發區塊須用 LF，
        已存在的 LF 區塊也不得被改寫成 CRLF，否則同步回其他設備會造成來回改寫。"""
        mixed = (
            b"# Policy\nline a\nline b\nline c\n"
            b"<!-- BEGIN LOCAL_DEVICE_PATHS -->\r\n- `OS`: `Windows`\r\n<!-- END LOCAL_DEVICE_PATHS -->\r\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            home, agents, en = self._setup(tmp)
            en.write_bytes(mixed)
            ins = execute_trigger(home_dir=home, agents_home=agents, apply=True)
            self.assertEqual(ins["status"], "inserted", ins)
            raw = en.read_bytes()
            b_idx = raw.index(TRIGGER_BEGIN.encode("utf-8"))
            self.assertNotIn(b"\r\n", raw[b_idx:], "新插入的區塊應採檔案多數的 LF")
            self.assertTrue(raw.startswith(mixed), "區塊外位元組不得變動")

            again = execute_trigger(home_dir=home, agents_home=agents, apply=True)
            self.assertEqual(again["status"], "unchanged", "既有 LF 區塊不得因檔內有 CRLF 而被改寫")
            self.assertEqual(en.read_bytes(), raw)

            rem = execute_trigger(home_dir=home, agents_home=agents, remove=True, apply=True)
            self.assertTrue(rem["ok"], rem)
            self.assertEqual(en.read_bytes(), mixed)

    def test_legacy_chinese_block_upgrades_to_english_and_still_removes_exactly(self) -> None:
        """回歸：更新區塊後須同步更新插入紀錄，之後移除才能逐位元組還原（不落入保守移除）。"""
        with tempfile.TemporaryDirectory() as tmp:
            home, agents, en = self._setup(tmp)
            base = en.read_bytes()
            execute_trigger(home_dir=home, agents_home=agents, apply=True)
            raw = en.read_bytes().decode("utf-8")
            legacy = raw[:raw.index(TRIGGER_BEGIN)] + _LEGACY_ZH_BLOCK + raw[raw.index(TRIGGER_END) + len(TRIGGER_END):]
            en.write_bytes(legacy.encode("utf-8"))
            # 模擬舊版插入紀錄記的是舊區塊
            state_path = agents / "backups" / "installer_trigger_state.json"
            state = json.loads(state_path.read_text(encoding="utf-8"))
            import base64 as _b64
            key = next(k for k in state if k.endswith("AGENTS.md"))
            state[key]["block_b64"] = _b64.b64encode(_LEGACY_ZH_BLOCK.encode("utf-8")).decode("ascii")
            state_path.write_text(json.dumps(state), encoding="utf-8")

            upd = execute_trigger(home_dir=home, agents_home=agents, apply=True)
            self.assertEqual(upd["status"], "updated", upd)
            self.assertIn("install memory", self._block(en.read_bytes()))

            rem = execute_trigger(home_dir=home, agents_home=agents, remove=True, apply=True)
            self.assertTrue(rem["ok"], rem)
            self.assertNotIn("note", rem, "不應落入保守移除")
            self.assertEqual(en.read_bytes(), base)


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
                # AGENTS.md 為英文主檔：說明為英文，觸發語句同時列出中文與英文
                for kw in ("記憶安裝", "記憶升級", "記憶修復", "記憶安裝狀態", "install memory", "never pre-authorize"):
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

    def test_d35_seven_fixtures_exact_roundtrip_0600_mode_and_conservative_remove(self) -> None:
        """D35：七種夾具插入後移除皆逐位元組還原、保留 0600 權限、編輯相鄰內容後保守移除。"""
        fixtures = {
            "lf": b"# Header\nbody\n",
            "crlf": b"# Header\r\nbody\r\n",
            "mixed_nl": b"# Header\r\nbody_lf\nline3\r\n",
            "no_trailing_nl": b"# Header\nbody_without_nl",
            "empty": b"",
            "with_local_paths": (
                b"# Header\n"
                b"<!-- BEGIN LOCAL_DEVICE_PATHS -->\n"
                b"ROOT=/Volumes/Projects\n"
                b"<!-- END LOCAL_DEVICE_PATHS -->\n"
            ),
            "adjacent_blank_lines": b"# Header\n\n\n",
        }
        for name, orig_bytes in fixtures.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                agents = home / ".agents"
                agents.mkdir(parents=True)
                agents_md = agents / "AGENTS.md"
                agents_md.write_bytes(orig_bytes)
                if os.name != "nt":
                    agents_md.chmod(0o600)

                ins = execute_trigger(home_dir=home, agents_home=agents, apply=True)
                self.assertTrue(ins["ok"], f"{name}: {ins}")
                if os.name != "nt":
                    self.assertEqual(agents_md.lstat().st_mode & 0o777, 0o600, name)

                rem = execute_trigger(home_dir=home, agents_home=agents, remove=True, apply=True)
                self.assertTrue(rem["ok"], f"{name}: {rem}")
                self.assertEqual(agents_md.read_bytes(), orig_bytes, f"{name}: 插入後移除應逐位元組還原")
                if os.name != "nt":
                    self.assertEqual(agents_md.lstat().st_mode & 0o777, 0o600, name)

        # 使用者在區塊旁編輯過之後的保守移除：保留相鄰使用者內容且回傳說明
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            agents_md = agents / "AGENTS.md"
            agents_md.write_bytes(b"# Header\n")
            execute_trigger(home_dir=home, agents_home=agents, apply=True)
            edited = agents_md.read_bytes() + b"# User added after block\nkeep_user_line=true\n"
            agents_md.write_bytes(edited)

            rem_cons = execute_trigger(home_dir=home, agents_home=agents, remove=True, apply=True)
            self.assertTrue(rem_cons["ok"], rem_cons)
            self.assertIn("保守移除", rem_cons.get("note", ""))
            after = agents_md.read_bytes()
            self.assertNotIn(TRIGGER_BEGIN.encode("utf-8"), after)
            self.assertIn(b"# Header", after)
            self.assertIn(b"# User added after block\nkeep_user_line=true\n", after)


if __name__ == "__main__":
    unittest.main()
