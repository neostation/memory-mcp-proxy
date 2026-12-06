"""階段 2 甲：配對引導（D29）完整流程、權限、洩漏掃描、回滾與契約測試。"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.pairing import execute_pair  # noqa: E402


class TestStage2Pair(unittest.TestCase):
    def test_cli_secret_flags_rejected_and_pair_end_to_end_no_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "identity.pub").write_text("ED25519_PUB_11223344\n", encoding="utf-8")

            secret_val = "FAKE_PAIR_SECRET_889977"
            kf = root / "home_group.key"
            kf.write_text(f"# pair key\n{secret_val}\n", encoding="utf-8")

            # 1) 命令列傳入密鑰字串必須被拒
            for bad_flag in ("--secret", "--key-secret", "--token", "--raw-key", "--key-value"):
                proc = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "pair", bad_flag, secret_val, "--home-dir", str(home)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, bad_flag)
                self.assertNotIn(secret_val, proc.stdout + proc.stderr)

            # 2) 非互動模式缺 --peer 或 --sas 必須被拒
            miss_proc = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "pair", "--apply", "--key-file", str(kf), "--peer", "AABBCCDD", "--home-dir", str(home)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(miss_proc.returncode, 2)

            # 3) 真實子行程套用配對（使用替身 manage_memory_mcp_proxy.py），並進行全檔與雙流洩漏掃描
            mgr_stub = (
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "cmd = sys.argv[1]\n"
                "ah = pathlib.Path(sys.argv[sys.argv.index('--agents-home') + 1])\n"
                "if cmd == 'pair-info':\n"
                "    out = {'ok': True, 'fingerprint': '11223344', 'group': 'home_group', 'key_id': 'kid123456789'}\n"
                "    if '--peer' in sys.argv:\n"
                "        out['peer'] = sys.argv[sys.argv.index('--peer') + 1]\n"
                "        out['sas'] = '654 321'\n"
                "    print(json.dumps(out))\n"
                "elif cmd == 'pair-approve':\n"
                "    peer = sys.argv[sys.argv.index('--peer') + 1]\n"
                "    wl = ah / 'security' / 'trusted_devices.json'\n"
                "    wl.write_text(json.dumps({peer: {'status': 'approved'}}), encoding='utf-8')\n"
                "    print(json.dumps({'ok': True, 'peer': peer, 'status': 'approved'}))\n"
            )
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_stub, encoding="utf-8")
            bin_dir = root / "bin"
            bin_dir.mkdir()
            if os.name == "nt":
                (bin_dir / "uv_stub.py").write_text(
                    "import subprocess, sys\nraise SystemExit(subprocess.run([sys.executable, *sys.argv[3:]], check=False).returncode)\n",
                    encoding="utf-8",
                )
                (bin_dir / "uv.cmd").write_text(
                    f'@echo off\r\n"{sys.executable}" "%~dp0uv_stub.py" %*\r\n',
                    encoding="utf-8",
                )
                path_val = f"{bin_dir};{os.environ.get('PATH', '')}"
            else:
                fake_uv = root / "uv"
                fake_uv.write_text("#!/bin/sh\nshift 2\nexec python3 \"$@\"\n", encoding="utf-8")
                fake_uv.chmod(0o755)
                (bin_dir / "uv").symlink_to(fake_uv)
                (bin_dir / "python3").symlink_to(sys.executable)
                path_val = f"{bin_dir}:/usr/bin:/bin"

            sub_env = {
                k: v for k, v in os.environ.items()
                if k.upper() in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP")
            }
            sub_env.update({
                "HOME": str(home),
                "USERPROFILE": str(home),
                "APPDATA": str(home / "AppData" / "Roaming"),
                "LOCALAPPDATA": str(home / "AppData" / "Local"),
                "PATH": path_val,
                "PYTHONUTF8": "1",
                "INST01_DISABLE_CLAUDE_CLI": "1",
            })

            ok_proc = subprocess.run(
                [
                    sys.executable,
                    str(INSTALLER_DIR / "install.py"),
                    "pair",
                    "--apply",
                    "--key-file",
                    str(kf),
                    "--peer",
                    "AABBCCDD",
                    "--sas",
                    "654321",
                    "--name",
                    "macbook-pro",
                    "--home-dir",
                    str(home),
                ],
                env=sub_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
            parsed = json.loads(ok_proc.stdout)
            self.assertEqual(parsed["approve_status"], "approved")
            self.assertIn("信任管理機制撤銷", parsed["trust_note"])

            target_key = agents / "conf" / "home_group.key"
            self.assertTrue(target_key.is_file())
            if os.name != "nt":
                self.assertEqual((agents / "conf").stat().st_mode & 0o777, 0o700)
                self.assertEqual(target_key.stat().st_mode & 0o777, 0o600)

            # 全家目錄與 stdout/stderr 洩漏掃描（唯一排除 conf/home_group.key 本身）
            scan_blob = ok_proc.stdout + "\n" + ok_proc.stderr
            for f in home.rglob("*"):
                if f.is_file() and not f.is_symlink() and f != target_key:
                    scan_blob += "\n" + f.read_text(encoding="utf-8", errors="ignore")
            self.assertNotIn(secret_val, scan_blob)

    def test_generate_key_compatible_with_mesh_key_conf_and_duplicate_replace_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            home.mkdir()
            agents.mkdir()

            res = execute_pair(
                home_dir=home,
                agents_home=agents,
                generate_key=True,
                group="lab01",
                apply=True,
            )
            self.assertTrue(res["ok"], res)
            self.assertIn("離線方式", res["message"])
            key_path = agents / "conf" / "lab01.key"
            self.assertTrue(key_path.is_file())

            # 與真實 mesh/key_conf.py 相容驗證（直接載入單檔避免觸發 mesh/__init__.py 依賴 cryptography）
            kc_spec = importlib.util.spec_from_file_location("mesh_key_conf_direct", REPO_ROOT / "mesh" / "key_conf.py")
            assert kc_spec is not None and kc_spec.loader is not None
            kc_mod = importlib.util.module_from_spec(kc_spec)
            sys.modules[kc_spec.name] = kc_mod
            kc_spec.loader.exec_module(kc_mod)
            groups = kc_mod.load_key_groups(agents / "conf", only_group="lab01")
            self.assertEqual(len(groups), 1)
            self.assertEqual(groups[0].name, "lab01")

            # 重複相同金鑰檔案視為 unchanged
            same_kf = root / "same.key"
            same_kf.write_bytes(key_path.read_bytes())
            res_same = execute_pair(
                home_dir=home,
                agents_home=agents,
                key_file=same_kf,
                group="lab01",
                peer="AABBCCDD",
                sas="123456",
                apply=True,
                service_runner=lambda a, _o: {"ok": True, "fingerprint": "11223344", "key_id": "k", "sas": "123 456", "status": "approved"},
            )
            self.assertTrue(res_same["ok"], res_same)
            self.assertEqual(res_same["key_action"], "unchanged")

            # 不同金鑰預設拒絕，加上 replace_key=True 才備份並取代
            diff_kf = root / "diff.key"
            diff_kf.write_text("# diff\nANOTHER_SECRET_999\n", encoding="utf-8")
            res_refuse = execute_pair(
                home_dir=home,
                agents_home=agents,
                key_file=diff_kf,
                group="lab01",
                peer="AABBCCDD",
                sas="123456",
                apply=True,
                service_runner=lambda a, _o: {"ok": True, "fingerprint": "11223344", "key_id": "k", "sas": "123 456", "status": "approved"},
            )
            self.assertFalse(res_refuse["ok"])
            self.assertEqual(res_refuse["exit_code"], 2)

            res_rep = execute_pair(
                home_dir=home,
                agents_home=agents,
                key_file=diff_kf,
                group="lab01",
                replace_key=True,
                peer="AABBCCDD",
                sas="123456",
                apply=True,
                service_runner=lambda a, _o: {"ok": True, "fingerprint": "11223344", "key_id": "k", "sas": "123 456", "status": "approved"},
            )
            self.assertTrue(res_rep["ok"], res_rep)
            self.assertEqual(res_rep["key_action"], "replace")
            self.assertIn("ANOTHER_SECRET_999", key_path.read_text(encoding="utf-8"))

    def test_sas_mismatch_already_approved_and_key_copy_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            home.mkdir()
            (agents / "security").mkdir(parents=True)
            kf = root / "g1.key"
            kf.write_text("SECRET_ROLLBACK_TEST\n", encoding="utf-8")

            calls: List[str] = []

            def _runner(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
                calls.append(action)
                if action == "pair-info":
                    return {"ok": True, "fingerprint": "11223344", "key_id": "k1", "sas": "111 222"}
                return {"ok": True, "status": "approved"}

            # 1) SAS 不一致被拒且不得呼叫 pair-approve
            bad_sas = execute_pair(
                home_dir=home,
                agents_home=agents,
                key_file=kf,
                peer="AABBCCDD",
                sas="999999",
                apply=True,
                service_runner=_runner,
            )
            self.assertFalse(bad_sas["ok"])
            self.assertEqual(bad_sas["exit_code"], 2)
            self.assertNotIn("pair-approve", calls)

            # 2) 已核准對端重複執行報告 already_approved 並略過 pair-approve
            calls.clear()
            (agents / "security" / "trusted_devices.json").write_text(
                json.dumps({"AABBCCDD": {"status": "approved"}}),
                encoding="utf-8",
            )
            already = execute_pair(
                home_dir=home,
                agents_home=agents,
                key_file=kf,
                peer="AABBCCDD",
                sas="111222",
                apply=True,
                service_runner=_runner,
            )
            self.assertTrue(already["ok"], already)
            self.assertEqual(already["approve_status"], "already_approved")
            self.assertNotIn("pair-approve", calls)

            # 3) 金鑰複製步驟之後失敗可回滾（新鍵應被移除）
            kf2 = root / "g2.key"
            kf2.write_text("SECRET_SHOULD_ROLLBACK\n", encoding="utf-8")
            rb = execute_pair(
                home_dir=home,
                agents_home=agents,
                key_file=kf2,
                peer="AABBCCDD",
                sas="111222",
                apply=True,
                service_runner=_runner,
                fault_hook=lambda stage: (_ for _ in ()).throw(RuntimeError(f"fail at {stage}")) if stage == "after_key_write" else None,
            )
            self.assertFalse(rb["ok"])
            self.assertTrue(rb["rolled_back"])
            self.assertFalse((agents / "conf" / "g2.key").exists())

    def test_contract_manage_script_pairing_cli_alignment(self) -> None:
        """契約測試：從真實 manage_memory_mcp_proxy.py 讀出子指令與參數定義，驗證沒有漂移。"""
        mgr_path = REPO_ROOT / "scripts" / "manage_memory_mcp_proxy.py"
        spec = importlib.util.spec_from_file_location("real_manage_proxy", mgr_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        parser = mod._build_parser()
        sub_actions = [a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)]
        self.assertTrue(sub_actions)
        choices = sub_actions[0].choices
        self.assertIn("pair-info", choices)
        self.assertIn("pair-approve", choices)
        info_opts = {opt for act in choices["pair-info"]._actions for opt in act.option_strings}
        approve_opts = {opt for act in choices["pair-approve"]._actions for opt in act.option_strings}
        self.assertTrue({"--group", "--peer", "--agents-home", "--home-dir"}.issubset(info_opts))
        self.assertTrue({"--peer", "--sas", "--name", "--dry-run", "--agents-home", "--home-dir"}.issubset(approve_opts))


if __name__ == "__main__":
    unittest.main()
