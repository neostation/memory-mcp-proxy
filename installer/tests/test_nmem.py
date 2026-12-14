"""nmem 單元測試：群組金鑰管理、設備撤銷、nmem 快捷指令、解除安裝與還原、互動選單。"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

INSTALLER_DIR = Path(__file__).resolve().parents[1]
if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.nmem import (  # noqa: E402
    NMEM_POSIX,
    NMEM_WINDOWS,
    POLICY_BEGIN,
    POLICY_END,
    create_group,
    ensure_nmem,
    execute_uninstall,
    join_group,
    leave_group,
    list_groups,
    load_devices,
    plan_uninstall,
    remove_device,
    run_menu,
)


def _read_key_line(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            return s
    return ""


class TestGroupManagement(unittest.TestCase):
    def test_create_group_permissions_and_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / ".agents"
            res = create_group(agents, "home")
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["group"], "home")
            key_path = agents / "conf" / "home.key"
            self.assertTrue(key_path.is_file())
            self.assertEqual(_read_key_line(key_path), res["key"])

            if os.name != "nt":
                self.assertEqual(stat.S_IMODE((agents / "conf").stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)

            dup = create_group(agents, "home")
            self.assertFalse(dup["ok"])

            for bad in ("", "bad name", "../escape", "中文"):
                bad_res = create_group(agents, bad)
                self.assertFalse(bad_res["ok"], bad)

    def test_join_group_new_unchanged_update_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / ".agents"
            key1 = "valid-secret-key-0123456789abcdef"
            key2 = "updated-secret-key-fedcba9876543210"

            r1 = join_group(agents, "team", key1)
            self.assertTrue(r1["ok"], r1)
            self.assertEqual(r1["action"], "joined")
            self.assertIsNone(r1["backup"])

            r_same = join_group(agents, "team", key1)
            self.assertTrue(r_same["ok"], r_same)
            self.assertEqual(r_same["action"], "unchanged")

            r_upd = join_group(agents, "team", key2)
            self.assertTrue(r_upd["ok"], r_upd)
            self.assertEqual(r_upd["action"], "updated")
            self.assertIsNotNone(r_upd["backup"])
            bdir = Path(r_upd["backup"])
            self.assertTrue((bdir / "team.key").is_file())
            self.assertEqual(_read_key_line(bdir / "team.key"), key1)
            self.assertEqual(_read_key_line(agents / "conf" / "team.key"), key2)

            for bad_key in ("short", "has space in key 123456"):
                r_bad = join_group(agents, "team", bad_key)
                self.assertFalse(r_bad["ok"], bad_key)

    def test_leave_group_backup_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / ".agents"
            missing = leave_group(agents, "nonexistent")
            self.assertFalse(missing["ok"])

            created = create_group(agents, "work")
            self.assertTrue(created["ok"])
            res = leave_group(agents, "work")
            self.assertTrue(res["ok"], res)
            self.assertFalse((agents / "conf" / "work.key").exists())
            bdir = Path(res["backup"])
            self.assertEqual(_read_key_line(bdir / "work.key"), created["key"])

    def test_remove_device_revokes_rotates_key_and_backs_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / ".agents"
            created = create_group(agents, "home")
            old_key = created["key"]

            sec = agents / "security"
            sec.mkdir(parents=True)
            wl = sec / "trusted_devices.json"
            wl.write_text(
                json.dumps(
                    {
                        "AABB1122": {"device_name": "laptop", "ip": "10.0.0.2", "status": "approved"},
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            missing = remove_device(agents, "home", "DEADBEEF")
            self.assertFalse(missing["ok"])

            res = remove_device(agents, "home", "aabb1122")
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["removed"], "AABB1122")
            self.assertNotEqual(res["key"], old_key)
            self.assertEqual(_read_key_line(agents / "conf" / "home.key"), res["key"])

            devs = load_devices(agents)
            self.assertEqual(devs["AABB1122"]["status"], "revoked")
            self.assertIn("revoked_at", devs["AABB1122"])

            bdir = Path(res["backup"])
            self.assertEqual(_read_key_line(bdir / "home.key"), old_key)
            self.assertTrue((bdir / "trusted_devices.json").is_file())


class TestEnsureNmem(unittest.TestCase):
    def test_posix_windows_unchanged_and_refuse_foreign_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)

            r_posix = ensure_nmem(home, apply=True, windows=False)
            self.assertTrue(r_posix["ok"], r_posix)
            self.assertEqual(r_posix["action"], "written")
            p_posix = home / ".local" / "bin" / "nmem"
            self.assertEqual(p_posix.read_text(encoding="utf-8"), NMEM_POSIX)

            r_again = ensure_nmem(home, apply=True, windows=False)
            self.assertTrue(r_again["ok"])
            self.assertEqual(r_again["action"], "unchanged")

            r_win = ensure_nmem(home, apply=True, windows=True)
            self.assertTrue(r_win["ok"], r_win)
            self.assertEqual(r_win["action"], "written")
            p_win = home / ".local" / "bin" / "nmem.cmd"
            self.assertEqual(p_win.read_bytes(), NMEM_WINDOWS.encode("utf-8"))

            # 非本工具建立的同名檔案不得覆寫
            p_posix.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
            r_foreign = ensure_nmem(home, apply=True, windows=False)
            self.assertFalse(r_foreign["ok"])
            self.assertIn("custom", p_posix.read_text(encoding="utf-8"))


class TestUninstallAndRestore(unittest.TestCase):
    def _seed_environment(self, home: Path, agents: Path) -> dict[Path, str]:
        originals: dict[Path, str] = {}

        for rel, user_tail in (
            (".claude/CLAUDE.md", "# My Claude Notes\nKeep this.\n"),
            (".codex/AGENTS.md", "# My Codex Rules\nKeep this too.\n"),
            (".gemini/GEMINI.md", "# My Gemini Rules\nKeep this as well.\n"),
        ):
            p = home / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            content = f"{POLICY_BEGIN}\n@~/.agents/AGENTS.md\n{POLICY_END}\n\n{user_tail}"
            p.write_text(content, encoding="utf-8")
            originals[p] = content

        codex_toml = home / ".codex" / "config.toml"
        toml_content = (
            "[model]\nname = \"gpt-5\"\n\n"
            "[mcp_servers.memory_mcp_proxy]\ncommand = \"uv\"\n\n"
            "[mcp_servers.memory_mcp_proxy.env]\nFOO = \"bar\"\n\n"
            "[mcp_servers.other_tool]\ncommand = \"npx\"\n"
        )
        codex_toml.write_text(toml_content, encoding="utf-8")
        originals[codex_toml] = toml_content

        gemini_json = home / ".gemini" / "settings.json"
        json_content = json.dumps(
            {
                "theme": "dark",
                "mcpServers": {
                    "memory-mcp-proxy": {"url": "http://127.0.0.1:49210/mcp"},
                    "other-mcp": {"command": "echo"},
                },
            },
            indent=2,
        ) + "\n"
        gemini_json.write_text(json_content, encoding="utf-8")
        originals[gemini_json] = json_content

        ensure_nmem(home, apply=True, windows=False)
        nmem_bin = home / ".local" / "bin" / "nmem"
        originals[nmem_bin] = nmem_bin.read_text(encoding="utf-8")

        (agents / "conf").mkdir(parents=True, exist_ok=True)
        (agents / "conf" / "sample.txt").write_text("keep-me", encoding="utf-8")
        return originals

    def test_plan_execute_and_restore_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            agents = home / ".agents"
            originals = self._seed_environment(home, agents)

            plan = plan_uninstall(home, agents)
            self.assertEqual(plan["service"], "uninstall")
            self.assertEqual(len(plan["edits"]), 5)
            self.assertEqual(len(plan["remove_files"]), 1)

            calls: list[tuple[str, dict]] = []

            def fake_service_runner(action: str, ctx: dict) -> dict:
                calls.append((action, ctx))
                return {"ok": True}

            res = execute_uninstall(home, agents, purge=False, service_runner=fake_service_runner)
            self.assertTrue(res["ok"], res)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0], "uninstall")

            # 受管區塊已移除且使用者內容保留
            self.assertNotIn(POLICY_BEGIN, (home / ".claude" / "CLAUDE.md").read_text(encoding="utf-8"))
            self.assertIn("Keep this.", (home / ".claude" / "CLAUDE.md").read_text(encoding="utf-8"))
            self.assertNotIn(POLICY_BEGIN, (home / ".codex" / "AGENTS.md").read_text(encoding="utf-8"))
            self.assertIn("Keep this too.", (home / ".codex" / "AGENTS.md").read_text(encoding="utf-8"))
            self.assertNotIn(POLICY_BEGIN, (home / ".gemini" / "GEMINI.md").read_text(encoding="utf-8"))
            self.assertIn("Keep this as well.", (home / ".gemini" / "GEMINI.md").read_text(encoding="utf-8"))

            toml_after = (home / ".codex" / "config.toml").read_text(encoding="utf-8")
            self.assertNotIn("memory_mcp_proxy", toml_after)
            self.assertIn("[model]", toml_after)
            self.assertIn("[mcp_servers.other_tool]", toml_after)

            gemini_after = json.loads((home / ".gemini" / "settings.json").read_text(encoding="utf-8"))
            self.assertNotIn("memory-mcp-proxy", gemini_after["mcpServers"])
            self.assertIn("other-mcp", gemini_after["mcpServers"])
            self.assertEqual(gemini_after["theme"], "dark")

            self.assertFalse((home / ".local" / "bin" / "nmem").exists())
            self.assertTrue(agents.is_dir())

            # 執行 restore_uninstall.py 應完整還原所有檔案
            bdir = Path(res["backup_dir"])
            proc = subprocess.run(
                [sys.executable, str(bdir / "restore_uninstall.py")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for path, expected in originals.items():
                self.assertEqual(path.read_text(encoding="utf-8"), expected, str(path))

    def test_purge_creates_zip_and_removes_agents_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            agents = home / ".agents"
            self._seed_environment(home, agents)

            res = execute_uninstall(
                home,
                agents,
                purge=True,
                service_runner=lambda _a, _c: {"ok": True},
            )
            self.assertTrue(res["ok"], res)
            self.assertFalse(agents.exists())
            bdir = Path(res["backup_dir"])
            self.assertTrue((bdir / "agents_home.tar.gz").is_file())


class TestRunMenu(unittest.TestCase):
    def test_create_join_remove_leave_and_eof(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            agents = home / ".agents"

            # 1) 2 建立 → 0 離開
            out_create: list[str] = []
            ans_create = iter(["2", "home", "0"])
            rc = run_menu(
                home,
                agents,
                input_fn=lambda _p: next(ans_create),
                out=out_create.append,
                version="1.4.0",
            )
            self.assertEqual(rc, 0)
            self.assertEqual(list_groups(agents), ["home"])
            created_key = _read_key_line(agents / "conf" / "home.key")
            self.assertTrue(any(created_key in line for line in out_create))

            # 2) 3 加入（secret_fn 提供金鑰）→ 0 離開
            join_key = "joined-secret-key-0123456789abcdef"
            out_join: list[str] = []
            ans_join = iter(["3", "office", "0"])
            sec_join = iter([join_key])
            rc = run_menu(
                home,
                agents,
                input_fn=lambda _p: next(ans_join),
                secret_fn=lambda _p: next(sec_join),
                out=out_join.append,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(_read_key_line(agents / "conf" / "office.key"), join_key)

            # 3) 4 移除設備（選第 1 台、確認 y）→ 0 離開
            sec_dir = agents / "security"
            sec_dir.mkdir(parents=True, exist_ok=True)
            (sec_dir / "trusted_devices.json").write_text(
                json.dumps({"CCDD3344": {"device_name": "desktop", "ip": "10.0.0.5", "status": "approved"}}),
                encoding="utf-8",
            )
            out_rm: list[str] = []
            # 只有兩個群組（home, office），先選 1 (home)，再選第 1 台設備，確認 y，再 0 離開
            ans_rm = iter(["4", "1", "1", "y", "0"])
            rc = run_menu(
                home,
                agents,
                input_fn=lambda _p: next(ans_rm),
                out=out_rm.append,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(load_devices(agents)["CCDD3344"]["status"], "revoked")
            rotated_key = _read_key_line(agents / "conf" / "home.key")
            self.assertNotEqual(rotated_key, created_key)
            self.assertTrue(any(rotated_key in line for line in out_rm))

            # 4) 5 退出（確認 y）→ 0 離開
            ans_leave = iter(["5", "2", "y", "0"])
            rc = run_menu(
                home,
                agents,
                input_fn=lambda _p: next(ans_leave),
                out=lambda _m: None,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(list_groups(agents), ["home"])

            # 5) 輸入 EOF 時乾淨結束
            def raise_eof(_p: str) -> str:
                raise EOFError

            rc_eof = run_menu(home, agents, input_fn=raise_eof, out=lambda _m: None)
            self.assertEqual(rc_eof, 0)



class TestReviewFixes(unittest.TestCase):
    """Codex 審查後的修正：purge 可完整還原、只刪本工具建立的指令、服務失敗即停止、保留固定 IP、移除失敗會回滾。"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.agents = self.home / ".agents"
        (self.agents / "memory").mkdir(parents=True)
        (self.agents / "memory" / "memory.db").write_bytes(b"DBDATA")
        (self.agents / "conf").mkdir()
        (self.agents / "conf" / "home.key").write_text("# c\nSECRETVALUE0123456789\n10.0.0.5\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_purge_then_restore_brings_data_back(self) -> None:
        from memory_installer.nmem import execute_uninstall
        res = execute_uninstall(self.home, self.agents, purge=True, service_runner=lambda a, o: {"ok": True})
        self.assertTrue(res["ok"], res)
        self.assertFalse(self.agents.exists())
        bdir = Path(res["backup_dir"])
        if os.name != "nt":
            self.assertEqual(bdir.stat().st_mode & 0o777, 0o700)
        proc = subprocess.run([sys.executable, str(bdir / "restore_uninstall.py")], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual((self.agents / "memory" / "memory.db").read_bytes(), b"DBDATA")
        self.assertIn("10.0.0.5", (self.agents / "conf" / "home.key").read_text(encoding="utf-8"))

    @unittest.skipIf(os.name == "nt", "POSIX 權限與符號連結")
    def test_purge_restore_keeps_modes_and_symlinks(self) -> None:
        from memory_installer.nmem import execute_uninstall
        os.chmod(self.agents / "conf", 0o700)
        os.chmod(self.agents / "conf" / "home.key", 0o600)
        (self.agents / "skills").mkdir()
        os.symlink("../memory", self.agents / "skills" / "link")
        res = execute_uninstall(self.home, self.agents, purge=True, service_runner=lambda a, o: {"ok": True})
        subprocess.run([sys.executable, str(Path(res["backup_dir"]) / "restore_uninstall.py")], check=True, capture_output=True)
        self.assertEqual((self.agents / "conf").stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.agents / "conf" / "home.key").stat().st_mode & 0o777, 0o600)
        self.assertTrue((self.agents / "skills" / "link").is_symlink())

    def test_service_failure_stops_before_any_change(self) -> None:
        from memory_installer.nmem import execute_uninstall
        (self.home / ".claude").mkdir()
        md = self.home / ".claude" / "CLAUDE.md"
        md.write_text("# mine\n<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->\n@~/.agents/AGENTS.md\n<!-- END MEMORY_MCP_POLICY_IMPORT -->\n", encoding="utf-8")
        before = md.read_text(encoding="utf-8")
        res = execute_uninstall(self.home, self.agents, purge=True, service_runner=lambda a, o: {"ok": False, "error": "busy"})
        self.assertFalse(res["ok"])
        self.assertEqual(md.read_text(encoding="utf-8"), before)
        self.assertTrue(self.agents.is_dir())

    def test_only_our_shims_are_removed(self) -> None:
        from memory_installer.nmem import plan_uninstall
        b = self.home / ".local" / "bin"
        b.mkdir(parents=True)
        (b / "nmem").write_text("#!/bin/sh\necho some other tool\n", encoding="utf-8")
        (b / "memory-installer").write_text('ENTRY="$HOME/.agents/scripts/memory_install.py"\n', encoding="utf-8")
        plan = plan_uninstall(self.home, self.agents)
        self.assertEqual(plan["remove_files"], [str(b / "memory-installer")])
        self.assertEqual(plan["skipped_not_ours"], [str(b / "nmem")])

    def test_key_update_keeps_peer_ip_lines(self) -> None:
        from memory_installer.nmem import join_group, remove_device
        res = join_group(self.agents, "home", "NEWSECRET-abcdefghijklmnop")
        self.assertTrue(res["ok"], res)
        self.assertIn("10.0.0.5", (self.agents / "conf" / "home.key").read_text(encoding="utf-8"))
        (self.agents / "security").mkdir(exist_ok=True)
        (self.agents / "security" / "trusted_devices.json").write_text(json.dumps({"AABBCCDD": {"status": "approved"}}), encoding="utf-8")
        res = remove_device(self.agents, "home", "AABBCCDD")
        self.assertTrue(res["ok"], res)
        self.assertIn("10.0.0.5", (self.agents / "conf" / "home.key").read_text(encoding="utf-8"))

    def test_windows_shim_uses_goto_for_exit_code(self) -> None:
        from memory_installer.nmem import NMEM_WINDOWS
        self.assertIn("if errorlevel 1 goto nouv", NMEM_WINDOWS)
        self.assertNotIn("%errorlevel%==0", NMEM_WINDOWS)


class TestAutoTrustScope(unittest.TestCase):
    def test_auto_trust_respects_revocation_and_opt_out(self) -> None:
        import importlib.util
        root = Path(__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location("pairing_ut", root / "security" / "pairing.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        with tempfile.TemporaryDirectory() as tmp:
            pm = mod.DevicePairingManager(security_root=Path(tmp), local_fingerprint="11111111")
            self.assertTrue(pm.auto_trust_key_holder("AABBCCDD", "10.0.0.2", group="k"))
            self.assertTrue(pm.is_trusted("AABBCCDD"))
            pm.revoke_device("AABBCCDD")
            self.assertFalse(pm.auto_trust_key_holder("AABBCCDD", "10.0.0.2", group="k"))
            self.assertFalse(pm.is_trusted("AABBCCDD"))
            os.environ["MEMORY_MCP_AUTO_TRUST"] = "0"
            try:
                self.assertFalse(pm.auto_trust_key_holder("EEEEFFFF", "10.0.0.3", group="k"))
            finally:
                del os.environ["MEMORY_MCP_AUTO_TRUST"]

if __name__ == "__main__":
    unittest.main()
