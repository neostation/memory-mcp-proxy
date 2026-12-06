"""INST-02 C 組：四個客戶端接線 adapter（macOS 型／Windows 型夾具、回滾、零讀 token 與洩漏掃描）。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest import mock

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.clients import apply_clients, probe_clients, resolve_skills_targets  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402


class TestStage3Clients(unittest.TestCase):
    def test_macos_fixture_symlinks_empty_ide_preserve_others_and_token_mismatch_repair(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX symlink fixture")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "scripts").mkdir(parents=True)
            (agents / "skills").mkdir(parents=True)
            tok = "aa" * 32
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")

            # skills 符號連結去重
            for d in (home / ".claude", home / ".codex", home / ".gemini", home / ".gemini" / "config"):
                d.mkdir(parents=True, exist_ok=True)
                (d / "skills").symlink_to(agents / "skills")
            self.assertEqual(resolve_skills_targets(home), [(agents / "skills").resolve()])

            # Antigravity：config/mcp_config.json 為實檔（帶 4 空格縮排與其他 MCP），antigravity/mcp_config.json 指向它，antigravity-ide 為 0-byte 空檔
            ag_cfg = home / ".gemini" / "config" / "mcp_config.json"
            ag_cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "other-server": {"url": "http://127.0.0.1:9999"},
                            "memory-mcp-proxy": {"url": "http://127.0.0.1:49210/mcp", "headers": {"Authorization": "Bearer OLD_TOK"}},
                        }
                    },
                    indent=4,
                ) + "\n",
                encoding="utf-8",
            )
            (home / ".gemini" / "antigravity").mkdir()
            (home / ".gemini" / "antigravity" / "mcp_config.json").symlink_to(ag_cfg)
            (home / ".gemini" / "antigravity-ide").mkdir()
            ide_empty = home / ".gemini" / "antigravity-ide" / "mcp_config.json"
            ide_empty.write_bytes(b"")

            # Codex：帶其他設定與註解、token 不一致
            codex_toml = home / ".codex" / "config.toml"
            codex_toml.write_text(
                '# user comment\nmodel = "gpt-5"\n\n'
                '[mcp_servers.other_tool]\nurl = "http://localhost:8000"\n\n'
                '[mcp_servers.memory_mcp_proxy]\nurl = "http://127.0.0.1:49210/mcp"\n\n'
                '[mcp_servers.memory_mcp_proxy.http_headers]\nAuthorization = "Bearer OLD_TOK"\n',
                encoding="utf-8",
            )
            # Gemini：帶其他設定與 token 不一致
            gemini_json = home / ".gemini" / "settings.json"
            gemini_json.write_text(
                json.dumps(
                    {
                        "theme": "dark",
                        "mcpServers": {
                            "other-gemini": {"httpUrl": "http://localhost:7000"},
                            "memory-mcp-proxy": {"httpUrl": "http://127.0.0.1:49210/mcp", "headers": {"Authorization": "Bearer OLD_TOK"}},
                        },
                    },
                    indent=2,
                ) + "\n",
                encoding="utf-8",
            )
            # Claude：指令檔與 .claude.json 皆已接線
            (home / ".claude.json").write_text(
                json.dumps({"mcpServers": {"memory-mcp-proxy": {"url": "http://127.0.0.1:49210/mcp", "headers": {"Authorization": "Bearer OLD_TOK"}}}}),
                encoding="utf-8",
            )
            claude_calls: list[list[str]] = []

            def _fake_claude(cmd):
                claude_calls.append(list(cmd))
                if cmd[2] == "get":
                    return subprocess.CompletedProcess(cmd, 0, "url: http://127.0.0.1:49210/mcp\nAuthorization: Bearer OLD_TOK\n", "")
                return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

            res = apply_clients(
                home,
                agents,
                apply=True,
                port=49210,
                claude_cli_finder=lambda: "/usr/local/bin/claude",
                claude_runner=_fake_claude,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["results"]["antigravity_mcp"], "wired")
            self.assertEqual(res["results"]["codex_mcp"], "wired")
            self.assertEqual(res["results"]["gemini_mcp"], "wired")
            self.assertEqual(res["results"]["claude_mcp"], "wired")
            # antigravity-ide 0-byte 空檔保持 0 bytes
            self.assertEqual(ide_empty.read_bytes(), b"")
            # 其他 MCP 與註解保留
            ag_parsed = json.loads(ag_cfg.read_text(encoding="utf-8"))
            self.assertIn("other-server", ag_parsed["mcpServers"])
            self.assertEqual(ag_parsed["mcpServers"]["memory-mcp-proxy"]["headers"]["Authorization"], f"Bearer {tok}")
            toml_text = codex_toml.read_text(encoding="utf-8")
            self.assertIn("# user comment", toml_text)
            self.assertIn("[mcp_servers.other_tool]", toml_text)
            self.assertEqual(tomllib.loads(toml_text)["mcp_servers"]["memory_mcp_proxy"]["http_headers"]["Authorization"], f"Bearer {tok}")
            gem_parsed = json.loads(gemini_json.read_text(encoding="utf-8"))
            self.assertEqual(gem_parsed["theme"], "dark")
            self.assertIn("other-gemini", gem_parsed["mcpServers"])

    def test_windows_style_fixture_no_python_no_codex_gemini_cli_and_simulated_junctions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "skills").mkdir(parents=True)
            tok = "bb" * 32
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")

            # Claude：.claude.json 存在但無 mcpServers，且無 .claude/CLAUDE.md
            (home / ".claude").mkdir()
            (home / ".claude.json").write_text('{"numStartups": 10, "projects": {}}\n', encoding="utf-8")
            # Codex、Gemini、Antigravity：無 CLI，但設定已存在
            (home / ".codex").mkdir()
            (home / ".codex" / "config.toml").write_text(
                f'[mcp_servers.memory_mcp_proxy]\nurl = "http://127.0.0.1:49210/mcp"\n[mcp_servers.memory_mcp_proxy.http_headers]\nAuthorization = "Bearer {tok}"\n',
                encoding="utf-8",
            )
            (home / ".codex" / "AGENTS.md").write_text(f"<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->\n@{agents / 'AGENTS.md'}\n<!-- END MEMORY_MCP_POLICY_IMPORT -->\n", encoding="utf-8")
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".gemini" / "settings.json").write_text(
                json.dumps({"mcpServers": {"memory-mcp-proxy": {"httpUrl": "http://127.0.0.1:49210/mcp", "headers": {"Authorization": f"Bearer {tok}"}}}}),
                encoding="utf-8",
            )
            (home / ".gemini" / "GEMINI.md").write_text(f"<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->\n@{agents / 'AGENTS.md'}\n<!-- END MEMORY_MCP_POLICY_IMPORT -->\n", encoding="utf-8")
            (home / ".gemini" / "config" / "mcp_config.json").write_text(
                json.dumps({"mcpServers": {"memory-mcp-proxy": {"url": "http://127.0.0.1:49210/mcp", "headers": {"Authorization": f"Bearer {tok}"}}}}),
                encoding="utf-8",
            )

            # 模擬三個 skills 目錄為 Windows Junction (FILE_ATTRIBUTE_REPARSE_POINT=0x0400)
            juncs = [home / ".claude" / "skills", home / ".codex" / "skills", home / ".gemini" / "skills"]
            for j in juncs:
                j.mkdir()
            orig_lstat = Path.lstat
            orig_resolve = Path.resolve

            def fake_lstat(self: Path, *a, **kw):
                st = orig_lstat(self, *a, **kw)
                if self in juncs:
                    return SimpleNamespace(st_mode=st.st_mode, st_file_attributes=0x0400)
                return SimpleNamespace(st_mode=st.st_mode, st_file_attributes=0)

            def fake_resolve(self: Path, *a, **kw):
                if self in juncs:
                    return (agents / "skills").resolve()
                return orig_resolve(self, *a, **kw)

            with mock.patch.object(Path, "is_symlink", return_value=False), mock.patch.object(Path, "lstat", fake_lstat), mock.patch.object(Path, "resolve", fake_resolve):
                p = probe_clients(home, agents, port=49210, claude_cli_finder=lambda: "/bin/claude", claude_runner=lambda cmd: subprocess.CompletedProcess(cmd, 1, "", "not found"))
                self.assertEqual(p["details"]["claude"]["status"], "missing")
                self.assertEqual(p["details"]["codex"]["status"], "wired")
                self.assertEqual(p["details"]["gemini"]["status"], "wired")
                self.assertEqual(p["details"]["antigravity"]["status"], "wired")
                self.assertTrue(p["needs_repair"])
                self.assertEqual(p["skills_targets"], [str((agents / "skills").resolve())])

                # 若沒有 claude CLI，Claude 應判為 indeterminate（不直接改 .claude.json），且不阻擋其餘客戶端
                p_nocli = probe_clients(home, agents, port=49210, claude_cli_finder=lambda: None)
                self.assertEqual(p_nocli["details"]["claude"]["status"], "indeterminate")
                self.assertTrue(p_nocli["details"]["claude"]["manual_wiring_required"])

    def test_indeterminate_bad_file_does_not_block_others_and_batch_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "scripts").mkdir(parents=True)
            tok = "cc" * 32
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")

            # Gemini 為壞 JSON（indeterminate），Codex 正常缺失
            (home / ".gemini").mkdir()
            bad_gs = home / ".gemini" / "settings.json"
            bad_gs.write_text("{broken json", encoding="utf-8")
            (home / ".codex").mkdir()
            orig_toml = home / ".codex" / "config.toml"
            orig_toml_bytes = b'model = "o3"\n'
            orig_toml.write_bytes(orig_toml_bytes)

            # 1) 壞檔不阻擋 Codex 修復，壞檔本身保留不動
            res = apply_clients(home, agents, apply=True, port=49210, selected_clients=["codex", "gemini"])
            self.assertTrue(res["ok"])
            self.assertEqual(res["results"]["codex_mcp"], "wired")
            self.assertEqual(res["results"]["gemini_mcp"], "indeterminate")
            self.assertEqual(bad_gs.read_text(encoding="utf-8"), "{broken json")

            # 2) execute_apply repair 遇後續失敗時，整批完整回滾回原始位元組
            orig_toml.write_bytes(orig_toml_bytes)
            (home / ".codex" / "AGENTS.md").unlink()
            env = probe_environment(home_dir=home, agents_home=agents, payload_version="1.3.0")
            plan = build_plan(env, mode="repair", home_dir=home, agents_home=agents, selected_clients=["codex"])
            rb_res = execute_apply(
                plan,
                home_dir=home,
                agents_home=agents,
                payload_root=None,
                apply=True,
                selected_clients=["codex"],
                fault_hook=lambda _s: (_ for _ in ()).throw(RuntimeError("fail after clients")),
            )
            self.assertFalse(rb_res["ok"])
            self.assertTrue(rb_res["rolled_back"])
            self.assertEqual(orig_toml.read_bytes(), orig_toml_bytes)
            self.assertFalse((home / ".codex" / "AGENTS.md").exists())

    def test_preview_zero_token_read_and_repair_no_leak_in_logs_and_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# mgr\n", encoding="utf-8")
            tok = "dd" * 32
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (home / ".codex").mkdir()
            (home / ".gemini").mkdir()

            # 1) 預覽與狀態模式零讀取 token
            open_log = root / "inst02_token_opens.log"
            preload = (
                "import builtins, os, pathlib, sys\n"
                f"lp = {str(open_log)!r}\n"
                "oo, ob, opo, oprb, oprt = os.open, builtins.open, pathlib.Path.open, pathlib.Path.read_bytes, pathlib.Path.read_text\n"
                "def _r(p):\n"
                "    if 'mcp_proxy.token' in str(os.fspath(p)):\n"
                "        with ob(lp, 'a', encoding='utf-8') as f: f.write(str(p) + '\\n')\n"
                "os.open = lambda p, f, *a, **kw: (_r(p), oo(p, f, *a, **kw))[1]\n"
                "builtins.open = lambda f, *a, **kw: (_r(f), ob(f, *a, **kw))[1]\n"
                "pathlib.Path.open = lambda self, *a, **kw: (_r(self), opo(self, *a, **kw))[1]\n"
                "pathlib.Path.read_bytes = lambda self, *a, **kw: (_r(self), oprb(self, *a, **kw))[1]\n"
                "pathlib.Path.read_text = lambda self, *a, **kw: (_r(self), oprt(self, *a, **kw))[1]\n"
                f"sys.path.insert(0, {str(INSTALLER_DIR)!r})\n"
                "import install\n"
                "raise SystemExit(install.run_cli(sys.argv[1:]))\n"
            )
            for cmd in ("status", "repair"):
                p = subprocess.run(
                    [sys.executable, "-c", preload, cmd, "--home-dir", str(home)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
            self.assertFalse(open_log.exists(), "預覽與狀態模式不應讀取 token")

            # 2) repair --apply 真實子行程輸出與備份／日誌不得洩漏 token
            rep = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "repair", "--apply", "--clients", "codex,gemini", "--home-dir", str(home)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            self.assertEqual(rep.returncode, 0, rep.stdout + rep.stderr)
            blob = rep.stdout + "\n" + rep.stderr
            for f in (agents / "backups").rglob("*"):
                if f.is_file():
                    blob += "\n" + f.read_text(encoding="utf-8", errors="ignore")
            self.assertNotIn(tok, blob)

    def test_d40_d41_token_file_permissions_and_prechecks(self) -> None:
        """D40/D41：含 token 設定檔權限收緊／保留／新建 0600，指令檔保留原權限；缺／空／格式錯 token 拒寫；空 Bearer 判不一致。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# mgr\n", encoding="utf-8")
            (home / ".codex").mkdir()
            (home / ".gemini").mkdir()
            (home / ".gemini" / "config").mkdir()

            # 1) 缺 token、空 token、格式錯誤 token -> repair --apply 一律 exit_code=2 且不寫任何檔案
            for bad_tok in (None, "", "short-not-hex-token"):
                tok_file = agents / "security" / "mcp_proxy.token"
                if bad_tok is None:
                    if tok_file.exists():
                        tok_file.unlink()
                else:
                    tok_file.write_text(bad_tok, encoding="utf-8")
                res_bad = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "repair", "--apply", "--clients", "codex,gemini", "--home-dir", str(home)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(res_bad.returncode, 2, f"bad_tok={bad_tok!r}")
                self.assertFalse((home / ".codex" / "config.toml").exists())
                self.assertFalse((home / ".gemini" / "settings.json").exists())

            # 2) 預覽時 Authorization='Bearer '（空值）判 mismatch，不得判 wired
            (home / ".gemini" / "settings.json").write_text(
                json.dumps({"mcpServers": {"memory-mcp-proxy": {"httpUrl": "http://127.0.0.1:49210/mcp", "headers": {"Authorization": "Bearer   "}}}}),
                encoding="utf-8",
            )
            p_empty_bearer = probe_clients(home, agents, port=49210, selected_clients=["gemini"])
            self.assertEqual(p_empty_bearer["details"]["gemini"]["mcp_status"], "mismatch")

            # 3) D40 權限：0600 原檔保持 0600、0644 原檔收緊為 0600、新建為 0600、全域指令檔保留 0640
            tok = "ef" * 32
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            codex_toml = home / ".codex" / "config.toml"
            codex_toml.write_text('model = "gpt-5"\n', encoding="utf-8")
            gemini_json = home / ".gemini" / "settings.json"
            codex_inst = home / ".codex" / "AGENTS.md"
            codex_inst.write_text("# codex inst\n", encoding="utf-8")
            if os.name != "nt":
                codex_toml.chmod(0o600)
                gemini_json.chmod(0o644)
                codex_inst.chmod(0o640)

            res = apply_clients(home, agents, apply=True, port=49210, selected_clients=["codex", "gemini", "antigravity"])
            self.assertTrue(res["ok"], res)
            self.assertIn(str(gemini_json), res["tightened_permissions"])
            if os.name != "nt":
                self.assertEqual(codex_toml.lstat().st_mode & 0o777, 0o600)
                self.assertEqual(gemini_json.lstat().st_mode & 0o777, 0o600)
                self.assertEqual((home / ".gemini" / "config" / "mcp_config.json").lstat().st_mode & 0o777, 0o600)
                self.assertEqual(codex_inst.lstat().st_mode & 0o777, 0o640)

    def test_d42_codex_six_toml_variants_and_unlocatable_does_not_duplicate(self) -> None:
        """D42：涵蓋標準表、行尾註解、引號鍵、行內表、點號鍵、含自加鍵六種寫法，及無法安全定位時不附加重複且不阻擋其他客戶端。"""
        tok = "f1" * 32
        variants = {
            "standard": (
                '[mcp_servers.memory_mcp_proxy]\nurl = "http://127.0.0.1:49210/mcp"\n\n'
                '[mcp_servers.memory_mcp_proxy.http_headers]\nAuthorization = "Bearer OLD"\n'
            ),
            "trailing_comment": (
                '[mcp_servers.memory_mcp_proxy] # main comment\nurl = "http://127.0.0.1:49210/mcp"\n'
                '[mcp_servers.memory_mcp_proxy.http_headers] # hdr comment\nAuthorization = "Bearer OLD"\n'
            ),
            "quoted_keys": (
                '[mcp_servers."memory_mcp_proxy"]\n"url" = "http://127.0.0.1:49210/mcp"\n'
                '[mcp_servers."memory_mcp_proxy".http_headers]\n"Authorization" = "Bearer OLD"\n'
            ),
            "inline_headers": (
                '[mcp_servers.memory_mcp_proxy]\nurl = "http://127.0.0.1:49210/mcp"\n'
                'http_headers = { Authorization = "Bearer OLD" }\n'
            ),
            "dotted_keys": (
                'mcp_servers.memory_mcp_proxy.url = "http://127.0.0.1:49210/mcp"\n'
                'mcp_servers.memory_mcp_proxy.http_headers.Authorization = "Bearer OLD"\n'
            ),
            "extra_user_keys": (
                '[mcp_servers.memory_mcp_proxy]\nstartup_timeout_sec = 30\nurl = "http://127.0.0.1:49210/mcp"\n'
                '[mcp_servers.memory_mcp_proxy.http_headers]\nAuthorization = "Bearer OLD"\n'
            ),
        }
        for vname, raw in variants.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                agents = home / ".agents"
                (agents / "security").mkdir(parents=True)
                (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
                (home / ".codex").mkdir()
                toml_path = home / ".codex" / "config.toml"
                toml_path.write_text(raw, encoding="utf-8")

                res = apply_clients(home, agents, apply=True, port=49210, selected_clients=["codex"])
                self.assertTrue(res["ok"], f"{vname}: {res}")
                self.assertEqual(res["results"]["codex_mcp"], "wired", vname)
                after = toml_path.read_text(encoding="utf-8")
                parsed = tomllib.loads(after)
                self.assertEqual(parsed["mcp_servers"]["memory_mcp_proxy"]["http_headers"]["Authorization"], f"Bearer {tok}")
                if vname == "extra_user_keys":
                    self.assertEqual(parsed["mcp_servers"]["memory_mcp_proxy"]["startup_timeout_sec"], 30)
                if vname == "trailing_comment":
                    self.assertIn("# main comment", after)

        # 無法安全文字定位（頂層行內表 mcp_servers = { memory_mcp_proxy = { ... } }）-> 判 indeterminate、不附加第二份、不阻擋 Gemini
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (home / ".codex").mkdir()
            (home / ".gemini").mkdir()
            unlocatable = 'mcp_servers = { memory_mcp_proxy = { url = "http://127.0.0.1:49210/mcp", http_headers = { Authorization = "Bearer OLD" } } }\n'
            toml_path = home / ".codex" / "config.toml"
            toml_path.write_text(unlocatable, encoding="utf-8")

            res = apply_clients(home, agents, apply=True, port=49210, selected_clients=["codex", "gemini"])
            self.assertTrue(res["ok"])
            self.assertEqual(res["results"]["codex_mcp"], "indeterminate")
            self.assertEqual(toml_path.read_text(encoding="utf-8"), unlocatable)
            self.assertEqual(res["results"]["gemini_mcp"], "wired")

    def test_d43_claude_cli_compensating_transaction_and_failure_paths(self) -> None:
        """D43：替換新增失敗後原項目仍在；後續失敗時補償撤銷 Claude 變更；補償失敗回報結束碼 3。"""
        tok = "c3" * 32

        # 1) 新增預檢失敗（probe 名稱 add 失敗）：原項目保留未被移除
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (home / ".claude").mkdir()
            (home / ".claude.json").write_text(
                json.dumps({"mcpServers": {"memory-mcp-proxy": {"url": "http://127.0.0.1:49210/mcp", "headers": {"Authorization": "Bearer OLD_TOK"}}}}),
                encoding="utf-8",
            )
            state_entries = {"memory-mcp-proxy": {"url": "http://127.0.0.1:49210/mcp", "auth": "Bearer OLD_TOK"}}

            def _cli_probe_fail(cmd):
                sub = cmd[2]
                if sub == "get":
                    name = cmd[3]
                    if name in state_entries:
                        return subprocess.CompletedProcess(cmd, 0, f"url: {state_entries[name]['url']}\nAuthorization: {state_entries[name]['auth']}\n", "")
                    return subprocess.CompletedProcess(cmd, 1, "", "not found")
                if sub == "add":
                    return subprocess.CompletedProcess(cmd, 1, "", "simulated cli add broken")
                if sub == "remove":
                    state_entries.pop(cmd[-1], None)
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with self.assertRaises(RuntimeError):
                apply_clients(home, agents, apply=True, port=49210, selected_clients=["claude"], claude_cli_finder=lambda: "/bin/claude", claude_runner=_cli_probe_fail)
            self.assertIn("memory-mcp-proxy", state_entries)

        # 2) 模擬真實 CLI 結束碼：查詢／移除不存在回 1、重複新增回 1、成功輸出遮蔽標頭
        #    a) 新增失敗且無舊項目 -> 已回滾、結束碼 1（不是 3）
        #    b) 新增失敗且有舊項目 -> 舊項目還原、結束碼 1
        #    c) 補償真的無法達成 -> 結束碼 3
        for case in ("add_fail_no_old", "add_fail_with_old", "comp_broken"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                agents = home / ".agents"
                (agents / "security").mkdir(parents=True)
                (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
                (home / ".claude").mkdir()
                if case == "add_fail_with_old":
                    (home / ".claude.json").write_text(
                        json.dumps({"mcpServers": {"memory-mcp-proxy": {"url": "http://127.0.0.1:49210/mcp", "headers": {"Authorization": "Bearer OLD_TOK"}}}}),
                        encoding="utf-8",
                    )
                    entries = {"memory-mcp-proxy": {"url": "http://127.0.0.1:49210/mcp", "auth": "Bearer OLD_TOK"}}
                else:
                    (home / ".claude.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
                    entries = {}

                def _realistic_cli(cmd):
                    sub = cmd[2]
                    if sub == "get":
                        name = cmd[3]
                        if name in entries:
                            return subprocess.CompletedProcess(
                                cmd, 0,
                                f"{name}:\n  Type: http\n  URL: {entries[name]['url']}\n  Headers: Authorization: ***\n",
                                "",
                            )
                        return subprocess.CompletedProcess(cmd, 1, "", f"No MCP server found with name: {name}")
                    if sub == "add":
                        name = cmd[7]
                        url = cmd[8]
                        if case == "add_fail_no_old":
                            return subprocess.CompletedProcess(cmd, 1, "", "simulated add fail before write")
                        if case == "add_fail_with_old" and name == "memory-mcp-proxy" and "Bearer OLD_TOK" not in cmd[-1]:
                            return subprocess.CompletedProcess(cmd, 1, "", "simulated replace add fail")
                        if name in entries:
                            return subprocess.CompletedProcess(cmd, 1, "", f"MCP server {name} already exists")
                        entries[name] = {"url": url, "auth": cmd[-1] if "--header" in cmd else ""}
                        return subprocess.CompletedProcess(cmd, 0, f"Added HTTP MCP server {name}\n", "")
                    if sub == "remove":
                        name = cmd[-1]
                        if name not in entries:
                            return subprocess.CompletedProcess(cmd, 1, "", f"No MCP server found with name: {name}")
                        if case == "comp_broken":
                            return subprocess.CompletedProcess(cmd, 1, "", "comp remove failed")
                        entries.pop(name, None)
                        return subprocess.CompletedProcess(cmd, 0, f"Removed MCP server {name}\n", "")
                    return subprocess.CompletedProcess(cmd, 0, "", "")

                env = probe_environment(home_dir=home, agents_home=agents, payload_version="1.3.0")
                plan = build_plan(env, mode="repair", home_dir=home, agents_home=agents, selected_clients=["claude"])
                rb = execute_apply(
                    plan,
                    home_dir=home,
                    agents_home=agents,
                    payload_root=None,
                    apply=True,
                    selected_clients=["claude"],
                    claude_cli_finder=lambda: "/bin/claude",
                    claude_runner=_realistic_cli,
                    fault_hook=(lambda _s: (_ for _ in ()).throw(RuntimeError("fail after claude"))) if case == "comp_broken" else None,
                )
                self.assertFalse(rb["ok"], f"{case}: {rb}")
                if case == "comp_broken":
                    self.assertTrue(rb["rollback_incomplete"])
                    self.assertEqual(rb["exit_code"], 3)
                elif case == "add_fail_no_old":
                    self.assertTrue(rb["rolled_back"])
                    self.assertEqual(rb["exit_code"], 1)
                    self.assertNotIn("memory-mcp-proxy", entries)
                else:
                    self.assertTrue(rb["rolled_back"])
                    self.assertEqual(rb["exit_code"], 1)
                    self.assertIn("memory-mcp-proxy", entries)
                    self.assertIn("Bearer OLD_TOK", entries["memory-mcp-proxy"]["auth"])

    def test_d44_d45_newline_preservation_and_missing_claude_dotdir(self) -> None:
        """D44/D45：CRLF/LF/混合/無結尾換行更新區塊外位元組不變；僅有 .claude.json 時建立 .claude 目錄，二次偵測為 wired，失敗可回滾。"""
        tok = "d4" * 32
        nl_fixtures = {
            "crlf": b"# Claude\r\n<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->\r\n@old\r\n<!-- END MEMORY_MCP_POLICY_IMPORT -->\r\n# Tail\r\n",
            "lf": b"# Claude\n<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->\n@old\n<!-- END MEMORY_MCP_POLICY_IMPORT -->\n# Tail\n",
            "mixed": b"# Line1\r\n# Line2\r\n<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->\n@old\n<!-- END MEMORY_MCP_POLICY_IMPORT -->\n# Tail_LF\n",
            "no_trailing_nl": b"# Claude\n<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->\n@old\n<!-- END MEMORY_MCP_POLICY_IMPORT -->\n# TailNoNL",
        }
        for name, orig_bytes in nl_fixtures.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                agents = home / ".agents"
                (agents / "security").mkdir(parents=True)
                (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
                (home / ".codex").mkdir()
                (home / ".codex" / "config.toml").write_text(
                    f'[mcp_servers.memory_mcp_proxy]\nurl = "http://127.0.0.1:49210/mcp"\n[mcp_servers.memory_mcp_proxy.http_headers]\nAuthorization = "Bearer {tok}"\n',
                    encoding="utf-8",
                )
                inst_p = home / ".codex" / "AGENTS.md"
                inst_p.write_bytes(orig_bytes)

                res = apply_clients(home, agents, apply=True, port=49210, selected_clients=["codex"])
                self.assertTrue(res["ok"], f"{name}: {res}")
                after = inst_p.read_bytes()
                b_tag = b"<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->"
                e_tag = b"<!-- END MEMORY_MCP_POLICY_IMPORT -->"
                self.assertEqual(after[:after.index(b_tag)], orig_bytes[:orig_bytes.index(b_tag)], f"{name} 前段位元組不應改變")
                self.assertEqual(after[after.index(e_tag) + len(e_tag):], orig_bytes[orig_bytes.index(e_tag) + len(e_tag):], f"{name} 後段位元組不應改變")

        # D45：只有 .claude.json、沒有 .claude 目錄
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            cjson = home / ".claude.json"
            cjson.write_text('{"numStartups": 1}\n', encoding="utf-8")

            def _fake_claude(cmd):
                sub = cmd[2]
                data = json.loads(cjson.read_text(encoding="utf-8"))
                servers = data.setdefault("mcpServers", {})
                if sub == "get":
                    name = cmd[3]
                    if name in servers:
                        return subprocess.CompletedProcess(cmd, 0, f"url: {servers[name]['url']}\nAuthorization: {servers[name]['headers']['Authorization']}\n", "")
                    return subprocess.CompletedProcess(cmd, 1, "", "not found")
                if sub == "add":
                    servers[cmd[7]] = {"url": cmd[8], "headers": {"Authorization": f"Bearer {tok}"}}
                    cjson.write_text(json.dumps(data), encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0, "ok\n", "")
                if sub == "remove":
                    servers.pop(cmd[-1], None)
                    cjson.write_text(json.dumps(data), encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0, "ok\n", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            env = probe_environment(home_dir=home, agents_home=agents, payload_version="1.3.0")
            plan = build_plan(env, mode="repair", home_dir=home, agents_home=agents, selected_clients=["claude"])
            rep = execute_apply(
                plan, home_dir=home, agents_home=agents, payload_root=None, apply=True,
                selected_clients=["claude"], claude_cli_finder=lambda: "/bin/claude", claude_runner=_fake_claude,
            )
            self.assertTrue(rep["ok"], rep)
            self.assertTrue((home / ".claude").is_dir())
            self.assertTrue((home / ".claude" / "CLAUDE.md").is_file())
            p2 = probe_clients(home, agents, port=49210, selected_clients=["claude"], claude_cli_finder=lambda: "/bin/claude", claude_runner=_fake_claude)
            self.assertEqual(p2["details"]["claude"]["status"], "wired")


if __name__ == "__main__":
    unittest.main()
