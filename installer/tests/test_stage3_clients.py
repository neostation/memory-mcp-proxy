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

from memory_installer import DEFAULT_PROXY_PORT  # noqa: E402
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
            if os.name != "nt":
                (home / ".codex" / "config.toml").chmod(0o600)
                (home / ".gemini" / "settings.json").chmod(0o600)
                (home / ".gemini" / "config" / "mcp_config.json").chmod(0o600)
            else:
                import memory_installer.clients as _clients_mod
                for _tok_p in (
                    home / ".codex" / "config.toml",
                    home / ".gemini" / "settings.json",
                    home / ".gemini" / "config" / "mcp_config.json",
                ):
                    _clients_mod._inspect_and_tighten_windows_acl(_tok_p, acl_runner=_clients_mod._default_acl_runner)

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
            if os.name != "nt":
                self.assertIn(str(gemini_json), res["tightened_permissions"])
                self.assertEqual(codex_toml.lstat().st_mode & 0o777, 0o600)
                self.assertEqual(gemini_json.lstat().st_mode & 0o777, 0o600)
                self.assertEqual((home / ".gemini" / "config" / "mcp_config.json").lstat().st_mode & 0o777, 0o600)
                self.assertEqual(codex_inst.lstat().st_mode & 0o777, 0o640)
            else:
                # Windows 依 D46 驗證 ACL 分類摘要（already_private / tightened / unverified 皆可接受且不洩漏帳號）
                self.assertIn(str(gemini_json), res["windows_acl_summary"])
                self.assertIn(res["windows_acl_summary"][str(gemini_json)]["status"], ("already_private", "tightened", "unverified"))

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
                    if os.name != "nt":
                        cjson.chmod(0o600)
                    else:
                        import memory_installer.clients as _clients_mod
                        _clients_mod._inspect_and_tighten_windows_acl(cjson, acl_runner=_clients_mod._default_acl_runner)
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
            p2 = probe_clients(home, agents, port=DEFAULT_PROXY_PORT, selected_clients=["claude"], claude_cli_finder=lambda: "/bin/claude", claude_runner=_fake_claude)
            self.assertEqual(p2["details"]["claude"]["status"], "wired")

    def test_d46_windows_acl_measure_tighten_and_fallback(self) -> None:
        """D46：Windows 含 token 檔先量測 ACL，已私有不改、遇廣泛群組才收緊並複驗、工具缺／敗標示未確認且不中止。"""
        tok = "d4" * 32
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (home / ".gemini").mkdir()
            (home / ".codex").mkdir()
            gem_cfg = home / ".gemini" / "settings.json"
            codex_cfg = home / ".codex" / "config.toml"

            # 1) 已私有（SID）-> 不呼叫 /inheritance:r
            calls_1: List[List[str]] = []

            def acl_already_private(args):
                calls_1.append(list(args))
                if args[0] == "whoami":
                    return subprocess.CompletedProcess(args, 0, '"HOST\\fake_user","S-1-5-21-1000"\n', "")
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({
                        "OwnerSid": "S-1-5-21-1000",
                        "Entries": [
                            {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-5-32-544", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                        ],
                    }),
                    "",
                )

            r1 = apply_clients(
                home, agents, apply=True, port=49210, selected_clients=["gemini"],
                acl_runner=acl_already_private, windows_acl_mode=True,
            )
            self.assertTrue(r1["ok"])
            self.assertFalse(any("/inheritance:r" in c for c in calls_1))
            self.assertEqual(r1["tightened_permissions"], [])
            self.assertEqual(r1["windows_acl_summary"][str(gem_cfg)]["status"], "already_private")

            # 2) D55：非英文語系名稱但帶知名廣泛群組 SID（S-1-5-32-545、S-1-1-0、S-1-5-11）-> 收緊並複驗，不輸出使用者名稱
            calls_2: List[List[str]] = []
            tightened_set = False

            def acl_needs_tighten(args):
                nonlocal tightened_set
                calls_2.append(list(args))
                if args[0] == "whoami":
                    return subprocess.CompletedProcess(args, 0, '"HOST\\fake_secret_user","S-1-5-21-1000"\n', "")
                if "/inheritance:d" in args:
                    tightened_set = True
                    return subprocess.CompletedProcess(args, 0, "Successfully processed 1 files\n", "")
                if tightened_set:
                    return subprocess.CompletedProcess(
                        args, 0,
                        json.dumps({
                            "OwnerSid": "S-1-5-21-1000",
                            "Entries": [
                                {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                                {"Sid": "S-1-5-32-544", "Type": "Allow", "Rights": "FullControl"},
                                {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                            ],
                        }),
                        "",
                    )
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({
                        "OwnerSid": "S-1-5-21-1000",
                        "Entries": [
                            {"Name": "NT AUTHORITY\\系統", "Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                            {"Name": "BUILTIN\\使用者", "Sid": "S-1-5-32-545", "Type": "Allow", "Rights": "ReadAndExecute"},
                            {"Name": "每個人", "Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read"},
                            {"Name": "經過驗證的使用者", "Sid": "S-1-5-11", "Type": "Allow", "Rights": "Read"},
                        ],
                    }),
                    "",
                )

            r2 = apply_clients(
                home, agents, apply=True, port=49210, selected_clients=["codex"],
                acl_runner=acl_needs_tighten, windows_acl_mode=True,
            )
            self.assertTrue(r2["ok"])
            self.assertIn(str(codex_cfg), r2["tightened_permissions"])
            self.assertEqual(r2["windows_acl_summary"][str(codex_cfg)]["status"], "tightened")
            self.assertNotIn("fake_secret_user", json.dumps(r2, ensure_ascii=False))

            # 3) 無法取得 SID（例如 Sid 為空）或工具遺失 -> 不中止整批，標記 Windows 保護未能確認
            (home / ".gemini" / "config").mkdir(parents=True)

            def acl_missing_sid(args):
                if args[0] == "whoami":
                    return subprocess.CompletedProcess(args, 1, "", "err")
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({"OwnerSid": None, "Entries": [{"Name": "未知主體", "Sid": None, "Type": "Allow", "Rights": "Read"}]}),
                    "",
                )

            r3 = apply_clients(
                home, agents, apply=True, port=49210, selected_clients=["antigravity"],
                acl_runner=acl_missing_sid, windows_acl_mode=True,
            )
            self.assertTrue(r3["ok"])
            self.assertEqual(r3["windows_acl_summary"][str(home / ".gemini" / "config" / "mcp_config.json")]["status"], "unverified")
            self.assertTrue(any("Windows 保護未能確認" in w for w in r3["warnings"]))
            self.assertTrue(any("Windows 保護未能確認" in a["reason"] for a in r3["attention_needed"]))

    def test_d47_d48_d49_sharing_readonly_longpath_and_win_claude_redaction(self) -> None:
        """D47/D48/D49：檔案佔用／唯讀／長路徑走結構化失敗與整批回滾；Windows 版 claude get 縮排明文標頭完全遮蔽。"""
        from unittest import mock
        from memory_installer.fs_ops import _translate_windows_os_error
        from memory_installer.redact import redact_text

        # D49：縮排 Authorization: Bearer 標頭必須完全遮蔽
        sample_win_get = (
            "memory-mcp-proxy:\n"
            "  Type: http\n"
            "  URL: http://127.0.0.1:49210/mcp\n"
            "  Headers:\n"
            "    Authorization: Bearer WIN_PLAIN_TOK_XYZ\n"
        )
        redacted = redact_text(sample_win_get)
        self.assertNotIn("WIN_PLAIN_TOK_XYZ", redacted)
        self.assertIn("[REDACTED]", redacted)

        # D47/D48：錯誤轉譯訊息驗證
        p = Path("C:/tmp/test.toml")
        err32 = OSError(13, "sharing")
        err32.winerror = 32  # type: ignore[attr-defined]
        self.assertIn("共用違規", str(_translate_windows_os_error(err32, p)))
        err5 = PermissionError(13, "denied")
        err5.winerror = 5  # type: ignore[attr-defined]
        self.assertIn("唯讀", str(_translate_windows_os_error(err5, p)))
        err206 = OSError(36, "long")
        err206.winerror = 206  # type: ignore[attr-defined]
        self.assertIn("長度上限", str(_translate_windows_os_error(err206, p)))

        # D47：套用期間遭遇共用違規 -> 結構化失敗（exit_code=1）並整批回滾
        tok = "d4" * 32
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (home / ".codex").mkdir()
            (home / ".gemini").mkdir()
            codex_cfg = home / ".codex" / "config.toml"
            codex_cfg.write_bytes(b'model = "gpt-5"\r\n')
            gem_cfg = home / ".gemini" / "settings.json"
            gem_cfg.write_bytes(b'{"theme": "dark"}\n')

            env = probe_environment(home_dir=home, agents_home=agents, payload_version="1.3.0")
            plan = build_plan(env, mode="repair", home_dir=home, agents_home=agents, selected_clients=["codex", "gemini"])

            from memory_installer import clients as clients_mod
            orig_awt = clients_mod.atomic_write_text
            failed_once = {"done": False}

            def fail_on_codex(target, content, **kwargs):
                if str(target).endswith("config.toml") and not failed_once["done"]:
                    failed_once["done"] = True
                    raise PermissionError(13, "檔案正被其他程序佔用（共用違規）")
                return orig_awt(target, content, **kwargs)

            with mock.patch("memory_installer.clients.atomic_write_text", side_effect=fail_on_codex):
                rb = execute_apply(
                    plan, home_dir=home, agents_home=agents, payload_root=None, apply=True,
                    selected_clients=["codex", "gemini"],
                )
            self.assertFalse(rb["ok"])
            self.assertTrue(rb["rolled_back"])
            self.assertEqual(rb["exit_code"], 1)
            self.assertEqual(codex_cfg.read_bytes(), b'model = "gpt-5"\r\n')
            self.assertEqual(gem_cfg.read_bytes(), b'{"theme": "dark"}\n')

    def test_d51_external_cli_env_allowlist_and_default_home_preview(self) -> None:
        """D51：隔離家目錄時外部命令列採環境變數白名單並剔除 CLAUDE_CONFIG_DIR／XDG_*；預設家目錄則保留並於預覽顯示。"""
        from unittest import mock
        from memory_installer.clients import _default_claude_runner

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            default_home = root / "real_home"
            iso_home = root / "iso_home"
            default_home.mkdir()
            iso_home.mkdir()
            custom_cfg = root / "custom_claude_dir"
            custom_xdg = root / "custom_xdg_cfg"

            patched_env = {
                **os.environ,
                "HOME": str(default_home),
                "USERPROFILE": str(default_home),
                "CLAUDE_CONFIG_DIR": str(custom_cfg),
                "XDG_CONFIG_HOME": str(custom_xdg),
                "XDG_DATA_HOME": str(root / "xdg_data"),
                "XDG_STATE_HOME": str(root / "xdg_state"),
                "CLAUDE_CUSTOM_PATH": "/should/be/stripped",
            }
            with mock.patch.dict(os.environ, patched_env, clear=True):
                # 1) 隔離家目錄：假 CLI 收到的環境看不到上述設定目錄變數，且四個家目錄變數指向 iso_home
                with mock.patch("memory_installer.clients.subprocess.run") as mrun:
                    mrun.return_value = subprocess.CompletedProcess(["claude"], 0, "", "")
                    _default_claude_runner(["claude", "mcp", "get", "x"], home_dir=iso_home)
                    iso_env = mrun.call_args.kwargs["env"]
                for stripped in ("CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "CLAUDE_CUSTOM_PATH"):
                    self.assertNotIn(stripped, iso_env)
                self.assertEqual(iso_env["HOME"], str(iso_home))
                self.assertEqual(iso_env["USERPROFILE"], str(iso_home))
                self.assertEqual(iso_env["APPDATA"], str(iso_home / "AppData" / "Roaming"))
                self.assertEqual(iso_env["LOCALAPPDATA"], str(iso_home / "AppData" / "Local"))

                # 2) 預設家目錄（正式使用）：保留自訂設定位置並於預覽明確顯示
                with mock.patch("memory_installer.clients.subprocess.run") as mrun:
                    mrun.return_value = subprocess.CompletedProcess(["claude"], 0, "", "")
                    _default_claude_runner(["claude", "mcp", "get", "x"], home_dir=default_home)
                    def_env = mrun.call_args.kwargs["env"]
                self.assertEqual(def_env.get("CLAUDE_CONFIG_DIR"), str(custom_cfg))
                self.assertEqual(def_env.get("XDG_CONFIG_HOME"), str(custom_xdg))

                preview = probe_environment(home_dir=default_home, agents_home=default_home / ".agents", payload_version="1.3.0")
                self.assertEqual(preview["custom_config_locations"].get("CLAUDE_CONFIG_DIR"), str(custom_cfg))
                self.assertIn("CLAUDE_CONFIG_DIR", preview["clients_note"])

    def test_d53_claude_cli_and_config_mismatch_marks_indeterminate_without_blocking_others(self) -> None:
        """D53：CLI 查得舊項目但 .claude.json 無對應紀錄或缺少網址時，判為無法判定且不改 Claude、不阻擋其他客戶端。"""
        tok = "e5" * 32
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (home / ".claude").mkdir()
            (home / ".claude.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
            (home / ".codex").mkdir()
            (home / ".codex" / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")

            cli_calls: List[List[str]] = []

            def _cli_inconsistent(cmd):
                cli_calls.append(list(cmd))
                if cmd[2] == "get":
                    return subprocess.CompletedProcess(
                        cmd, 0,
                        "memory-mcp-proxy:\n  Type: http\n  URL: http://127.0.0.1:49210/mcp\n",
                        "",
                    )
                raise AssertionError(f"不應呼叫修改性 Claude 指令: {cmd}")

            res = apply_clients(
                home, agents, apply=True, port=49210, selected_clients=["claude", "codex"],
                claude_cli_finder=lambda: "/bin/claude", claude_runner=_cli_inconsistent,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["results"]["claude_mcp"], "indeterminate")
            self.assertIn("claude_mcp", res["skipped_indeterminate"])
            self.assertEqual(res["results"]["codex_mcp"], "wired")
            self.assertEqual(len(cli_calls), 1)
            self.assertEqual((home / ".claude.json").read_text(encoding="utf-8"), '{"mcpServers": {}}\n')

    def test_d54_readonly_agents_dir_structured_failure_across_subcommands(self) -> None:
        """D54：.agents 目錄不可寫時，trigger、shim、pair、new、repair 皆須結構化失敗且無例外追蹤。"""
        if os.name == "nt":
            self.skipTest("POSIX chmod 0o555 readonly dir test")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            (home / ".claude").mkdir()
            (home / ".claude" / "CLAUDE.md").write_text("# user\n", encoding="utf-8")
            bdir = root / "bin"
            bdir.mkdir()
            uv_w = bdir / "uv"
            uv_w.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            uv_w.chmod(0o755)
            (bdir / "python3").symlink_to(sys.executable)
            env = {
                "HOME": str(home),
                "PATH": f"{bdir}:/usr/bin:/bin",
                "INST01_DISABLE_CLAUDE_CLI": "1",
            }
            before_claude = (home / ".claude" / "CLAUDE.md").read_bytes()

            # 將 .agents 設為唯讀（0o555），使建立 backups/ 失敗
            agents.chmod(0o555)
            try:
                subcmds = (
                    ["trigger", "--apply", "--home-dir", str(home)],
                    ["shim", "--apply", "--home-dir", str(home), "--platform", "posix"],
                    ["pair", "--apply", "--generate-key", "--group", "g1", "--home-dir", str(home)],
                    ["new", "--apply", "--home-dir", str(home)],
                    ["repair", "--apply", "--home-dir", str(home)],
                )
                for args in subcmds:
                    proc = subprocess.run(
                        [sys.executable, str(INSTALLER_DIR / "install.py"), *args],
                        env=env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        check=False,
                    )
                    self.assertIn(proc.returncode, (1, 2), f"{args}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
                    combined = proc.stdout + "\n" + proc.stderr
                    self.assertNotIn("Traceback (most recent call last)", combined, f"{args}: {combined}")
                    parsed = json.loads(proc.stderr.strip() or proc.stdout.strip())
                    self.assertFalse(parsed["ok"], f"{args}: {parsed}")
            finally:
                agents.chmod(0o755)
            self.assertEqual((home / ".claude" / "CLAUDE.md").read_bytes(), before_claude)

    def test_d57_probe_unreadable_config_marks_indeterminate_without_traceback(self) -> None:
        """D57：探測／預覽讀到不可讀或被鎖定設定檔時，該客戶端判無法判定、不阻擋其他客戶端、無例外追蹤。"""
        from unittest import mock
        from memory_installer import clients as clients_mod

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(("a1" * 32) + "\n", encoding="utf-8")
            (home / ".codex").mkdir()
            (home / ".gemini").mkdir()
            codex_cfg = home / ".codex" / "config.toml"
            gem_cfg = home / ".gemini" / "settings.json"
            codex_cfg.write_text('model = "gpt-5"\n', encoding="utf-8")
            gem_cfg.write_text('{}\n', encoding="utf-8")

            # 1) 跨平台替身共用違規：probe_clients 不拋錯且不阻擋 gemini
            orig_rfo = clients_mod.read_file_once

            def locked_codex(path, **kwargs):
                if path == codex_cfg:
                    raise PermissionError(13, "sharing violation")
                return orig_rfo(path, **kwargs)

            with mock.patch("memory_installer.clients.read_file_once", side_effect=locked_codex):
                st = probe_clients(home, agents, port=49210, selected_clients=["codex", "gemini"])
            self.assertEqual(st["details"]["codex"]["mcp_status"], "indeterminate")
            self.assertEqual(st["details"]["gemini"]["mcp_status"], "missing")

            # 2) POSIX 權限關閉夾具（0o000）：真實入口 status/auto/repair 預覽／repair --apply 全程結構化無追蹤
            if os.name != "nt":
                codex_cfg.chmod(0o000)
                try:
                    env = {
                        "HOME": str(home),
                        "PATH": "/usr/bin:/bin",
                        "INST01_DISABLE_CLAUDE_CLI": "1",
                    }
                    for subargs in (
                        ["status", "--home-dir", str(home)],
                        ["auto", "--home-dir", str(home)],
                        ["repair", "--home-dir", str(home)],
                        ["repair", "--apply", "--home-dir", str(home), "--clients", "codex,gemini"],
                    ):
                        proc = subprocess.run(
                            [sys.executable, str(INSTALLER_DIR / "install.py"), *subargs],
                            env=env,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            check=False,
                        )
                        if "--apply" in subargs:
                            self.assertIn(proc.returncode, (0, 1, 3), f"{subargs}: {proc.stderr}")
                        else:
                            self.assertEqual(proc.returncode, 0, f"{subargs}: {proc.stderr}")
                        self.assertNotIn("Traceback", proc.stdout + proc.stderr)
                        out = json.loads(proc.stdout.strip() or proc.stderr.strip())
                        if "environment" in out:
                            self.assertEqual(out["environment"]["clients_status"]["details"]["codex"]["mcp_status"], "indeterminate")
                finally:
                    codex_cfg.chmod(0o644)

    def test_d58_rollback_skips_unmodified_readonly_and_fails_modified_readonly(self) -> None:
        """D58：回滾略過內容與備份相同的未改動唯讀檔（結束碼 1）；真正被改動後成唯讀者仍回報未完成（結束碼 3）。"""
        from unittest import mock
        from memory_installer import clients as clients_mod, restore as restore_mod

        tok = "b2" * 32
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (home / ".gemini").mkdir()
            (home / ".codex").mkdir()
            gem_cfg = home / ".gemini" / "settings.json"
            codex_cfg = home / ".codex" / "config.toml"
            gem_orig = b'{"theme": "dark"}\r\n'
            codex_orig = b'model = "gpt-5"\r\n'
            gem_cfg.write_bytes(gem_orig)
            codex_cfg.write_bytes(codex_orig)

            env = probe_environment(home_dir=home, agents_home=agents, payload_version="1.3.0")
            plan = build_plan(env, mode="repair", home_dir=home, agents_home=agents, selected_clients=["gemini", "codex"])

            orig_awt = clients_mod.atomic_write_text
            orig_cfa = restore_mod.copy_file_atomic

            def fail_write_codex(target, content, **kwargs):
                if target.name == "config.toml":
                    raise PermissionError(13, "readonly target")
                return orig_awt(target, content, **kwargs)

            def fail_restore_codex(src, dst, **kwargs):
                if dst.name == "config.toml":
                    raise PermissionError(13, "readonly target")
                return orig_cfa(src, dst, **kwargs)

            # 1) codex 從未被改動且唯讀 -> 回滾應略過該檔並成功（exit_code=1）
            with (
                mock.patch("memory_installer.clients.atomic_write_text", side_effect=fail_write_codex),
                mock.patch("memory_installer.restore.copy_file_atomic", side_effect=fail_restore_codex),
            ):
                rb1 = execute_apply(
                    plan, home_dir=home, agents_home=agents, payload_root=None, apply=True,
                    selected_clients=["gemini", "codex"],
                )
            self.assertFalse(rb1["ok"])
            self.assertTrue(rb1["rolled_back"], rb1)
            self.assertEqual(rb1["exit_code"], 1)
            self.assertEqual(gem_cfg.read_bytes(), gem_orig)
            self.assertEqual(codex_cfg.read_bytes(), codex_orig)

            # 2) 真正被改動後無法寫回（模擬改動後變唯讀）-> 仍須回報 rollback_incomplete=True, exit_code=3
            (home / ".gemini" / "config").mkdir(parents=True)
            ag_cfg = home / ".gemini" / "config" / "mcp_config.json"
            ag_cfg.write_bytes(b'{"mcpServers": {}}\r\n')
            env2 = probe_environment(home_dir=home, agents_home=agents, payload_version="1.3.0")
            plan2 = build_plan(env2, mode="repair", home_dir=home, agents_home=agents, selected_clients=["gemini", "antigravity"])

            def fail_write_ag_after_mutating_gem(target, content, **kwargs):
                if target.name == "mcp_config.json":
                    raise PermissionError(13, "abort")
                return orig_awt(target, content, **kwargs)

            def fail_restore_gem(src, dst, **kwargs):
                if dst.name == "settings.json":
                    raise PermissionError(13, "modified file became readonly")
                return orig_cfa(src, dst, **kwargs)

            with (
                mock.patch("memory_installer.clients.atomic_write_text", side_effect=fail_write_ag_after_mutating_gem),
                mock.patch("memory_installer.restore.copy_file_atomic", side_effect=fail_restore_gem),
            ):
                rb2 = execute_apply(
                    plan2, home_dir=home, agents_home=agents, payload_root=None, apply=True,
                    selected_clients=["gemini", "antigravity"],
                )
            self.assertFalse(rb2["ok"])
            self.assertTrue(rb2["rollback_incomplete"])
            self.assertEqual(rb2["exit_code"], 3)

    def test_d56_existing_wired_config_too_open_posix_and_windows_stub(self) -> None:
        """D56：已接線且內容一致但權限過寬之含 token 設定檔須判為需修復，套用只收緊權限不改內容，失敗可還原原權限。"""
        from unittest import mock
        from memory_installer import clients as clients_mod

        tok = "c3" * 32
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (home / ".gemini").mkdir()
            gem_cfg = home / ".gemini" / "settings.json"
            gem_md = home / ".gemini" / "GEMINI.md"
            orig_cfg_bytes = json.dumps({
                "mcpServers": {
                    "memory-mcp-proxy": {
                        "httpUrl": f"http://127.0.0.1:{DEFAULT_PROXY_PORT}/mcp",
                        "headers": {"Authorization": f"Bearer {tok}"},
                    }
                }
            }).encode("utf-8")
            gem_cfg.write_bytes(orig_cfg_bytes)
            gem_inst_text, _ = clients_mod._upsert_policy_import_block("", agents)
            gem_md.write_text(gem_inst_text, encoding="utf-8")

            if os.name != "nt":
                gem_cfg.chmod(0o644)
                gem_md.chmod(0o644)
                env = probe_environment(home_dir=home, agents_home=agents, payload_version="1.3.0", selected_clients=["gemini"])
                self.assertTrue(env["clients_status"]["needs_repair"])
                self.assertEqual(env["clients_status"]["details"]["gemini"]["status"], "permission_too_open")
                self.assertEqual(env["clients_status"]["permission_issues"][0]["excess_categories"], ["group_or_other"])
                plan = build_plan(env, mode="repair", home_dir=home, agents_home=agents, selected_clients=["gemini"])
                self.assertEqual(plan["client_actions"][0]["action"], "repair_permission_only")

                # 套用 repair：只收緊權限不改內容，GEMINI.md 保持 0644
                res = execute_apply(plan, home_dir=home, agents_home=agents, payload_root=None, apply=True, selected_clients=["gemini"], strict_permissions=True)
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["clients"]["results"]["gemini_mcp"], "permission_tightened")
                self.assertEqual(gem_cfg.lstat().st_mode & 0o777, 0o600)
                self.assertEqual(gem_cfg.read_bytes(), orig_cfg_bytes)
                self.assertEqual(gem_md.lstat().st_mode & 0o777, 0o644)

                # 第二次無變更
                res2 = execute_apply(plan, home_dir=home, agents_home=agents, payload_root=None, apply=True, selected_clients=["gemini"])
                self.assertTrue(res2["ok"], res2)
                self.assertEqual(res2["clients"]["results"]["gemini_mcp"], "unchanged")

                # 後續失敗回滾：權限還原回 0644
                gem_cfg.chmod(0o644)
                plan_rb = build_plan(
                    probe_environment(home_dir=home, agents_home=agents, payload_version="1.3.0", selected_clients=["gemini"]),
                    mode="repair", home_dir=home, agents_home=agents, selected_clients=["gemini"],
                )
                rb = execute_apply(
                    plan_rb, home_dir=home, agents_home=agents, payload_root=None, apply=True,
                    selected_clients=["gemini"],
                    fault_hook=lambda _s: (_ for _ in ()).throw(RuntimeError("fail after perm tighten")),
                )
                self.assertFalse(rb["ok"])
                self.assertTrue(rb["rolled_back"], rb)
                self.assertEqual(gem_cfg.lstat().st_mode & 0o777, 0o644)
                self.assertEqual(gem_cfg.read_bytes(), orig_cfg_bytes)

            # Windows 替身測試（模擬報告 5(c) 僅多出 other_principal 之情境）
            tightened_flag = {"done": False}

            def win_acl_other_principal(args):
                if args[0] == "whoami":
                    return subprocess.CompletedProcess(args, 0, '"HOST\\u","S-1-5-21-1000"\n', "")
                if "/inheritance:d" in args:
                    tightened_flag["done"] = True
                    return subprocess.CompletedProcess(args, 0, "ok\n", "")
                if tightened_flag["done"]:
                    return subprocess.CompletedProcess(
                        args, 0,
                        json.dumps({
                            "OwnerSid": "S-1-5-21-1000",
                            "Entries": [
                                {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                                {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                            ],
                        }),
                        "",
                    )
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({
                        "OwnerSid": "S-1-5-21-1000",
                        "Entries": [
                            {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-5-21-9999", "Type": "Allow", "Rights": "Read"},
                        ],
                    }),
                    "",
                )

            p_win = clients_mod.probe_clients(
                home, agents, selected_clients=["gemini"], port=DEFAULT_PROXY_PORT,
                acl_runner=win_acl_other_principal, windows_acl_mode=True,
            )
            self.assertTrue(p_win["needs_repair"])
            self.assertEqual(p_win["details"]["gemini"]["status"], "permission_too_open")
            self.assertEqual(p_win["permission_issues"][0]["excess_categories"], ["regular_user_account"])

            a_win = apply_clients(
                home, agents, apply=True, selected_clients=["gemini"], port=DEFAULT_PROXY_PORT,
                acl_runner=win_acl_other_principal, windows_acl_mode=True,
             strict_permissions=True)
            self.assertTrue(a_win["ok"])
            self.assertEqual(a_win["results"]["gemini_mcp"], "permission_tightened")
            self.assertIn(str(gem_cfg), a_win["tightened_permissions"])

    def test_d62_windows_acl_sid_fine_grained_categories_and_no_pii(self) -> None:
        """D62：Windows ACL 過寬 SID 應細分為 6 種匿名類別且不輸出帳號名稱或個人 SID。"""
        import memory_installer.clients as clients_mod
        raw = json.dumps({
            "OwnerSid": "S-1-5-21-1000-1001",
            "Entries": [
                {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                {"Sid": "S-1-5-32-544", "Type": "Allow", "Rights": "FullControl"},
                {"Sid": "S-1-5-21-1000-1001", "Type": "Allow", "Rights": "FullControl"},
                {"Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read"},
                {"Sid": "S-1-15-2-1", "Type": "Allow", "Rights": "Read"},
                {"Sid": "S-1-3-0", "Type": "Allow", "Rights": "Read"},
                {"Sid": "S-1-5-19", "Type": "Allow", "Rights": "Read"},
                {"Sid": "S-1-5-80-12345", "Type": "Allow", "Rights": "Read"},
                {"Sid": "S-1-5-21-1000-9999", "Type": "Allow", "Rights": "Read"},
                {"Sid": "S-1-16-8192", "Type": "Allow", "Rights": "Read"},
            ],
        })
        allowed, broad, sid_ok = clients_mod._classify_windows_acl_sids(
            raw, current_user_sid="S-1-5-21-1000-1001"
        )
        self.assertTrue(sid_ok)
        self.assertEqual(allowed, ["system_or_admin", "owner"])
        self.assertEqual(
            broad,
            ["broad_group", "app_package", "creator_owner", "service_account", "regular_user_account", "unclassified"],
        )
        serialized = json.dumps({"allowed": allowed, "broad": broad})
        self.assertNotIn("S-1-5-21-", serialized)

    def test_d59_default_acl_runner_uses_full_env_and_never_fakes_tighten_success(self) -> None:
        """D59：ACL 執行器保留完整環境；收緊失敗或驗證未通過時回報 tighten_failed 並避免 auto 無限 repair 迴圈。"""
        import memory_installer.clients as clients_mod
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            tok_file = agents / "security" / "mcp_proxy.token"
            tok = "a" * 64
            tok_file.write_text(tok + "\n", encoding="utf-8")

            # 1) 驗證 _default_acl_runner 使用完整系統環境（不會如 build_external_cli_env 濾掉系統變數）
            orig_sentinel = os.environ.get("INST01_D59_ENV_SENTINEL")
            os.environ["INST01_D59_ENV_SENTINEL"] = "kept_for_acl"
            try:
                proc = clients_mod._default_acl_runner(
                    [sys.executable, "-c", "import os; print(os.environ.get('INST01_D59_ENV_SENTINEL', ''))"],
                    home_dir=home,
                )
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout.strip(), "kept_for_acl")
            finally:
                if orig_sentinel is None:
                    os.environ.pop("INST01_D59_ENV_SENTINEL", None)
                else:
                    os.environ["INST01_D59_ENV_SENTINEL"] = orig_sentinel

            # 2) 驗證四種失敗情境皆產生結構化 diagnostics 且不回報成功
            target_sample = root / "sample.json"
            target_sample.write_text("{}", encoding="utf-8")

            def runner_icacls_missing(args):
                if args[0] == "whoami":
                    return subprocess.CompletedProcess(args, 0, '"HOST\\AliceSecret","S-1-5-21-1000"\n', "")
                if args[0] == "icacls":
                    raise FileNotFoundError("icacls")
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({
                        "OwnerSid": "S-1-5-21-1000",
                        "Entries": [
                            {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read"},
                        ],
                    }),
                    "",
                )

            def runner_icacls_nonzero(args):
                if args[0] == "whoami":
                    return subprocess.CompletedProcess(args, 0, '"HOST\\AliceSecret","S-1-5-21-1000"\n', "")
                if args[0] == "icacls":
                    return subprocess.CompletedProcess(args, 5, "", "Access denied for AliceSecret")
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({
                        "OwnerSid": "S-1-5-21-1000",
                        "Entries": [
                            {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read"},
                        ],
                    }),
                    "",
                )

            def runner_verify_still_broad(args):
                if args[0] == "whoami":
                    return subprocess.CompletedProcess(args, 0, '"HOST\\AliceSecret","S-1-5-21-1000"\n', "")
                if args[0] == "icacls" or (isinstance(args, list) and "Set-Acl" in " ".join(args)):
                    return subprocess.CompletedProcess(args, 0, "ok\n", "")
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({
                        "OwnerSid": "S-1-5-21-1000",
                        "Entries": [
                            {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-5-32-545", "Type": "Allow", "Rights": "Read"},
                        ],
                    }),
                    "",
                )

            def runner_get_acl_fail(args):
                if args[0] == "whoami":
                    return subprocess.CompletedProcess(args, 0, '"HOST\\AliceSecret","S-1-5-21-1000"\n', "")
                return subprocess.CompletedProcess(args, 1, "", "Get-Acl failed")

            for fn, expected_tools in [
                (runner_get_acl_fail, ["whoami", "get_acl_query"]),
                (runner_icacls_missing, ["whoami", "get_acl_query", "icacls_grant", "restore_acl_sddl", "get_acl_restore_verify"]),
                (runner_icacls_nonzero, ["whoami", "get_acl_query", "icacls_grant", "restore_acl_sddl", "get_acl_restore_verify"]),
                (runner_verify_still_broad, ["whoami", "get_acl_query", "icacls_grant", "icacls_inheritance_copy", "get_acl_after_inheritance", "ps_remove_sid", "get_acl_verify", "restore_acl_sddl", "get_acl_restore_verify"]),
            ]:
                res = clients_mod._inspect_and_tighten_windows_acl(target_sample, acl_runner=fn)
                self.assertEqual(res["status"], "unverified")
                self.assertFalse(res["tightened"])
                self.assertEqual([d["tool"] for d in res["diagnostics"]], expected_tools)
                dump = json.dumps(res, ensure_ascii=False)
                self.assertNotIn("AliceSecret", dump)
                self.assertNotIn("S-1-5-21-1000", dump)

            # 3) 整合測試：已接線但 ACL 無法收緊 -> apply_clients 回報 tighten_failed 與 ok_with_warnings，
            #    且後續 probe_environment(auto) 回傳 ok_with_warnings（不陷入無限 repair 迴圈）
            (home / ".gemini").mkdir()
            gem_cfg = home / ".gemini" / "settings.json"
            gem_cfg.write_text(json.dumps({
                "mcpServers": {
                    "memory-mcp-proxy": {
                        "httpUrl": "http://127.0.0.1:49210/mcp",
                        "headers": {"Authorization": f"Bearer {tok}"},
                    }
                }
            }), encoding="utf-8")

            a_fail = apply_clients(
                home, agents, apply=True, selected_clients=["gemini"], port=49210,
                acl_runner=runner_verify_still_broad, windows_acl_mode=True,
             strict_permissions=True)
            self.assertTrue(a_fail["ok"])
            self.assertTrue(a_fail["ok_with_warnings"])
            self.assertEqual(a_fail["status"], "ok_with_warnings")
            self.assertEqual(a_fail["results"]["gemini_mcp"], "tighten_failed")
            self.assertIn(str(gem_cfg), a_fail["tighten_failed_paths"])
            self.assertTrue(a_fail["attention_needed"])

            # 模擬外部已建立基本架構與運作中服務，驗證 probe_environment 不再推薦 repair
            (agents / "scripts").mkdir(parents=True, exist_ok=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# manage\n", encoding="utf-8")
            (agents / "conf").mkdir(parents=True, exist_ok=True)
            (agents / "memory").mkdir(parents=True, exist_ok=True)
            (agents / "rules").mkdir(parents=True, exist_ok=True)
            (agents / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
            payload = root / "payload"
            payload.mkdir()
            import hashlib as _hl
            h = _hl.sha256((agents / "scripts" / "memory_mcp_proxy.py").read_bytes()).hexdigest()
            manifest = {"version": "1.3.0", "files": {"scripts/memory_mcp_proxy.py": {"sha256": h}}}

            from memory_installer.probe import probe_environment
            from memory_installer.plan import build_plan
            # 暫時替換 probe_clients 的 acl_runner 不可直接從 probe_environment 傳入，
            # 驗證 load_unfixable_acl_paths 已正確寫入並可供 probe_environment 判定
            unfixable = clients_mod.load_unfixable_acl_paths(agents)
            self.assertIn(str(gem_cfg), unfixable)

            # 模擬未手動修復但 unfixable 記錄存在之狀態（觸發 permission_too_open）
            if os.name != "nt":
                gem_cfg.chmod(0o644)
            else:
                subprocess.run(["icacls", str(gem_cfg), "/grant", "*S-1-1-0:R"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            env_after = probe_environment(
                home_dir=home,
                agents_home=agents,
                manifest=manifest,
                selected_clients=["gemini"],
                port=49210,
                health_checker=lambda _p: {"ok": True, "version": "1.3.0"},
            )
            self.assertEqual(env_after["recommended_mode"], "ok_with_warnings")
            plan_auto = build_plan(env_after, mode="auto", agents_home=agents, home_dir=home)
            self.assertEqual(plan_auto["effective_mode"], "ok_with_warnings")

            # 若使用者手動修復權限（POSIX chmod 0o600 / Windows 收緊 ACL），probe_environment 自動恢復推薦 ok
            if os.name != "nt":
                gem_cfg.chmod(0o600)
            else:
                clients_mod._inspect_and_tighten_windows_acl(gem_cfg, acl_runner=clients_mod._default_acl_runner)
            env_fixed = probe_environment(
                home_dir=home,
                agents_home=agents,
                manifest=manifest,
                selected_clients=["gemini"],
                port=49210,
                health_checker=lambda _p: {"ok": True, "version": "1.3.0"},
            )
            self.assertEqual(env_fixed["recommended_mode"], "ok")

    def test_d60_indeterminate_excluded_from_backup_and_pre_destructive_failure_no_exit_3(self) -> None:
        """D60：預覽判為 indeterminate（含不可讀／佔用）之客戶端不阻擋同批健康客戶端；第一筆破壞性寫入前失敗絕不回報 exit_code=3。"""
        from unittest import mock
        from memory_installer.apply import execute_apply
        from memory_installer.plan import build_plan
        from memory_installer.probe import probe_environment

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            tok = "b" * 64
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# manage\n", encoding="utf-8")
            (agents / "conf").mkdir(parents=True)
            (agents / "memory").mkdir(parents=True)
            (agents / "rules").mkdir(parents=True)
            (agents / "AGENTS.md").write_text("# agents\n", encoding="utf-8")

            import hashlib as _hl
            h = _hl.sha256((agents / "scripts" / "memory_mcp_proxy.py").read_bytes()).hexdigest()
            manifest = {"version": "1.3.0", "files": {"scripts/memory_mcp_proxy.py": {"sha256": h}}}

            # Codex config.toml 不可讀（indeterminate），Gemini 正常缺失（需修復）
            (home / ".codex").mkdir(parents=True)
            codex_cfg = home / ".codex" / "config.toml"
            codex_cfg.write_text("[mcp_servers.other]\ncommand = 'x'\n", encoding="utf-8")
            (home / ".gemini").mkdir(parents=True)
            gem_cfg = home / ".gemini" / "settings.json"
            gem_cfg.write_text('{"theme":"dark"}\n', encoding="utf-8")

            locker_proc = None
            if os.name != "nt":
                codex_cfg.chmod(0o000)
            else:
                locker_proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        "import ctypes, sys, time; h = ctypes.windll.kernel32.CreateFileW(sys.argv[1], 0xC0000000, 0, None, 3, 0x80, None); print(h, flush=True); time.sleep(30)",
                        str(codex_cfg),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                locker_proc.stdout.readline()
            try:
                env = probe_environment(
                    home_dir=home,
                    agents_home=agents,
                    manifest=manifest,
                    selected_clients=["codex", "gemini"],
                    port=49210,
                    health_checker=lambda _p: {"ok": True, "version": "1.3.0"},
                )
                self.assertEqual(env["recommended_mode"], "repair")
                plan = build_plan(env, mode="repair", agents_home=agents, home_dir=home, selected_clients=["codex", "gemini"], port=49210)
                res = execute_apply(plan, home_dir=home, agents_home=agents, payload_root=None, apply=True, selected_clients=["codex", "gemini"], port=49210)
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["exit_code"], 0)
                self.assertEqual(res["clients"]["results"]["codex_mcp"], "indeterminate")
                self.assertEqual(res["clients"]["results"]["gemini_mcp"], "wired")
            finally:
                if locker_proc is not None:
                    locker_proc.terminate()
                    locker_proc.wait(timeout=5)
                else:
                    codex_cfg.chmod(0o644)

            # 事前備份階段失敗（第一筆破壞性寫入前）-> 必回 exit_code=1，絕不回 exit_code=3
            (home / ".gemini" / "settings.json").write_text('{"theme":"dark"}\n', encoding="utf-8")
            env2 = probe_environment(
                home_dir=home,
                agents_home=agents,
                manifest=manifest,
                selected_clients=["gemini"],
                port=49210,
                health_checker=lambda _p: {"ok": True, "version": "1.3.0"},
            )
            plan2 = build_plan(env2, mode="repair", agents_home=agents, home_dir=home, selected_clients=["gemini"], port=49210)
            with mock.patch("memory_installer.apply.copy_file_atomic", side_effect=PermissionError("模擬鎖定")):
                fail_res = execute_apply(plan2, home_dir=home, agents_home=agents, payload_root=None, apply=True, selected_clients=["gemini"], port=49210)
            self.assertFalse(fail_res["ok"])
            self.assertEqual(fail_res["exit_code"], 1)
            self.assertTrue(fail_res.get("no_changes"))
            self.assertFalse(fail_res.get("rolled_back"))
            self.assertFalse(fail_res.get("rollback_incomplete"))
            self.assertIn("未做任何變更", fail_res["error"])

    def test_d63_tighten_removes_explicit_and_inherited_excess_sids_handles_deny_and_noop_private(self) -> None:
        """D63：收緊須以 /remove:g 清除顯式與繼承非允許主體；拒絕規則不誤判為已私有；已私有時不動。"""
        import memory_installer.clients as clients_mod
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "secret.json"
            target.write_text("{}\n", encoding="utf-8")

            cases = [
                # (name, entries, expected_removed_sids)
                ("inherited_broad", [
                    {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                    {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                    {"Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read"},
                ], ["*S-1-1-0"]),
                ("explicit_other_user", [
                    {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                    {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                    {"Sid": "S-1-5-21-9999", "Type": "Allow", "Rights": "Read"},
                ], ["*S-1-5-21-9999"]),
                ("both_inherited_and_explicit", [
                    {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                    {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                    {"Sid": "S-1-5-32-545", "Type": "Allow", "Rights": "Read"},
                    {"Sid": "S-1-5-19", "Type": "Allow", "Rights": "Read"},
                ], ["*S-1-5-32-545", "*S-1-5-19"]),
                ("deny_plus_excess_allow", [
                    {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                    {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                    {"Sid": "S-1-1-0", "Type": "Deny", "Rights": "Write"},
                    {"Sid": "S-1-5-21-8888", "Type": "Allow", "Rights": "Read"},
                ], ["*S-1-5-21-8888"]),
            ]

            import base64 as _b64, re as _re

            def _extract_ps_remove_sid(args):
                if "-EncodedCommand" in args:
                    raw = _b64.b64decode(args[args.index("-EncodedCommand") + 1]).decode("utf-16le")
                    if "RemoveAccessRuleSpecific" in raw:
                        m = _re.search(r"SecurityIdentifier\('([^']+)'\)", raw)
                        return m.group(1).upper() if m else None
                return None

            for cname, initial_entries, expected_removes in cases:
                state = {"inh_done": False, "removed": set(), "icacls_calls": [], "ps_removes": []}

                def runner(args, _entries=initial_entries, _st=state):
                    if args[0] == "whoami":
                        return subprocess.CompletedProcess(args, 0, '"主機\\使用者","S-1-5-21-1000"\n', "")
                    ps_sid = _extract_ps_remove_sid(args)
                    if ps_sid:
                        _st["ps_removes"].append(f"*{ps_sid}")
                        _st["removed"].add(ps_sid)
                        return subprocess.CompletedProcess(args, 0, "ok\n", "")
                    if args[0] == "icacls":
                        _st["icacls_calls"].append(list(args))
                        if "/inheritance:d" in args:
                            _st["inh_done"] = True
                        return subprocess.CompletedProcess(args, 0, "ok\n", "")
                    if not _st["inh_done"]:
                        return subprocess.CompletedProcess(args, 0, json.dumps({
                            "OwnerSid": "S-1-5-21-1000",
                            "Entries": _entries,
                        }), "")
                    remaining = [
                        e for e in _entries
                        if not (e.get("Type") != "Deny" and e["Sid"].upper() in _st["removed"])
                    ]
                    return subprocess.CompletedProcess(args, 0, json.dumps({
                        "OwnerSid": "S-1-5-21-1000",
                        "Entries": remaining,
                    }), "")

                res = clients_mod._inspect_and_tighten_windows_acl(target, acl_runner=runner)
                self.assertEqual(res["status"], "tightened", f"{cname}: {res}")
                self.assertTrue(res["tightened"])
                all_args = [a for call in state["icacls_calls"] for a in call]
                self.assertIn("/inheritance:d", all_args)
                self.assertIn("/grant:r", all_args)
                self.assertNotIn("/remove:g", all_args)
                for rem in expected_removes:
                    self.assertIn(rem, state["ps_removes"], cname)
                if cname == "deny_plus_excess_allow":
                    self.assertNotIn("*S-1-1-0", state["ps_removes"])

            # (e) 已私有：不得呼叫 icacls
            icacls_called = {"flag": False}

            def private_runner(args):
                if args[0] == "whoami":
                    return subprocess.CompletedProcess(args, 0, '"HOST\\u","S-1-5-21-1000"\n', "")
                if args[0] == "icacls":
                    icacls_called["flag"] = True
                    return subprocess.CompletedProcess(args, 0, "ok\n", "")
                return subprocess.CompletedProcess(args, 0, json.dumps({
                    "OwnerSid": "S-1-5-21-1000",
                    "Entries": [
                        {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                        {"Sid": "S-1-5-32-544", "Type": "Allow", "Rights": "FullControl"},
                        {"Sid": "S-1-5-21-1000", "Type": "Allow", "Rights": "FullControl"},
                    ],
                }), "")

            priv_res = clients_mod._inspect_and_tighten_windows_acl(target, acl_runner=private_runner)
            self.assertEqual(priv_res["status"], "already_private")
            self.assertFalse(priv_res["tightened"])
            self.assertFalse(icacls_called["flag"])

    def test_d64_domain_sid_rid_subcategories_counts_and_self_group_check(self) -> None:
        """D64：S-1-5-21-* 依最後一段相對識別碼細分為六類、輸出各類數量並標記本人所屬群組，且不輸出帳號或完整 SID。"""
        import memory_installer.clients as clients_mod
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            tok = "64" * 32
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (home / ".gemini").mkdir(parents=True)
            gs = home / ".gemini" / "settings.json"
            gs.write_text(json.dumps({
                "mcpServers": {
                    "memory-mcp-proxy": {
                        "httpUrl": "http://127.0.0.1:49210/mcp",
                        "headers": {"Authorization": f"Bearer {tok}"},
                    }
                }
            }), encoding="utf-8")

            def runner(args):
                if args[:2] == ["whoami", "/user"]:
                    return subprocess.CompletedProcess(args, 0, '"HOST\\SecretOwner","S-1-5-21-100-200-300-1001"\n', "")
                if args[:2] == ["whoami", "/groups"]:
                    return subprocess.CompletedProcess(
                        args, 0,
                        '"HOST\\None","Well-known group","S-1-5-21-100-200-300-513","Mandatory"\n'
                        '"BUILTIN\\Users","Alias","S-1-5-32-545","Mandatory"\n',
                        "",
                    )
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({
                        "OwnerSid": "S-1-5-21-100-200-300-1001",
                        "Entries": [
                            {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-5-21-100-200-300-1001", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-5-21-100-200-300-500", "Type": "Allow", "Rights": "Read"},
                            {"Sid": "S-1-5-21-100-200-300-501", "Type": "Allow", "Rights": "Read"},
                            {"Sid": "S-1-5-21-100-200-300-512", "Type": "Allow", "Rights": "Read"},
                            {"Sid": "S-1-5-21-100-200-300-513", "Type": "Allow", "Rights": "Read"},
                            {"Sid": "S-1-5-21-100-200-300-1005", "Type": "Allow", "Rights": "Read"},
                            {"Sid": "S-1-5-21-100-200-300-1006", "Type": "Allow", "Rights": "Read"},
                            {"Sid": "S-1-5-21-100-200-300-555", "Type": "Allow", "Rights": "Read"},
                        ],
                    }),
                    "",
                )

            p = clients_mod.probe_clients(
                home, agents, selected_clients=["gemini"], port=49210,
                acl_runner=runner, windows_acl_mode=True,
            )
            self.assertTrue(p["needs_repair"])
            issue = p["permission_issues"][0]
            self.assertEqual(
                issue["excess_categories"],
                [
                    "builtin_admin_account",
                    "guest_account",
                    "domain_admin_group",
                    "default_user_group",
                    "regular_user_account",
                    "unclassified_domain_sid",
                ],
            )
            self.assertEqual(
                issue["excess_category_counts"],
                {
                    "builtin_admin_account": 1,
                    "guest_account": 1,
                    "domain_admin_group": 1,
                    "default_user_group": 1,
                    "regular_user_account": 2,
                    "unclassified_domain_sid": 1,
                },
            )
            self.assertEqual(issue["current_user_group_categories"], ["default_user_group"])
            dumped = json.dumps(p, ensure_ascii=False)
            self.assertNotIn("SecretOwner", dumped)
            self.assertNotIn("S-1-5-21-", dumped)

    def test_d65_stateful_acl_simulator_two_inheritance_modes_and_five_scenarios(self) -> None:
        """D65：有狀態存取控制模擬器涵蓋五情境（a–e）與兩種移除繼承語意（刪除／轉為明確）及不存在主體容錯。"""
        import memory_installer.clients as clients_mod
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "token_cfg.json"
            target.write_text("{}\n", encoding="utf-8")

            owner_sid = "S-1-5-21-100-200-300-1001"
            base_allowed = [
                {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl", "Source": "inherited"},
                {"Sid": "S-1-5-32-544", "Type": "Allow", "Rights": "FullControl", "Source": "inherited"},
                {"Sid": owner_sid, "Type": "Allow", "Rights": "FullControl", "Source": "explicit"},
            ]
            scenarios = {
                "a_inherited": base_allowed + [
                    {"Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read", "Source": "inherited"},
                    {"Sid": "S-1-5-21-100-200-300-1005", "Type": "Allow", "Rights": "Read", "Source": "inherited"},
                ],
                "b_explicit": [dict(e, Source="explicit") for e in base_allowed] + [
                    {"Sid": "S-1-5-19", "Type": "Allow", "Rights": "Read", "Source": "explicit"},
                ],
                "c_both": base_allowed + [
                    {"Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read", "Source": "inherited"},
                    {"Sid": "S-1-5-19", "Type": "Allow", "Rights": "Read", "Source": "explicit"},
                    {"Sid": "S-1-5-21-100-200-300-1005", "Type": "Allow", "Rights": "Read", "Source": "inherited"},
                ],
                "d_deny_and_allow": base_allowed + [
                    {"Sid": "S-1-5-7", "Type": "Deny", "Rights": "Read", "Source": "explicit"},
                    {"Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read", "Source": "explicit"},
                ],
                "e_private": [dict(e, Source="explicit") for e in base_allowed],
            }

            for inh_mode in ("delete_inherited", "convert_to_explicit"):
                for sname, init_aces in scenarios.items():
                    aces = [dict(a) for a in init_aces]
                    icacls_called = {"count": 0}

                    def sim_runner(args, _aces=aces, _mode=inh_mode, _cnt=icacls_called):
                        import base64 as _b64, re as _re
                        if args[:2] == ["whoami", "/user"]:
                            return subprocess.CompletedProcess(args, 0, f'"HOST\\User","{owner_sid}"\n', "")
                        if "-EncodedCommand" in args:
                            raw = _b64.b64decode(args[args.index("-EncodedCommand") + 1]).decode("utf-16le")
                            if "RemoveAccessRuleSpecific" in raw:
                                m = _re.search(r"SecurityIdentifier\('([^']+)'\)", raw)
                                target_sid = m.group(1).upper() if m else ""
                                matched = [a for a in _aces if a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == target_sid]
                                if not matched:
                                    return subprocess.CompletedProcess(args, 4, "", "principal not found")
                                _aces[:] = [a for a in _aces if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == target_sid)]
                                return subprocess.CompletedProcess(args, 0, "processed\n", "")
                        if args[0] == "icacls":
                            _cnt["count"] += 1
                            if ("/inheritance:r" in args or "/inheritance:d" in args) and len(args) == 3:
                                if "/inheritance:r" in args and _mode == "delete_inherited":
                                    _aces[:] = [a for a in _aces if a["Source"] != "inherited"]
                                else:
                                    for a in _aces:
                                        a["Source"] = "explicit"
                                return subprocess.CompletedProcess(args, 0, "processed\n", "")
                            if "/remove:g" in args:
                                idx = args.index("/remove:g")
                                target_sid = args[idx + 1].lstrip("*").upper()
                                matched = [a for a in _aces if a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == target_sid]
                                if not matched:
                                    return subprocess.CompletedProcess(args, 1, "", "principal not found")
                                _aces[:] = [a for a in _aces if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == target_sid)]
                                return subprocess.CompletedProcess(args, 0, "processed\n", "")
                            if "/grant:r" in args:
                                for tok in args[args.index("/grant:r") + 1:]:
                                    sid_part, rights = tok.lstrip("*").split(":", 1)
                                    sid_u = sid_part.upper()
                                    _aces[:] = [a for a in _aces if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == sid_u)]
                                    _aces.append({"Sid": sid_u, "Type": "Allow", "Rights": rights, "Source": "explicit"})
                                return subprocess.CompletedProcess(args, 0, "processed\n", "")
                            return subprocess.CompletedProcess(args, 2, "", "unexpected icacls")
                        # Get-Acl query
                        return subprocess.CompletedProcess(
                            args, 0,
                            json.dumps({
                                "OwnerSid": owner_sid,
                                "Entries": [{"Sid": a["Sid"], "Type": a["Type"], "Rights": a["Rights"]} for a in _aces],
                            }),
                            "",
                        )

                    res = clients_mod._inspect_and_tighten_windows_acl(target, acl_runner=sim_runner)
                    if sname == "e_private":
                        self.assertEqual(res["status"], "already_private", f"{inh_mode}/{sname}: {res}")
                        self.assertFalse(res["tightened"])
                        self.assertEqual(icacls_called["count"], 0)
                    else:
                        self.assertEqual(res["status"], "tightened", f"{inh_mode}/{sname}: {res}")
                        self.assertTrue(res["tightened"])
                        allow_sids = {a["Sid"].upper() for a in aces if a["Type"] == "Allow"}
                        self.assertEqual(allow_sids, {"S-1-5-18", "S-1-5-32-544", owner_sid.upper()})

            # 若 /remove:g 遇到在兩次查詢之間已消失之主體（回傳非零），重新查詢確認不存在後應視為成功不中止
            race_aces = [
                {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl", "Source": "explicit"},
                {"Sid": "S-1-5-32-544", "Type": "Allow", "Rights": "FullControl", "Source": "explicit"},
                {"Sid": owner_sid, "Type": "Allow", "Rights": "FullControl", "Source": "explicit"},
                {"Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read", "Source": "explicit"},
            ]
            race_state = {"first_remove_called": False}

            def race_runner(args):
                import base64 as _b64
                if args[:2] == ["whoami", "/user"]:
                    return subprocess.CompletedProcess(args, 0, f'"HOST\\User","{owner_sid}"\n', "")
                if "-EncodedCommand" in args:
                    raw = _b64.b64decode(args[args.index("-EncodedCommand") + 1]).decode("utf-16le")
                    if "RemoveAccessRuleSpecific" in raw:
                        race_aces[:] = [a for a in race_aces if a["Sid"] != "S-1-1-0"]
                        race_state["first_remove_called"] = True
                        return subprocess.CompletedProcess(args, 4, "", "not found")
                if args[0] == "icacls":
                    if "/inheritance:d" in args:
                        return subprocess.CompletedProcess(args, 0, "ok\n", "")
                    if "/grant:r" in args:
                        return subprocess.CompletedProcess(args, 0, "ok\n", "")
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({"OwnerSid": owner_sid, "Entries": race_aces}),
                    "",
                )

            race_res = clients_mod._inspect_and_tighten_windows_acl(target, acl_runner=race_runner)
            self.assertTrue(race_state["first_remove_called"])
            self.assertEqual(race_res["status"], "tightened", race_res)
            self.assertTrue(any(d.get("status") == "absent_ignored" for d in race_res["diagnostics"]))

    def test_d67_stateful_acl_with_access_check_failsafe_restore_and_escalation(self) -> None:
        """D67：模擬器驗證每步存取權不遺失、/inheritance:d 不會誤觸刪除語意、每步失敗皆立即還原且還原失敗升為結束碼 3。"""
        import base64 as _b64, re as _re
        import memory_installer.clients as clients_mod
        from memory_installer.apply import execute_apply
        from memory_installer.plan import build_plan
        from memory_installer.probe import probe_environment

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "cfg.json"
            target.write_text('{"ok": true}\n', encoding="utf-8")
            owner_sid = "S-1-5-21-100-200-300-1001"

            def can_owner_read(aces_list) -> bool:
                if not aces_list:
                    return False
                has_deny = any(a["Type"] == "Deny" and a["Sid"].upper() == owner_sid.upper() for a in aces_list)
                if has_deny:
                    return False
                return any(a["Type"] == "Allow" and a["Sid"].upper() == owner_sid.upper() for a in aces_list)

            # 1) 只有繼承規則（完全無顯式規則）在安全順序下全程保持目前使用者可讀，且絕不呼叫 /inheritance:r
            inherited_only = [
                {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl", "Source": "inherited"},
                {"Sid": "S-1-5-32-544", "Type": "Allow", "Rights": "FullControl", "Source": "inherited"},
                {"Sid": owner_sid, "Type": "Allow", "Rights": "FullControl", "Source": "inherited"},
                {"Sid": "S-1-5-21-100-200-300-1005", "Type": "Allow", "Rights": "Read", "Source": "inherited"},
            ]
            aces = [dict(a) for a in inherited_only]
            orig_snapshot = json.dumps(aces)
            icacls_cmds = []

            def safe_sim(args, _aces=aces, _snap=orig_snapshot, _cmds=icacls_cmds):
                if args[:2] == ["whoami", "/user"]:
                    return subprocess.CompletedProcess(args, 0, f'"HOST\\User","{owner_sid}"\n', "")
                cmd_str = " ".join(str(a) for a in args)
                if "Set-Acl" in cmd_str:
                    _aces[:] = json.loads(_snap)
                    return subprocess.CompletedProcess(args, 0, "restored\n", "")
                if ".Sddl" in cmd_str:
                    return subprocess.CompletedProcess(args, 0, "O:OWNER_SDDL", "")
                if "-EncodedCommand" in args:
                    raw = _b64.b64decode(args[args.index("-EncodedCommand") + 1]).decode("utf-16le")
                    if "RemoveAccessRuleSpecific" in raw:
                        m = _re.search(r"SecurityIdentifier\('([^']+)'\)", raw)
                        tsid = m.group(1).upper() if m else ""
                        _aces[:] = [a for a in _aces if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == tsid)]
                        return subprocess.CompletedProcess(args, 0, "ok\n", "")
                if args[0] == "icacls":
                    _cmds.append(list(args))
                    if "/inheritance:r" in args:
                        # 模擬刪除語意：若產品誤用 /inheritance:r 會清空繼承規則
                        _aces[:] = [a for a in _aces if a["Source"] != "inherited"]
                    elif "/inheritance:d" in args:
                        for a in _aces:
                            a["Source"] = "explicit"
                    elif "/remove:g" in args:
                        tsid = args[args.index("/remove:g") + 1].lstrip("*").upper()
                        _aces[:] = [a for a in _aces if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == tsid)]
                    elif "/grant:r" in args:
                        for tok in args[args.index("/grant:r") + 1:]:
                            sp, rt = tok.lstrip("*").split(":", 1)
                            su = sp.upper()
                            _aces[:] = [a for a in _aces if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == su)]
                            _aces.append({"Sid": su, "Type": "Allow", "Rights": rt, "Source": "explicit"})
                    # 關鍵不變量：任何步驟後擁有者絕不失去存取權
                    if not can_owner_read(_aces):
                        raise AssertionError(f"擁有者在中間狀態失去存取權: {args} -> {_aces}")
                    return subprocess.CompletedProcess(args, 0, "ok\n", "")
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({"OwnerSid": owner_sid, "Entries": [{"Sid": a["Sid"], "Type": a["Type"], "Rights": a["Rights"]} for a in _aces]}),
                    "",
                )

            res_ok = clients_mod._inspect_and_tighten_windows_acl(
                target, acl_runner=safe_sim, read_checker=lambda _p: can_owner_read(aces)
            )
            self.assertEqual(res_ok["status"], "tightened", res_ok)
            self.assertTrue(res_ok["tightened"])
            self.assertFalse(any("/inheritance:r" in c for c in icacls_cmds))
            self.assertTrue(any("/inheritance:d" in c for c in icacls_cmds))

            # 2) 每一步注入失敗 -> 必須立即還原為原始 ACL 且維持可讀，回報 unverified + acl_restored=True
            for fail_point in ("grant", "inh_copy", "mid_empty", "mid_bad_json", "remove", "verify_fail", "read_check_fail"):
                f_aces = [dict(a) for a in inherited_only]
                f_snap = json.dumps(f_aces)
                state = {"mid_queries": 0}

                def fail_sim(args, _fp=fail_point, _fa=f_aces, _fs=f_snap, _st=state):
                    if args[:2] == ["whoami", "/user"]:
                        return subprocess.CompletedProcess(args, 0, f'"HOST\\User","{owner_sid}"\n', "")
                    cmd_str = " ".join(str(a) for a in args)
                    if "Set-Acl" in cmd_str:
                        _fa[:] = json.loads(_fs)
                        return subprocess.CompletedProcess(args, 0, "restored\n", "")
                    if ".Sddl" in cmd_str:
                        return subprocess.CompletedProcess(args, 0, "O:ORIG_SDDL", "")
                    if "-EncodedCommand" in args:
                        raw = _b64.b64decode(args[args.index("-EncodedCommand") + 1]).decode("utf-16le")
                        if "RemoveAccessRuleSpecific" in raw:
                            if _fp == "remove":
                                return subprocess.CompletedProcess(args, 5, "", "remove failed")
                            m = _re.search(r"SecurityIdentifier\('([^']+)'\)", raw)
                            tsid = m.group(1).upper() if m else ""
                            _fa[:] = [a for a in _fa if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == tsid)]
                            return subprocess.CompletedProcess(args, 0, "ok\n", "")
                    if args[0] == "icacls":
                        if "/grant:r" in args and _fp == "grant":
                            return subprocess.CompletedProcess(args, 5, "", "grant failed")
                        if "/inheritance:d" in args and _fp == "inh_copy":
                            return subprocess.CompletedProcess(args, 5, "", "inh failed")
                        if "/remove:g" in args and _fp == "remove":
                            return subprocess.CompletedProcess(args, 5, "", "remove failed")
                        if "/inheritance:d" in args:
                            for a in _fa:
                                a["Source"] = "explicit"
                        elif "/grant:r" in args:
                            for tok in args[args.index("/grant:r") + 1:]:
                                sp, rt = tok.lstrip("*").split(":", 1)
                                su = sp.upper()
                                _fa[:] = [a for a in _fa if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == su)]
                                _fa.append({"Sid": su, "Type": "Allow", "Rights": rt, "Source": "explicit"})
                        elif "/remove:g" in args:
                            tsid = args[args.index("/remove:g") + 1].lstrip("*").upper()
                            _fa[:] = [a for a in _fa if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == tsid)]
                        return subprocess.CompletedProcess(args, 0, "ok\n", "")
                    # Get-Acl
                    _st["mid_queries"] += 1
                    if _st["mid_queries"] == 2:
                        if _fp == "mid_empty":
                            return subprocess.CompletedProcess(args, 0, json.dumps({"OwnerSid": owner_sid, "Entries": []}), "")
                        if _fp == "mid_bad_json":
                            return subprocess.CompletedProcess(args, 0, "{not-json", "")
                    if _st["mid_queries"] == 3 and _fp == "verify_fail":
                        return subprocess.CompletedProcess(args, 1, "", "verify query failed")
                    return subprocess.CompletedProcess(
                        args, 0,
                        json.dumps({"OwnerSid": owner_sid, "Entries": [{"Sid": a["Sid"], "Type": a["Type"], "Rights": a["Rights"]} for a in _fa]}),
                        "",
                    )

                r_fail = clients_mod._inspect_and_tighten_windows_acl(
                    target,
                    acl_runner=fail_sim,
                    read_checker=lambda _p, _fp=fail_point, _fa=f_aces: (False if _fp == "read_check_fail" else can_owner_read(_fa)),
                )
                self.assertEqual(r_fail["status"], "unverified", f"{fail_point}: {r_fail}")
                self.assertFalse(r_fail["tightened"])
                self.assertTrue(r_fail.get("acl_restored"), f"{fail_point}: {r_fail}")
                self.assertFalse(r_fail.get("acl_restore_failed"), f"{fail_point}: {r_fail}")
                self.assertEqual(f_aces, inherited_only, f"{fail_point} 應還原至原始 ACL")
                self.assertTrue(can_owner_read(f_aces))

            # 3) 還原本身失敗時升級為最高嚴重度（acl_unknown + exit_code=3）
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            tok = "67" * 32
            (agents / "security" / "mcp_proxy.token").write_text(tok + "\n", encoding="utf-8")
            (home / ".gemini").mkdir(parents=True)
            gs = home / ".gemini" / "settings.json"
            gs.write_text(json.dumps({
                "mcpServers": {
                    "memory-mcp-proxy": {
                        "httpUrl": "http://127.0.0.1:49210/mcp",
                        "headers": {"Authorization": f"Bearer {tok}"},
                    }
                }
            }), encoding="utf-8")

            def restore_broken_runner(args):
                if args[:2] == ["whoami", "/user"]:
                    return subprocess.CompletedProcess(args, 0, f'"HOST\\User","{owner_sid}"\n', "")
                cmd_str = " ".join(str(a) for a in args)
                if "Set-Acl" in cmd_str:
                    return subprocess.CompletedProcess(args, 1, "", "Set-Acl failed")
                if ".Sddl" in cmd_str:
                    return subprocess.CompletedProcess(args, 0, "O:ORIG_SDDL", "")
                if args[0] == "icacls":
                    if "/inheritance:d" in args:
                        return subprocess.CompletedProcess(args, 5, "", "inh failed")
                    return subprocess.CompletedProcess(args, 0, "ok\n", "")
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps({
                        "OwnerSid": owner_sid,
                        "Entries": [
                            {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": owner_sid, "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read"},
                        ],
                    }),
                    "",
                )

            esc_res = apply_clients(
                home, agents, apply=True, selected_clients=["gemini"], port=49210,
                acl_runner=restore_broken_runner, windows_acl_mode=True,
             strict_permissions=True)
            self.assertFalse(esc_res["ok"])
            self.assertEqual(esc_res["exit_code"], 3)
            self.assertTrue(esc_res["acl_unknown"])
            self.assertIn("存取控制處於未知狀態，需人工處理", esc_res["error"])

    def test_d69_unmapped_sid_name_resolution_failure_and_discriminator(self) -> None:
        """D69：含無法解析名稱識別碼（1332）時，以 SecurityIdentifier 物件移除皆成功，且證明確實區分舊 icacls 做法。"""
        import base64 as _b64, re as _re
        import memory_installer.clients as clients_mod

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "unmapped.json"
            target.write_text('{"secret": true}\n', encoding="utf-8")
            owner_sid = "S-1-5-21-100-200-300-1001"
            unmapped_sid = "S-1-5-21-999-888-777-1234"
            unmapped_set = {unmapped_sid.upper()}

            def can_read(aces_list) -> bool:
                return any(a["Type"] == "Allow" and a["Sid"].upper() == owner_sid.upper() for a in aces_list)

            base_allowed = [
                {"Sid": "S-1-5-18", "Type": "Allow", "Rights": "FullControl", "Source": "inherited", "Mapped": True},
                {"Sid": "S-1-5-32-544", "Type": "Allow", "Rights": "FullControl", "Source": "inherited", "Mapped": True},
                {"Sid": owner_sid, "Type": "Allow", "Rights": "FullControl", "Source": "inherited", "Mapped": True},
            ]
            cases = {
                "f_inherited_unmapped": base_allowed + [
                    {"Sid": unmapped_sid, "Type": "Allow", "Rights": "Read", "Source": "inherited", "Mapped": False},
                ],
                "a_inherited_plus_broad": base_allowed + [
                    {"Sid": unmapped_sid, "Type": "Allow", "Rights": "Read", "Source": "inherited", "Mapped": False},
                    {"Sid": "S-1-1-0", "Type": "Allow", "Rights": "Read", "Source": "explicit", "Mapped": True},
                ],
                "c_both_unmapped": base_allowed + [
                    {"Sid": unmapped_sid, "Type": "Allow", "Rights": "Read", "Source": "inherited", "Mapped": False},
                    {"Sid": "S-1-5-19", "Type": "Allow", "Rights": "Read", "Source": "explicit", "Mapped": True},
                ],
                "b_explicit_unmapped": [dict(e, Source="explicit") for e in base_allowed] + [
                    {"Sid": unmapped_sid, "Type": "Allow", "Rights": "Read", "Source": "explicit", "Mapped": False},
                ],
            }

            def make_sim(aces, snap, *, fail_ps_remove=False, ps_missing=False):
                def sim(args):
                    if args[:2] == ["whoami", "/user"]:
                        return subprocess.CompletedProcess(args, 0, f'"HOST\\User","{owner_sid}"\n', "")
                    cmd_str = " ".join(str(a) for a in args)
                    if "Set-Acl" in cmd_str and "-EncodedCommand" not in args:
                        aces[:] = json.loads(snap)
                        return subprocess.CompletedProcess(args, 0, "restored\n", "")
                    if ".Sddl" in cmd_str:
                        return subprocess.CompletedProcess(args, 0, "O:ORIG_SDDL", "")
                    if "-EncodedCommand" in args:
                        raw = _b64.b64decode(args[args.index("-EncodedCommand") + 1]).decode("utf-16le")
                        if "RemoveAccessRuleSpecific" in raw:
                            if ps_missing:
                                raise FileNotFoundError("powershell")
                            if fail_ps_remove:
                                return subprocess.CompletedProcess(args, 5, "", "set-acl error")
                            m = _re.search(r"SecurityIdentifier\('([^']+)'\)", raw)
                            tsid = m.group(1).upper() if m else ""
                            aces[:] = [a for a in aces if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == tsid)]
                            if not can_read(aces):
                                raise AssertionError("擁有者失去讀取權")
                            return subprocess.CompletedProcess(args, 0, "ok\n", "")
                    if args[0] == "icacls":
                        if "/remove:g" in args:
                            tsid = args[args.index("/remove:g") + 1].lstrip("*").upper()
                            if tsid in unmapped_set:
                                return subprocess.CompletedProcess(args, 1332, "", "No mapping between account names and security IDs")
                            aces[:] = [a for a in aces if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == tsid)]
                            return subprocess.CompletedProcess(args, 0, "ok\n", "")
                        if "/inheritance:d" in args:
                            for a in aces:
                                a["Source"] = "explicit"
                            return subprocess.CompletedProcess(args, 0, "ok\n", "")
                        if "/grant:r" in args:
                            for tok in args[args.index("/grant:r") + 1:]:
                                sp, rt = tok.lstrip("*").split(":", 1)
                                su = sp.upper()
                                aces[:] = [a for a in aces if not (a["Source"] == "explicit" and a["Type"] == "Allow" and a["Sid"].upper() == su)]
                                aces.append({"Sid": su, "Type": "Allow", "Rights": rt, "Source": "explicit", "Mapped": True})
                            return subprocess.CompletedProcess(args, 0, "ok\n", "")
                    return subprocess.CompletedProcess(
                        args, 0,
                        json.dumps({"OwnerSid": owner_sid, "Entries": [{"Sid": a["Sid"], "Mapped": a["Mapped"], "Type": a["Type"], "Rights": a["Rights"]} for a in aces]}),
                        "",
                    )
                return sim

            # 1) 診斷類別必須標為 unmapped_sid 且不含完整 SID
            sample_out = json.dumps({
                "OwnerSid": owner_sid,
                "Entries": [{"Sid": e["Sid"], "Mapped": e["Mapped"], "Type": e["Type"], "Rights": e["Rights"]} for e in cases["f_inherited_unmapped"]],
            })
            det = clients_mod._classify_windows_acl_sids_detailed(sample_out, current_user_sid=owner_sid)
            self.assertEqual(det["excess_categories"], ["unmapped_sid"])
            self.assertEqual(det["excess_category_counts"], {"unmapped_sid": 1})
            self.assertNotIn("S-1-5-21-", json.dumps(det))

            # 2) 產品採 D68 實作於 f/a/c/b 四種含 unmapped SID 情境全部收緊成功
            for cname, init_aces in cases.items():
                aces = [dict(a) for a in init_aces]
                sim = make_sim(aces, json.dumps(aces))
                res = clients_mod._inspect_and_tighten_windows_acl(target, acl_runner=sim, read_checker=lambda _p, _a=aces: can_read(_a))
                self.assertEqual(res["status"], "tightened", f"{cname}: {res}")
                self.assertTrue(res["tightened"])
                self.assertEqual({a["Sid"].upper() for a in aces if a["Type"] == "Allow"}, {"S-1-5-18", "S-1-5-32-544", owner_sid.upper()})

            # 3) 鑑別力證明：模擬舊式 icacls /remove:g 呼叫同一模擬器必定回傳 1332 失敗（不會假通過）
            legacy_aces = [dict(a) for a in cases["f_inherited_unmapped"]]
            legacy_sim = make_sim(legacy_aces, json.dumps(legacy_aces))
            r_1332 = legacy_sim(["icacls", str(target), "/remove:g", f"*{unmapped_sid}"])
            self.assertEqual(r_1332.returncode, 1332)

            # 4) PowerShell 移除不可用（FileNotFoundError）與其他錯誤（5）皆觸發失敗保險立即還原且保持可讀
            for kwargs in ({"ps_missing": True}, {"fail_ps_remove": True}):
                f_aces = [dict(a) for a in cases["f_inherited_unmapped"]]
                f_sim = make_sim(f_aces, json.dumps(f_aces), **kwargs)
                r_fail = clients_mod._inspect_and_tighten_windows_acl(target, acl_runner=f_sim, read_checker=lambda _p, _a=f_aces: can_read(_a))
                self.assertEqual(r_fail["status"], "unverified", kwargs)
                self.assertTrue(r_fail.get("acl_restored"), kwargs)
                self.assertEqual(f_aces, cases["f_inherited_unmapped"])
                self.assertTrue(can_read(f_aces))


if __name__ == "__main__":
    unittest.main()
