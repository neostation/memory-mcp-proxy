"""git-guard 提交守門測試：全部在暫存 repo 與暫存 HOME 內執行，不碰真實 ~/.agents。"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "hooks" / "git-guard" / "pre_commit.sh"
# POSIX 用 /bin/sh；Windows 用 PATH 上的 sh（Git for Windows／scoop 提供，與 git 執行掛鉤所用相同）
SH = "/bin/sh" if os.path.exists("/bin/sh") else shutil.which("sh")


@unittest.skipUnless(SH, "pre-commit 掛鉤以 POSIX sh 執行；本機找不到 sh")
class GuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        (self.home / ".agents" / "security").mkdir(parents=True)
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        self.env = {**os.environ, "HOME": str(self.home), "GIT_CONFIG_GLOBAL": os.devnull}
        self.g("init", "-q")
        self.g("config", "user.email", "t@example.invalid")
        self.g("config", "user.name", "t")

    def tearDown(self):
        self.tmp.cleanup()

    def g(self, *a):
        return subprocess.run(["git", *a], cwd=self.repo, env=self.env, capture_output=True, text=True)

    def stage(self, name, content):
        p = self.repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        self.g("add", "-f", name)

    def run_hook(self):
        return subprocess.run([SH, str(HOOK)], cwd=self.repo, env=self.env, capture_output=True, text=True)

    def test_clean_commit_passes(self):
        self.stage("a.py", "print('hi')\n")
        self.assertEqual(self.run_hook().returncode, 0)

    def test_dangerous_names_blocked(self):
        for n in [".env", "x/.env.prod", "a.pem", "logs/a.txt", "data.db", "cfg.token", "notes.bak", "secrets/k.txt"]:
            with self.subTest(n=n):
                self.g("reset", "-q")
                self.stage(n, "x\n")
                self.assertEqual(self.run_hook().returncode, 1, n)

    def test_env_example_and_source_named_token_allowed(self):
        self.stage(".env.example", "KEY=\n")
        self.stage("test_token_flow.py", "x=1\n")
        self.assertEqual(self.run_hook().returncode, 0)

    def test_content_rules_block_and_never_echo_value(self):
        val = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        self.stage("c.py", f"t = '{val}'\n")
        r = self.run_hook()
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(val, r.stdout + r.stderr)

    def test_private_key_block_blocked(self):
        body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" * 2
        self.stage("k.txt.py", "-----BEGIN PRIVATE " + "KEY-----\n" + body + "\n")
        self.assertEqual(self.run_hook().returncode, 1)

    def test_fake_values_and_allow_mark_pass(self):
        self.stage("f.py", "a = 'Bearer super_secret_dummy_token_value_0123456789abc'\n"
                           "b = 'AKIA" + "ABCDEFGHIJKLMNOP' # guard:allow\n")
        self.assertEqual(self.run_hook().returncode, 0)

    def test_local_token_value_blocked_without_echo(self):
        val = "local-token-" + "q8w7e6r5t4y3u2i1"
        (self.home / ".agents" / "security" / "mcp_proxy.token").write_text(val + "\n")
        self.stage("n.py", f"x = '{val}'\n")
        r = self.run_hook()
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(val, r.stdout + r.stderr)

    def test_non_utf8_token_file_does_not_crash_guard(self):
        """真實事故：本機有非 UTF-8 的 token 檔時，守門不得崩潰而擋下所有提交；仍須能比對其他 token 並擋下真正的洩漏。"""
        sec = self.home / ".agents" / "security"
        (sec / "legacy.token").write_bytes(b"\xff\xfe\x80" + b"\xc3" * 40)
        self.stage("a.py", "print('hi')\n")
        r = self.run_hook()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        val = "local-token-" + "z9x8c7v6b5n4m3a2"
        (sec / "mcp_proxy.token").write_text(val + "\n")
        self.stage("n.py", f"x = '{val}'\n")
        self.assertEqual(self.run_hook().returncode, 1)

    def test_chains_repo_local_hook_and_fails_closed(self):
        local = self.repo / ".git" / "hooks" / "pre-commit"
        local.write_text("#!/bin/sh\nexit 7\n")
        local.chmod(0o755)
        self.stage("a.py", "x=1\n")
        self.assertEqual(self.run_hook().returncode, 7)
        # 無任何直譯器：PATH 之外也要遮蔽 uv 自管直譯器的位置（Windows 的 LOCALAPPDATA／APPDATA 下真實存在）
        env = {**self.env, "PATH": "/nonexistent", "LOCALAPPDATA": "/nonexistent", "APPDATA": "/nonexistent"}
        r = subprocess.run([SH, str(HOOK)], cwd=self.repo, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)

    def test_broken_python3_uses_uv_allows_clean_and_blocks_leak(self):
        """python3 為壞掉的捷徑但 uv 可用時，仍應透過 uv 放行乾淨提交並擋下洩漏。"""
        fake_bin = self.home / "fake_bin"
        fake_bin.mkdir()
        bad_py = fake_bin / "python3"
        bad_py.write_text("#!/bin/sh\nexit 127\n")
        bad_py.chmod(0o755)
        fake_uv = fake_bin / "uv"
        import sys
        fake_uv.write_text(f"#!/bin/sh\n# 模擬 uv run --no-project --offline python <script>\nshift 4\nexec \"{sys.executable}\" \"$@\"\n")
        fake_uv.chmod(0o755)
        env = {**self.env, "PATH": f"{fake_bin}:/usr/bin:/bin"}

        self.stage("clean.py", "print('ok')\n")
        r_clean = subprocess.run([SH, str(HOOK)], cwd=self.repo, env=env, capture_output=True, text=True)
        self.assertEqual(r_clean.returncode, 0, r_clean.stdout + r_clean.stderr)

        self.stage(".env", "SECRET=123\n")
        r_leak = subprocess.run([SH, str(HOOK)], cwd=self.repo, env=env, capture_output=True, text=True)
        self.assertEqual(r_leak.returncode, 1, r_leak.stdout + r_leak.stderr)

    def test_broken_uv_falls_back_to_working_python(self):
        """uv 存在但無法執行直譯器（例如其管理的 Python 損壞）時，必須退回可用的 python，仍須放行乾淨提交並擋下洩漏。"""
        import sys
        fake_bin = self.home / "fake_bin2"
        fake_bin.mkdir()
        bad_uv = fake_bin / "uv"
        bad_uv.write_text("#!/bin/sh\necho 'Failed to inspect Python interpreter' >&2\nexit 2\n")
        bad_uv.chmod(0o755)
        good_py = fake_bin / "python3"
        good_py.write_text(f"#!/bin/sh\nexec \"{sys.executable}\" \"$@\"\n")
        good_py.chmod(0o755)
        env = {**self.env, "PATH": f"{fake_bin}:/usr/bin:/bin"}
        self.stage("clean.py", "print('ok')\n")
        r = subprocess.run([SH, str(HOOK)], cwd=self.repo, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.stage(".env", "SECRET=123\n")
        r = subprocess.run([SH, str(HOOK)], cwd=self.repo, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_broken_uv_and_python3_uses_uv_managed_python_dir(self):
        """真實 Windows 情境：uv 與 python3 都壞，但 uv 自行安裝的直譯器在 LOCALAPPDATA/uv/python/*/ 底下可用，守門必須找得到它。"""
        import sys
        fake_bin = self.home / "fake_bin4"
        fake_bin.mkdir()
        for n, body in (("uv", "#!/bin/sh\nexit 2\n"), ("python3", "#!/bin/sh\nexit 127\n")):
            (fake_bin / n).write_text(body)
            (fake_bin / n).chmod(0o755)
        la = self.home / "LocalAppData" / "uv" / "python" / "cpython-3.13-x"
        la.mkdir(parents=True)
        py = la / "python.exe"
        py.write_text(f"#!/bin/sh\nexec \"{sys.executable}\" \"$@\"\n")
        py.chmod(0o755)
        env = {**self.env, "PATH": f"{fake_bin}:/usr/bin:/bin", "LOCALAPPDATA": str(self.home / "LocalAppData")}
        self.stage("clean.py", "print('ok')\n")
        r = subprocess.run([SH, str(HOOK)], cwd=self.repo, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.stage(".env", "SECRET=123\n")
        r = subprocess.run([SH, str(HOOK)], cwd=self.repo, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_broken_uv_and_no_python_fails_closed(self):
        """uv 壞掉且沒有任何可用直譯器時，必須失敗關閉（拒絕提交），不得放行。"""
        fake_bin = self.home / "fake_bin3"
        fake_bin.mkdir()
        bad_uv = fake_bin / "uv"
        bad_uv.write_text("#!/bin/sh\nexit 2\n")
        bad_uv.chmod(0o755)
        env = {**self.env, "PATH": str(fake_bin), "LOCALAPPDATA": "/nonexistent", "APPDATA": "/nonexistent"}
        self.stage("clean.py", "print('ok')\n")
        r = subprocess.run([SH, str(HOOK)], cwd=self.repo, env=env, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)

    def test_missing_uv_and_broken_python_fails_closed(self):
        """uv 不存在且 python3 為壞掉的捷徑時，應失敗關閉並說明原因。"""
        fake_bin = self.home / "broken_only"
        fake_bin.mkdir()
        bad_py = fake_bin / "python3"
        bad_py.write_text("#!/bin/sh\nexit 127\n")
        bad_py.chmod(0o755)
        env = {**self.env, "PATH": str(fake_bin), "LOCALAPPDATA": "/nonexistent", "APPDATA": "/nonexistent"}

        self.stage("a.py", "x = 1\n")
        r = subprocess.run([SH, str(HOOK)], cwd=self.repo, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("找不到可用的 uv 或 python", r.stderr)


if __name__ == "__main__":
    unittest.main()
