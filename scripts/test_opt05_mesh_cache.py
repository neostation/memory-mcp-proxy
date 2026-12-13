#!/usr/bin/env python3
"""OPT-05 驗收測試：mesh 清單雜湊快取與 journal 行數快取。"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.daemon import MeshDaemon


class TestOpt05MeshCache(unittest.TestCase):
    def _make_daemon(self, root: Path) -> MeshDaemon:
        sec_dir = root / "security"
        mem_dir = root / "memory"
        skills_dir = root / "skills"
        sec_dir.mkdir(parents=True, exist_ok=True)
        mem_dir.mkdir(parents=True, exist_ok=True)
        skills_dir.mkdir(parents=True, exist_ok=True)
        return MeshDaemon(
            cluster_token="test_opt05_cluster_token",
            security_root=sec_dir,
            memory_root=mem_dir,
            skills_root=skills_dir,
            agents_root=root,
            local_fingerprint="OPT05TEST",
        )

    @mock.patch("mesh.daemon._CACHE_RACY_WINDOW_NS", 0)  # 驗證快取命中本身；racy 時間窗另有專測（LINUX-01）
    def test_manifest_cache_skips_read_bytes_when_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            agents_md = root / "AGENTS.md"
            skill_md = root / "skills" / "demo" / "SKILL.md"
            skill_md.parent.mkdir(parents=True, exist_ok=True)
            agents_md.write_text("# Policy v1\n", encoding="utf-8")
            skill_md.write_text("# Demo Skill\n", encoding="utf-8")

            daemon = self._make_daemon(root)
            first = daemon._get_local_portable_manifest(include_skills=True)
            self.assertIn("AGENTS.md", first)
            self.assertIn("skills/demo/SKILL.md", first)

            orig_read_bytes = Path.read_bytes
            read_targets: list[Path] = []

            def counting_read_bytes(path_self: Path) -> bytes:
                read_targets.append(path_self)
                return orig_read_bytes(path_self)

            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=counting_read_bytes):
                second = daemon._get_local_portable_manifest(include_skills=True)

            self.assertEqual(first, second)
            self.assertNotIn(agents_md, read_targets)
            self.assertNotIn(skill_md, read_targets)

            # 修改 AGENTS.md 後應只重讀 AGENTS.md，且 vector clock 遞增
            agents_md.write_text("# Policy v2 updated\n", encoding="utf-8")
            read_targets.clear()
            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=counting_read_bytes):
                third = daemon._get_local_portable_manifest(include_skills=True)

            self.assertIn(agents_md, read_targets)
            self.assertNotIn(skill_md, read_targets)
            self.assertGreater(
                third["AGENTS.md"]["vc"]["OPT05TEST"],
                first["AGENTS.md"]["vc"]["OPT05TEST"],
            )

    def test_manifest_same_mtime_and_size_does_not_regress_vector_clock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            agents_md = root / "AGENTS.md"
            agents_md.write_text("alpha\n", encoding="utf-8")
            st = agents_md.stat()

            daemon = self._make_daemon(root)
            m1 = daemon._get_local_portable_manifest(include_skills=False)
            vc1 = m1["AGENTS.md"]["vc"]["OPT05TEST"]

            # 極端情況：內容變更但大小與 mtime 完全不變
            agents_md.write_text("bravo\n", encoding="utf-8")
            os.utime(agents_md, ns=(st.st_atime_ns, st.st_mtime_ns))

            m2 = daemon._get_local_portable_manifest(include_skills=False)
            vc2 = m2["AGENTS.md"]["vc"]["OPT05TEST"]
            self.assertGreaterEqual(vc2, vc1)

    def test_journal_checkpoints_cache_and_incremental_append(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            daemon = self._make_daemon(root)
            j_dir = root / "memory" / "journals"
            j_dir.mkdir(parents=True, exist_ok=True)
            j_file = j_dir / "OPT05TEST.jsonl"
            j_file.write_text('{"id":1}\n{"id":2}\n{"id":3}\n', encoding="utf-8")

            # 首次讀取
            self.assertEqual(daemon._get_local_journal_checkpoints()[j_file.name], 3)

            # 未變動時不應再開啟檔案讀取
            real_open = open
            opened_paths: list[str] = []

            def spy_open(file, *args, **kwargs):
                if str(file) == str(j_file):
                    opened_paths.append(str(file))
                return real_open(file, *args, **kwargs)

            with mock.patch("builtins.open", side_effect=spy_open):
                self.assertEqual(daemon._get_local_journal_checkpoints()[j_file.name], 3)
            self.assertEqual(opened_paths, [])

            # 僅追加兩行時應正確增量計數為 5
            with real_open(j_file, "a", encoding="utf-8") as f:
                f.write('{"id":4}\n{"id":5}\n')
            self.assertEqual(daemon._get_local_journal_checkpoints()[j_file.name], 5)

            # 檔案被截短重寫時應退回重算為 1
            j_file.write_text('{"id":99}\n', encoding="utf-8")
            self.assertEqual(daemon._get_local_journal_checkpoints()[j_file.name], 1)


if __name__ == "__main__":
    unittest.main()
