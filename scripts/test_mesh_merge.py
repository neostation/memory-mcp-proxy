import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from mesh.three_way_merge import three_way_merge_text


class MergeTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        env = patch.dict(os.environ, {'HOME': self.home.name})
        env.start()
        self.addCleanup(env.stop)

    def test_adjacent_independent_edits(self):
        # BUG-01 回歸：相鄰但不重疊的修改必須自動合併
        result = three_way_merge_text('a\nb\n', 'A\nb\n', 'a\nB\n')
        self.assertFalse(result.has_conflict)
        self.assertEqual(result.merged_text, 'A\nB\n')
        self.assertEqual(result.strategy, 'auto_merged')

    def test_adjacent_edits_remote_first_and_chained(self):
        # BUG-01 回歸：遠端在前、本地在後，以及多段交錯相鄰修改
        result = three_way_merge_text('a\nb\n', 'a\nB\n', 'A\nb\n')
        self.assertFalse(result.has_conflict)
        self.assertEqual(result.merged_text, 'A\nB\n')
        result = three_way_merge_text('a\nb\nc\nd\n', 'A\nb\nC\nd\n', 'a\nB\nc\nD\n')
        self.assertFalse(result.has_conflict)
        self.assertEqual(result.merged_text, 'A\nB\nC\nD\n')

    def test_adjacent_multiline_replacements(self):
        # 相鄰的多行替換與刪除也要能合併
        result = three_way_merge_text('a\nb\nc\nd\n', 'X\nY\nZ\nc\nd\n', 'a\nb\nd\n')
        self.assertFalse(result.has_conflict)
        self.assertEqual(result.merged_text, 'X\nY\nZ\nd\n')

    def test_insertion_at_edit_boundary_still_conflicts(self):
        # 保守行為不變：在對方修改區塊的邊界插入新行，仍視為衝突，不可靜默決定順序
        result = three_way_merge_text('a\nb\n', 'A\nb\n', 'a\nNEW\nb\n')
        self.assertTrue(result.has_conflict)
        result = three_way_merge_text('a\n', 'a\nL\n', 'a\nR\n')
        self.assertTrue(result.has_conflict)

    def test_same_line_different_edits_still_conflict(self):
        result = three_way_merge_text('a\nb\n', 'A\nb\n', 'Z\nb\n')
        self.assertTrue(result.has_conflict)
        self.assertEqual(
            result.merged_text, '<<<<<<< LOCAL\nA\n=======\nZ\n>>>>>>> PEER\nb\n'
        )

    def test_identical_and_fast_forward(self):
        self.assertEqual(three_way_merge_text(None, '', '').strategy, 'identical')
        self.assertEqual(three_way_merge_text('a', 'a', 'b').strategy, 'ff_remote')
        self.assertEqual(three_way_merge_text('a', 'b', 'a').strategy, 'ff_local')

    def test_no_ancestor_and_overlapping_edits_conflict(self):
        for base, left, right in [(None, 'a', 'b'), ('a\n', 'b\n', 'c\n')]:
            with self.subTest(base=base):
                result = three_way_merge_text(base, left, right)
                self.assertTrue(result.has_conflict)
                self.assertIn('<<<<<<< LOCAL\n', result.merged_text)
                self.assertIn('>>>>>>> PEER\n', result.merged_text)

    def test_invalid_input_rejected(self):
        with self.assertRaises((TypeError, AttributeError)):
            three_way_merge_text('base', None, 'different')


if __name__ == "__main__":
    unittest.main()
