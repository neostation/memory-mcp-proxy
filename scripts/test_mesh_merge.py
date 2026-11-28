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

    @unittest.expectedFailure  # BUG-01：相鄰但不重疊的修改被誤判為衝突。
    def test_adjacent_independent_edits(self):
        result = three_way_merge_text('a\nb\n', 'A\nb\n', 'a\nB\n')
        self.assertFalse(result.has_conflict)
        self.assertEqual(result.merged_text, 'A\nB\n')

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
