import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
COMPARATOR = REPO / "analysis/app/src/scripts/compare_fcg.py"


class CompareFcgTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.legacy = Path(self.directory.name) / "legacy.fcg"
        self.compact = Path(self.directory.name) / "compact.json"
        graph = {
            "functions": [
                {"id": "caller", "module": "modA", "name": "caller", "addr": "100"},
                {"id": "first", "module": "modB", "name": "same", "addr": "200"},
                {"id": "second", "module": "modC", "name": "same", "addr": "300"},
                {"id": "direct", "module": "modD", "name": "other", "addr": "400"},
            ],
            "callee_groups": {"shared": ["first", "first", "second"]},
            "call_graph": [
                {"caller_id": "caller", "callee_type": "group", "callee_ref": "shared", "edge_type": "INDIRECT", "callsite": "120"},
                {"caller_id": "caller", "callee_type": "group", "callee_ref": "shared", "edge_type": "INDIRECT", "callsite": "110"},
                {"caller_id": "caller", "callee_type": "individual", "callee_id": "direct", "edge_type": "DIRECT", "callsite": "130"},
            ],
        }
        self.compact.write_text(json.dumps(graph))
        self.lines = [
            "INDIRECT modA 110 caller 300 same modC 100\n",
            "INDIRECT modA 110 caller 200 same modB 100\n",
            "INDIRECT modA 110 caller 200 same modB 100\n",
            "DIRECT modA 130 caller 400 other modD 100\n",
            "INDIRECT modA 120 caller 200 same modB 100\n",
            "INDIRECT modA 120 caller 300 same modC 100\n",
            "INDIRECT modA 120 caller 200 same modB 100\n",
        ]

    def compare(self):
        return subprocess.run(
            [sys.executable, str(COMPARATOR), str(self.legacy), str(self.compact)],
            text=True, capture_output=True,
        )

    def test_equal_edges_in_different_site_order(self):
        self.legacy.write_text("".join(self.lines))
        result = self.compare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("7 edges", result.stdout)

    def test_duplicate_target_is_required(self):
        self.legacy.write_text("".join(self.lines[1:]))
        result = self.compare()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("mismatch", result.stderr)

    def test_malformed_legacy_row_is_rejected(self):
        self.legacy.write_text("".join(self.lines) + "not an edge\n")
        result = self.compare()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("line 8", result.stderr)


if __name__ == "__main__":
    unittest.main()
