import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PARSER = Path(__file__).resolve().parents[2] / "analysis/app/src/scripts/parse_callgraph_to_json.py"


class CallgraphParserTest(unittest.TestCase):
    def run_parser(self, source, *options):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "callgraph.json"
            result = subprocess.run(
                [sys.executable, str(PARSER), *options, "-", str(output)],
                input=source,
                text=True,
                capture_output=True,
            )
            return result, json.loads(output.read_text()) if output.exists() else None

    def test_compact_json_preserves_group_references(self):
        graph = {
            "functions": [
                {"id": "func_1", "name": "caller", "module": "module-(executable)", "addr": "1000"},
                {"id": "func_2", "name": "target", "module": "module-(executable)", "addr": "1100"},
            ],
            "callee_groups": {"group_1": ["func_2", "func_2"]},
            "call_graph": [
                {"caller_id": "func_1", "callee_type": "group", "callee_ref": "group_1", "edge_type": "INDIRECT", "callsite": "100a"}
            ],
        }
        result, parsed = self.run_parser(json.dumps(graph), "--json-input")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(parsed, graph)

    def test_compact_json_rejects_undefined_group(self):
        graph = {
            "functions": [{"id": "func_1", "name": "caller", "module": "module-(executable)", "addr": "1000"}],
            "callee_groups": {},
            "call_graph": [
                {"caller_id": "func_1", "callee_type": "group", "callee_ref": "missing", "edge_type": "INDIRECT", "callsite": "100a"}
            ],
        }
        result, parsed = self.run_parser(json.dumps(graph), "--json-input")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("undefined group", result.stderr)
        self.assertIsNone(parsed)

    def test_legacy_text_still_converts(self):
        result, parsed = self.run_parser(
            "DIRECT module-(executable) 100a caller 1100 target module-(executable) 1000\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(parsed["call_graph"][0]["edge_type"], "DIRECT")


if __name__ == "__main__":
    unittest.main()
