#!/bin/bash
set -euo pipefail
python3 fcgJson/test_parser.py
python3 fcgJson/test_compare_fcg.py
python3 fcgJson/test_fcg_json.py
echo "Test passed: compact mode 23 matches text edges and parser preserves groups."
