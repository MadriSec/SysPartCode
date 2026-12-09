#!/usr/bin/env python3
"""Compare Syspart's text and compact JSON FCGs without expanding shared groups."""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


EDGE_TYPES = {"DIRECT", "INDIRECT", "INDIRECT_RESOLVED"}


def load_expected(path):
    with path.open(encoding="utf-8") as source:
        graph = json.load(source)

    functions = {}
    for function in graph["functions"]:
        function_id = function["id"]
        if function_id in functions:
            raise ValueError(f"duplicate function ID: {function_id}")
        functions[function_id] = (
            function["module"], function["name"], function["addr"]
        )

    groups = {
        group_id: Counter(
            (functions[target][2], functions[target][1], functions[target][0])
            for target in targets
        )
        for group_id, targets in graph["callee_groups"].items()
    }
    expected = defaultdict(list)
    edge_count = 0
    for edge in graph["call_graph"]:
        edge_type = edge["edge_type"]
        if edge_type not in EDGE_TYPES:
            raise ValueError(f"invalid edge type: {edge_type}")
        caller_module, caller_name, caller_addr = functions[edge["caller_id"]]
        key = (edge_type, caller_module, edge["callsite"], caller_name, caller_addr)
        if edge["callee_type"] == "group":
            targets = groups[edge["callee_ref"]]
            if targets:
                expected[key].append((True, targets))
                edge_count += sum(targets.values())
        elif edge["callee_type"] == "individual":
            callee_module, callee_name, callee_addr = functions[edge["callee_id"]]
            expected[key].append((False, (callee_addr, callee_name, callee_module)))
            edge_count += 1
        else:
            raise ValueError(f"invalid callee type: {edge['callee_type']}")
    return expected, edge_count


def compare(legacy_path, expected, expected_edges):
    current_key = None
    current_targets = Counter()
    rows = sites = 0

    def finish_site():
        nonlocal sites
        if current_key is None:
            return
        sites += 1
        wanted = Counter()
        for is_group, targets in expected.pop(current_key, ()):
            if is_group:
                wanted.update(targets)
            else:
                wanted[targets] += 1
        if wanted != current_targets:
            missing = wanted - current_targets
            extra = current_targets - wanted
            raise ValueError(
                f"mismatch at {current_key}: missing {sum(missing.values())} edges "
                f"(example: {next(iter(missing), None)}), extra {sum(extra.values())} "
                f"(example: {next(iter(extra), None)})"
            )

    with legacy_path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            parts = line.split()
            if len(parts) != 8 or parts[0] not in EDGE_TYPES:
                raise ValueError(f"invalid legacy FCG row at line {line_number}")
            key = (parts[0], parts[1], parts[2], parts[3], parts[7])
            if key != current_key:
                finish_site()
                current_key = key
                current_targets = Counter()
            current_targets[(parts[4], parts[5], parts[6])] += 1
            rows += 1
    finish_site()

    if expected:
        raise ValueError(f"{len(expected)} JSON call sites have no legacy edges; first: {next(iter(expected))}")
    if rows != expected_edges:
        raise ValueError(f"edge count differs: legacy={rows}, JSON={expected_edges}")
    return rows, sites


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("legacy", type=Path, help="existing -a 23 text FCG")
    parser.add_argument("compact", type=Path, help="existing -a 23 --fcg-json output")
    args = parser.parse_args()
    try:
        expected, expected_edges = load_expected(args.compact)
        rows, sites = compare(args.legacy, expected, expected_edges)
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(1, f"FCG comparison failed: {error}\n")
    print(
        f"MATCH: {rows} edges across {sites} call sites; "
        f"legacy={args.legacy.stat().st_size} bytes, "
        f"compact={args.compact.stat().st_size} bytes"
    )


if __name__ == "__main__":
    main()
