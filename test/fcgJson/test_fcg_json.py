import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path


TEST_DIR = Path(__file__).resolve().parent
REPO = TEST_DIR.parents[1]
SYSPART = REPO / "analysis/app/syspart"
PARSER = REPO / "analysis/app/src/scripts/parse_callgraph_to_json.py"


def text_edges(output):
    return Counter(
        tuple(parts)
        for line in output.splitlines()
        if (parts := line.split()) and parts[0] in {"DIRECT", "INDIRECT", "INDIRECT_RESOLVED"}
    )


def json_edges(graph):
    functions = {item["id"]: item for item in graph["functions"]}
    result = Counter()
    for edge in graph["call_graph"]:
        caller = functions[edge["caller_id"]]
        targets = (
            graph["callee_groups"][edge["callee_ref"]]
            if edge["callee_type"] == "group"
            else [edge["callee_id"]]
        )
        for target in targets:
            callee = functions[target]
            result[(
                edge["edge_type"], caller["module"], edge["callsite"], caller["name"],
                callee["addr"], callee["name"], callee["module"], caller["addr"],
            )] += 1
    return result


def run_syspart(binary, roots, *extra):
    result = subprocess.run(
        [str(SYSPART), "-p", str(binary), "-s", str(roots), "-a", "23", *extra],
        text=True,
        capture_output=True,
        check=True,
    )
    return result.stdout


def main():
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        binary = directory / "fixture"
        roots = directory / "roots.txt"
        roots.write_text("main\n")
        subprocess.run(
            ["gcc", "-O0", "-g", "-fno-pie", "-no-pie", "-Wl,--emit-relocs", str(TEST_DIR / "fixture.c"),
             str(TEST_DIR / "fixture_extra.c"), "-o", str(binary)],
            check=True,
        )

        for analysis_options in ((), ("-i",), ("-l",)):
            old = run_syspart(binary, roots, *analysis_options)
            new = run_syspart(binary, roots, *analysis_options, "--fcg-json")
            graph = json.loads(new)
            assert text_edges(old) == json_edges(graph), "compact and text edges differ"
            same_name = [item for item in graph["functions"] if item["name"] == "target_a"]
            assert len({item["addr"] for item in same_name}) == 2, "same-named functions were merged"
            if not analysis_options:
                group_refs = Counter(
                    edge["callee_ref"] for edge in graph["call_graph"]
                    if edge["callee_type"] == "group"
                )
                assert any(count >= 2 for count in group_refs.values()), "shared indirect targets were expanded"

            parsed = directory / "parsed.json"
            subprocess.run(
                [sys.executable, str(PARSER), "--json-input", "-", str(parsed)],
                input=new,
                text=True,
                capture_output=True,
                check=True,
            )
            assert json.loads(parsed.read_text()) == graph, "parser changed compact edges"


if __name__ == "__main__":
    main()
