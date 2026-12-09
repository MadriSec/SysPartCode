import sys
import json
import argparse
from collections import defaultdict

def write_compact_callgraph(output_filepath, input_stream):
    data = json.load(input_stream)
    if not isinstance(data, dict):
        raise ValueError("call graph must be an object")
    functions = data.get("functions")
    groups = data.get("callee_groups")
    edges = data.get("call_graph")
    if not isinstance(functions, list) or not isinstance(groups, dict) or not isinstance(edges, list):
        raise ValueError("call graph needs functions, callee_groups, and call_graph")

    function_ids = set()
    for function in functions:
        if not isinstance(function, dict) or any(
            not isinstance(function.get(field), str) for field in ("id", "name", "module", "addr")
        ):
            raise ValueError("invalid function")
        if function["id"] in function_ids:
            raise ValueError(f"duplicate function ID: {function['id']}")
        function_ids.add(function["id"])

    for group_id, targets in groups.items():
        if not isinstance(group_id, str) or not isinstance(targets, list) or any(
            target not in function_ids for target in targets
        ):
            raise ValueError(f"invalid callee group: {group_id}")

    for edge in edges:
        if not isinstance(edge, dict) or edge.get("caller_id") not in function_ids:
            raise ValueError("invalid call graph caller")
        if edge.get("edge_type") not in ("DIRECT", "INDIRECT", "INDIRECT_RESOLVED"):
            raise ValueError("invalid call graph edge type")
        if not isinstance(edge.get("callsite"), str):
            raise ValueError("invalid call graph callsite")
        if edge.get("callee_type") == "group":
            if edge.get("callee_ref") not in groups:
                raise ValueError(f"undefined group: {edge.get('callee_ref')}")
        elif edge.get("callee_type") == "individual":
            if edge.get("callee_id") not in function_ids:
                raise ValueError(f"undefined callee: {edge.get('callee_id')}")
        else:
            raise ValueError("invalid callee type")

    with open(output_filepath, "w") as output:
        json.dump(data, output)
        output.write("\n")

def stream_callgraph_to_json_per_callsite(output_filepath, input_stream, min_group_occurrences=2):
    """
    Memory-efficient streaming parser that reads a callgraph and writes JSON.
    Groups callees per caller function and specific callsite.
    """
    func_to_id = {}
    func_info = {}   # full info for each function: name, module, addr
    func_counter = 1

    # key = (caller_fn, callsite)
    caller_to_callees = defaultdict(list)

    # --- Step 1: read edges and assign function IDs ---
    for line in input_stream:
        parts = line.strip().split()
        if len(parts) < 8:
            if line.strip():
                print(f"Skipping malformed line: {line.strip()}", file=sys.stderr)
            continue

        edge_type = parts[0]
        caller_module = parts[1]
        callsite = parts[2]
        caller_fn = parts[3]
        callee_addr = parts[4]
        callee_fn = parts[5]
        callee_module = parts[6]
        caller_addr = parts[7]

        # assign function IDs and store info
        for fn, mod, addr in [(caller_fn, caller_module, caller_addr), (callee_fn, callee_module, callee_addr)]:
            if fn not in func_to_id:
                fid = f"func_{func_counter}"
                func_to_id[fn] = fid
                func_info[fid] = {"id": fid, "name": fn, "module": mod, "addr": addr}
                func_counter += 1

        # append edge info keyed by (caller_fn, callsite)
        caller_to_callees[(caller_fn, callsite)].append({
            "callee_fn": callee_fn,
            "edge_type": edge_type
        })

    # --- Step 2: detect common callee groups per callsite ---
    callee_set_counts = defaultdict(int)
    for edges in caller_to_callees.values():
        callees_tuple = tuple(sorted(e["callee_fn"] for e in edges))
        callee_set_counts[callees_tuple] += 1

    callee_group_definitions = {}
    callee_groups = {}
    next_group_id = 1
    for callees_tuple, count in callee_set_counts.items():
        if count >= min_group_occurrences and len(callees_tuple) > 1:
            group_name = f"group_{next_group_id}"
            callee_group_definitions[callees_tuple] = group_name
            callee_groups[group_name] = [func_to_id[f] for f in callees_tuple]
            next_group_id += 1

    # --- Step 3: write JSON incrementally ---
    with open(output_filepath, 'w') as f:
        f.write('{\n')

        # Functions
        f.write('  "functions": [\n')
        funcs = sorted(func_info.values(), key=lambda x: x["id"])
        for i, info in enumerate(funcs):
            f.write(f'    {json.dumps(info)}')
            f.write(',\n' if i < len(funcs)-1 else '\n')
        f.write('  ],\n')

        # Callee groups
        f.write('  "callee_groups": {\n')
        for i, (group_name, callee_ids) in enumerate(callee_groups.items()):
            f.write(f'    "{group_name}": {json.dumps(callee_ids)}')
            f.write(',\n' if i < len(callee_groups)-1 else '\n')
        f.write('  },\n')

        # Call graph edges
        f.write('  "call_graph": [\n')
        total_edges = 0
        for edges in caller_to_callees.values():
            callees_tuple = tuple(sorted(e["callee_fn"] for e in edges))
            if callees_tuple in callee_group_definitions:
                total_edges += 1  # group counts as 1
            else:
                total_edges += len(edges)  # individual edges count separately
        
        written = 0
        for (caller_fn, callsite), edges in caller_to_callees.items():
            caller_id = func_to_id[caller_fn]
            callees_tuple = tuple(sorted(e["callee_fn"] for e in edges))

            # Check if this callsite's callee set is a group
            if callees_tuple in callee_group_definitions:
                edge_obj = {
                    "caller_id": caller_id,
                    "callee_type": "group",
                    "callee_ref": callee_group_definitions[callees_tuple],
                    "edge_type": edges[0]["edge_type"],  # assume same type
                    "callsite": callsite
                }
                f.write(f'    {json.dumps(edge_obj)}')
                written += 1
                f.write(',\n' if written < total_edges else '\n')
            else:
                for edge in edges:
                    edge_obj = {
                        "caller_id": caller_id,
                        "callee_type": "individual",
                        "callee_id": func_to_id[edge["callee_fn"]],
                        "edge_type": edge["edge_type"],
                        "callsite": callsite
                    }
                    f.write(f'    {json.dumps(edge_obj)}')
                    written += 1
                    f.write(',\n' if written < total_edges else '\n')

        f.write('  ]\n')
        f.write('}\n')

    print(f"Call graph saved to {output_filepath}", file=sys.stderr)


# --- Main ---
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--json-input", action="store_true", help="validate already compact JSON")
    parser.add_argument("input", help="input file or - for stdin")
    parser.add_argument("output", help="output JSON file")
    args = parser.parse_args()

    def convert(source):
        if args.json_input:
            try:
                write_compact_callgraph(args.output, source)
            except (ValueError, TypeError, json.JSONDecodeError) as error:
                parser.error(str(error))
        else:
            stream_callgraph_to_json_per_callsite(args.output, source)

    if args.input == "-":
        convert(sys.stdin)
    else:
        with open(args.input, "r") as source:
            convert(source)

