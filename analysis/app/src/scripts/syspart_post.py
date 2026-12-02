#!/usr/bin/env python3
"""Unified post-processing CLI for compact SysPart callgraph JSON files.

Replaces legacy pure-graph CLI modes (-a 3, 5, 9, 10, 14, 15, 16, 18) as well
as parse_callgraph_to_json.py + getsyscalls.py, operating directly on the
compact global_at-hub JSON emitted by `syspart callgraph` without expanding
|unresolved_icalls| x |AT| edges in memory.
"""

import argparse
from collections import defaultdict, deque
import json
import sys


class CallGraph:
    def __init__(self, data):
        if data.get("schema_version") != 1:
            raise ValueError(f"Unsupported schema_version: {data.get('schema_version')}")

        self.data = data
        self.binary = data.get("binary", "")
        self.indirect_mode = data.get("indirect_mode", "refine")
        self.nss = data.get("nss", True)
        self.roots = list(data.get("roots", []))
        self.funcs = data.get("functions", [])
        self.global_at = list(data.get("global_at", []))
        self.global_at_set = set(self.global_at)
        self.raw_edges = data.get("edges", [])

        n = len(self.funcs)
        self.direct_adj = [[] for _ in range(n)]        # u -> [(callsite, v)]
        self.resolved_adj = [[] for _ in range(n)]      # u -> [(callsite, v)]
        self.unresolved_sites = [[] for _ in range(n)]  # u -> [callsite]
        self.direct_parents = [[] for _ in range(n)]    # v -> [(u, callsite)]
        self.has_indirect = [False] * n

        # Per-callsite target grouping for AICT
        self.resolved_callsite_counts = defaultdict(int)  # (u, callsite) -> target count
        self.unresolved_callsites = set()                 # (u, callsite)

        for e in self.raw_edges:
            u = e["caller"]
            cs = e["callsite"]
            etype = e["type"]
            if etype == "DIRECT":
                v = e["callee"]
                self.direct_adj[u].append((cs, v))
                self.direct_parents[v].append((u, cs))
            elif etype == "INDIRECT_RESOLVED":
                v = e["callee"]
                self.resolved_adj[u].append((cs, v))
                self.has_indirect[u] = True
                self.resolved_callsite_counts[(u, cs)] += 1
            elif etype == "INDIRECT":
                self.has_indirect[u] = True
                if e.get("target") == "global_at":
                    self.unresolved_sites[u].append(cs)
                    self.unresolved_callsites.add((u, cs))
                else:
                    v = e["callee"]
                    self.resolved_adj[u].append((cs, v))
                    self.resolved_callsite_counts[(u, cs)] += 1

    def resolve_func(self, spec):
        """Resolve function by 0xaddr, module:name, name@0xaddr, or name."""
        if spec.startswith(("0x", "0X")):
            target = spec.lower()
            for f in self.funcs:
                if f["addr"].lower() == target:
                    return f["id"]
            return None

        if "@" in spec and not spec.startswith("@"):
            name_part, addr_part = spec.rsplit("@", 1)
            addr_norm = addr_part.lower()
            if not addr_norm.startswith("0x"):
                addr_norm = "0x" + addr_norm
            for f in self.funcs:
                if f["name"] == name_part and f["addr"].lower() == addr_norm:
                    return f["id"]

        if ":" in spec:
            mod_part, name_part = spec.split(":", 1)
            if mod_part and name_part and not name_part.startswith(":"):
                for f in self.funcs:
                    if (f["module"] == mod_part or f["module"] == f"module-{mod_part}") and f["name"] == name_part:
                        return f["id"]

        # Prefer module-(executable) on plain name match
        for f in self.funcs:
            if f["module"] == "module-(executable)" and f["name"] == spec:
                return f["id"]
        for f in self.funcs:
            if f["name"] == spec:
                return f["id"]
        return None

    def resolve_module(self, query):
        mods = sorted({f["module"] for f in self.funcs})
        exact = [
            m for m in mods
            if m == query or (m.startswith("module-") and m[len("module-"):] == query)
        ]
        if len(exact) == 1:
            return exact[0]
        if len(exact) > 1:
            raise ValueError("Ambiguous module '{}'; matches: {}".format(query, ", ".join(exact)))

        sub = [m for m in mods if query in m]
        if len(sub) == 1:
            return sub[0]
        if len(sub) > 1:
            raise ValueError("Ambiguous module '{}'; matches: {}".format(query, ", ".join(sub)))
        raise ValueError("Module '{}' not found. Available: {}".format(query, ", ".join(mods)))

    def bfs_reachable(self, start_ids, direct_only=False):
        """Return (visited_set, parent_map, visit_order) using a virtual AT hub for O(|V|+|E_compact|) BFS.

        parent_map[node] = (prev_node, edge_type) or (None, None) for start nodes.
        """
        visited = set()
        parent = {}
        order = []
        queue = deque()
        for s in start_ids:
            if s not in visited:
                visited.add(s)
                parent[s] = (None, None)
                queue.append(s)

        hub_expanded = False
        while queue:
            u = queue.popleft()
            order.append(u)
            for _, v in self.direct_adj[u]:
                if v not in visited:
                    visited.add(v)
                    parent[v] = (u, "DIRECT")
                    queue.append(v)

            if direct_only:
                continue

            for _, v in self.resolved_adj[u]:
                if v not in visited:
                    visited.add(v)
                    parent[v] = (u, "INDIRECT_RESOLVED")
                    queue.append(v)

            if self.unresolved_sites[u] and not hub_expanded:
                hub_expanded = True
                for at_id in self.global_at:
                    if at_id not in visited:
                        visited.add(at_id)
                        parent[at_id] = (u, "INDIRECT")
                        queue.append(at_id)

        return visited, parent, order

    def reconstruct_path(self, parent, target_id):
        path = []
        cur = target_id
        while cur is not None:
            prev, etype = parent[cur]
            path.append((cur, etype))
            cur = prev
        path.reverse()
        return path


def load_graph(path):
    try:
        if path == "-":
            data = json.load(sys.stdin)
        else:
            with open(path, "r", encoding="utf-8") as fp:
                data = json.load(fp)
    except OSError as exc:
        print(f"Error: cannot read '{path}': {exc}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON in '{path}': {exc}", file=sys.stderr)
        sys.exit(1)

    try:
        return CallGraph(data)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


def resolve_start_ids(cg, from_list, from_file, use_all):
    if use_all:
        if from_list or from_file:
            print("Error: --all cannot be combined with --from/--entry or --from-file/--entry-file", file=sys.stderr)
            sys.exit(2)
        return [f["id"] for f in cg.funcs]

    specs = [(s, False) for s in (from_list or [])]
    if from_file:
        try:
            with open(from_file, "r", encoding="utf-8") as fp:
                for raw in fp:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    specs.append((line, True))
        except OSError as exc:
            print(f"Error: cannot read '{from_file}': {exc}", file=sys.stderr)
            sys.exit(1)

    if not specs:
        return list(cg.roots)

    ids = []
    for spec, is_from_file in specs:
        fid = cg.resolve_func(spec)
        if fid is None:
            if is_from_file:
                print(f"Warning: function '{spec}' not found in callgraph (skipping)", file=sys.stderr)
                continue
            print(f"Error: function '{spec}' not found in callgraph", file=sys.stderr)
            sys.exit(1)
        ids.append(fid)

    if not ids:
        print("Error: no start functions resolved in callgraph", file=sys.stderr)
        sys.exit(1)
    return ids


def cmd_syscalls(args):
    cg = load_graph(args.callgraph)
    if cg.funcs and "direct_syscalls" not in cg.funcs[0]:
        print("Error: callgraph JSON was generated with --no-syscalls and lacks direct_syscalls metadata", file=sys.stderr)
        sys.exit(1)

    start_ids = resolve_start_ids(cg, args.from_fn, args.from_file, args.all)
    _, parent, visit_order = cg.bfs_reachable(start_ids, direct_only=args.direct_only)

    # First-seen witness function per syscall (shortest path due to BFS visit order)
    syscall_witness = {}
    for fid in visit_order:
        for sc in cg.funcs[fid].get("direct_syscalls", []):
            if sc not in syscall_witness:
                syscall_witness[sc] = fid

    syscalls_sorted = sorted(syscall_witness.keys())

    if args.log:
        try:
            with open(args.log, "w", encoding="utf-8") as logfp:
                for sc in syscalls_sorted:
                    wfid = syscall_witness[sc]
                    path = cg.reconstruct_path(parent, wfid)
                    parts = []
                    for idx, (fid, etype) in enumerate(path):
                        label = f"{cg.funcs[fid]['name']}_{cg.funcs[fid]['addr'][2:]}"
                        if idx == 0:
                            parts.append(label)
                        else:
                            parts.append(f"-[{etype}]-> {label}")
                    parts.append(f"-[syscall]-> {sc}")
                    logfp.write(" ".join(parts) + "\n")
        except OSError as exc:
            print(f"Error: cannot write log '{args.log}': {exc}", file=sys.stderr)
            sys.exit(1)

    if args.format == "json":
        out = {
            "binary": cg.binary,
            "roots": start_ids,
            "direct_only": args.direct_only,
            "syscalls": syscalls_sorted,
            "count": len(syscalls_sorted),
        }
        print(json.dumps(out, indent=2))
    else:
        for sc in syscalls_sorted:
            print(sc)


def cmd_diff(args):
    cg = load_graph(args.callgraph)
    if cg.funcs and "direct_syscalls" not in cg.funcs[0]:
        print("Error: callgraph JSON lacks direct_syscalls metadata", file=sys.stderr)
        sys.exit(1)

    base_ids = resolve_start_ids(cg, args.from_fn, None, False)
    excl_id = cg.resolve_func(args.exclude)
    if excl_id is None:
        print(f"Error: exclude function '{args.exclude}' not found in callgraph", file=sys.stderr)
        sys.exit(1)

    base_vis, _, _ = cg.bfs_reachable(base_ids, direct_only=args.direct_only)
    excl_vis, _, _ = cg.bfs_reachable([excl_id], direct_only=args.direct_only)

    base_sys = {sc for fid in base_vis for sc in cg.funcs[fid].get("direct_syscalls", [])}
    excl_sys = {sc for fid in excl_vis for sc in cg.funcs[fid].get("direct_syscalls", [])}
    filtered = sorted(base_sys - excl_sys)

    if args.format == "json":
        print(json.dumps({
            "binary": cg.binary,
            "base_count": len(base_sys),
            "exclude_func": cg.funcs[excl_id]["name"],
            "exclude_count": len(excl_sys),
            "filtered_count": len(filtered),
            "filtered_syscalls": filtered,
        }, indent=2))
    else:
        print(f"Base syscalls: {len(base_sys)}")
        print(f"Exclude ({cg.funcs[excl_id]['name']}) syscalls: {len(excl_sys)}")
        print(f"Filtered syscalls ({len(filtered)}):")
        for sc in filtered:
            print(sc)


def cmd_aict(args):
    cg = load_graph(args.callgraph)

    total_sites = 0
    total_targets = 0
    app_sites = 0
    app_targets = 0
    at_len = len(cg.global_at)

    for (u, _), cnt in cg.resolved_callsite_counts.items():
        total_sites += 1
        total_targets += cnt
        if cg.funcs[u]["module"] == "module-(executable)":
            app_sites += 1
            app_targets += cnt

    for u, _ in cg.unresolved_callsites:
        total_sites += 1
        total_targets += at_len
        if cg.funcs[u]["module"] == "module-(executable)":
            app_sites += 1
            app_targets += at_len

    aict = (total_targets / total_sites) if total_sites > 0 else 0.0
    app_aict = (app_targets / app_sites) if app_sites > 0 else 0.0

    if args.format == "json":
        print(json.dumps({
            "binary": cg.binary,
            "indirect_calls": total_sites,
            "total_indirect_targets": total_targets,
            "aict": aict,
            "global_at_count": at_len,
            "app_indirect_calls": app_sites,
            "app_total_indirect_targets": app_targets,
            "app_aict": app_aict,
        }, indent=2))
    else:
        print(f"INDIRECT_CALLS {total_sites}")
        print(f"AICT {aict:.2f}")
        print(f"GLOBAL_AT {at_len}")
        print(f"APP_INDIRECT_CALLS {app_sites}")
        print(f"APP_AICT {app_aict:.2f}")


def cmd_edges(args):
    cg = load_graph(args.callgraph)
    want = args.type
    mod_filter = None
    if args.module:
        try:
            mod_filter = cg.resolve_module(args.module)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)

    def matches(e):
        etype = e["type"]
        if want == "direct" and etype != "DIRECT":
            return False
        if want == "indirect" and etype not in ("INDIRECT", "INDIRECT_RESOLVED"):
            return False
        if want == "resolved" and etype != "INDIRECT_RESOLVED":
            return False
        if want == "unresolved" and etype != "INDIRECT":
            return False
        if mod_filter is not None and cg.funcs[e["caller"]]["module"] != mod_filter:
            return False
        return True

    if args.format == "json":
        out_edges = [e for e in cg.raw_edges if matches(e)]
        print(json.dumps(out_edges, indent=2))
        return

    for e in cg.raw_edges:
        if not matches(e):
            continue
        etype = e["type"]
        caller = cg.funcs[e["caller"]]
        cs = e["callsite"][2:]
        c_addr = caller["addr"][2:]
        if e.get("target") == "global_at":
            if args.no_expand_at:
                print(f"{etype} {caller['module']} {cs} {caller['name']} * GLOBAL_AT({len(cg.global_at)}) * {c_addr}")
            else:
                for tid in cg.global_at:
                    callee = cg.funcs[tid]
                    print(
                        f"{etype} {caller['module']} {cs} {caller['name']} "
                        f"{callee['addr'][2:]} {callee['name']} {callee['module']} {c_addr}"
                    )
        else:
            callee = cg.funcs[e["callee"]]
            print(
                f"{etype} {caller['module']} {cs} {caller['name']} "
                f"{callee['addr'][2:]} {callee['name']} {callee['module']} {c_addr}"
            )


def cmd_trace(args):
    cg = load_graph(args.callgraph)
    results = []
    mermaid_edges = set()
    mermaid_nodes = set()

    for spec in args.funcs:
        fid = cg.resolve_func(spec)
        if fid is None:
            print(f"Error: function '{spec}' not found in callgraph", file=sys.stderr)
            sys.exit(1)

        visited = set()
        events = []

        # Iterative pre-order DFS to avoid Python RecursionError on deep call chains.
        # Stack items: ("enter", u, depth) or ("edge", fn_dict, u, p_id, cs, depth)
        stack = [("enter", fid, 0)]
        while stack:
            item = stack.pop()
            if item[0] == "edge":
                _, fn, u, p_id, cs, depth = item
                pf = cg.funcs[p_id]
                events.append({
                    "kind": "direct_edge",
                    "depth": depth,
                    "callee": fn["name"],
                    "callee_module": fn["module"],
                    "caller": pf["name"],
                    "caller_module": pf["module"],
                    "callsite": cs,
                })
                mermaid_nodes.add(u)
                mermaid_nodes.add(p_id)
                mermaid_edges.add((p_id, u))
                if p_id not in visited:
                    stack.append(("enter", p_id, depth + 1))
                continue

            _, u, depth = item
            if u in visited:
                continue
            visited.add(u)
            mermaid_nodes.add(u)
            fn = cg.funcs[u]
            if cg.has_indirect[u]:
                events.append({"kind": "indirect_caller", "depth": depth, "func": fn["name"], "module": fn["module"]})
            if u in cg.global_at_set:
                events.append({"kind": "address_taken", "depth": depth, "func": fn["name"], "module": fn["module"]})
            if args.stop_at_executable and depth > 0 and "(executable)" in fn["module"]:
                continue
            parents = cg.direct_parents[u]
            if not parents:
                events.append({"kind": "no_direct_parent", "depth": depth, "func": fn["name"], "module": fn["module"]})
                continue
            for p_id, cs in reversed(parents):
                stack.append(("edge", fn, u, p_id, cs, depth))

        results.append({"query": spec, "function": cg.funcs[fid]["name"], "events": events})

    if args.format == "json":
        print(json.dumps(results, indent=2))
        return

    if args.format == "mermaid":
        def sanitize(s):
            return s.replace(" ", "-").replace("@@", "_").replace("(", "").replace(")", "").replace(";", "-")

        by_mod = defaultdict(list)
        for nid in sorted(mermaid_nodes):
            by_mod[cg.funcs[nid]["module"]].append(nid)

        print("graph LR")
        for mod in sorted(by_mod.keys()):
            mod_id = sanitize(mod)
            print(f'  subgraph {mod_id}["{mod}"]')
            for nid in by_mod[mod]:
                f = cg.funcs[nid]
                print(f'    n{nid}["{sanitize(f["name"])} ({f["addr"]})"]')
            print("  end")
        for p_id, u in sorted(mermaid_edges):
            print(f"  n{p_id} --> n{u}")
        return

    for r in results:
        print(f"Function {r['function']}")
        for ev in r["events"]:
            indent = "   " * ev["depth"]
            k = ev["kind"]
            if k == "indirect_caller":
                print(f"Indirect call at {ev['func']}")
            elif k == "address_taken":
                print(f"AT {ev['func']}")
            elif k == "no_direct_parent":
                print(f"No direct call to function {ev['func']}")
            elif k == "direct_edge":
                print(f"{indent}{ev['callee']} {ev['callee_module']} <- {ev['caller']} {ev['caller_module']}")


def cmd_at_syscalls(args):
    cg = load_graph(args.callgraph)
    if cg.funcs and "direct_syscalls" not in cg.funcs[0]:
        print("Error: callgraph JSON lacks direct_syscalls metadata", file=sys.stderr)
        sys.exit(1)

    records = []
    for at_id in cg.global_at:
        at_name = cg.funcs[at_id]["name"]
        vis, _, _ = cg.bfs_reachable([at_id], direct_only=True)
        for fid in sorted(vis):
            invoker = cg.funcs[fid]["name"]
            for sc in cg.funcs[fid].get("direct_syscalls", []):
                records.append({"syscall": sc, "invoker": invoker, "at_func": at_name})

    if args.format == "json":
        print(json.dumps(records, indent=2))
    else:
        for r in records:
            print(f"{r['syscall']}\t{r['invoker']}\t{r['at_func']}")


def cmd_path(args):
    cg = load_graph(args.callgraph)
    src = cg.resolve_func(args.from_fn)
    dst = cg.resolve_func(args.to_fn)
    if src is None:
        print(f"Error: start function '{args.from_fn}' not found in callgraph", file=sys.stderr)
        sys.exit(1)
    if dst is None:
        print(f"Error: target function '{args.to_fn}' not found in callgraph", file=sys.stderr)
        sys.exit(1)

    vis, parent, _ = cg.bfs_reachable([src], direct_only=args.direct_only)
    reachable = dst in vis
    path_objs = []
    if reachable:
        for fid, etype in cg.reconstruct_path(parent, dst):
            f = cg.funcs[fid]
            path_objs.append({"name": f["name"], "addr": f["addr"], "module": f["module"], "edge_type": etype})

    if args.format == "json":
        print(json.dumps({
            "from": cg.funcs[src]["name"],
            "to": cg.funcs[dst]["name"],
            "direct_only": args.direct_only,
            "reachable": reachable,
            "path": path_objs,
        }, indent=2))
    else:
        if reachable:
            print(f"{cg.funcs[dst]['name']} is reachable from {cg.funcs[src]['name']}")
            rendered = []
            for idx, p in enumerate(path_objs):
                node_str = f"{p['name']}@{p['addr']}"
                rendered.append(node_str if idx == 0 else f"-[{p['edge_type']}]-> {node_str}")
            print(" ".join(rendered))
        else:
            print("NOT REACHABLE")


def cmd_module_syscalls(args):
    cg = load_graph(args.callgraph)
    if cg.funcs and "direct_syscalls" not in cg.funcs[0]:
        print("Error: callgraph JSON lacks direct_syscalls metadata", file=sys.stderr)
        sys.exit(1)

    try:
        mod = cg.resolve_module(args.module)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    records = []
    for f in cg.funcs:
        if f["module"] != mod:
            continue
        for sc in f.get("direct_syscalls", []):
            records.append({"function": f["name"], "addr": f["addr"], "module": mod, "syscall": sc})

    if args.format == "json":
        print(json.dumps({"module": mod, "syscalls": records}, indent=2))
    else:
        for r in records:
            print(f"{r['function']} {r['addr'][2:]} {r['module']} {r['syscall']}")


def cmd_partition_size(args):
    cg = load_graph(args.callgraph)
    fid = cg.resolve_func(args.func)
    if fid is None:
        print(f"Error: function '{args.func}' not found in callgraph", file=sys.stderr)
        sys.exit(1)

    vis, _, _ = cg.bfs_reachable([fid], direct_only=args.direct_only)
    total_instrs = sum(cg.funcs[u].get("instr_count", 0) for u in vis)

    if args.format == "json":
        print(json.dumps({
            "function": cg.funcs[fid]["name"],
            "reachable_functions": len(vis),
            "partition_size": total_instrs,
        }, indent=2))
    else:
        print(f"Partition size of function {cg.funcs[fid]['name']} {total_instrs} ({len(vis)} functions)")


def cmd_functions(args):
    cg = load_graph(args.callgraph)
    mod_filter = None
    if args.module:
        try:
            mod_filter = cg.resolve_module(args.module)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)

    reach_set = None
    if args.reachable or args.from_fn or args.from_file or args.direct_only:
        start_ids = resolve_start_ids(cg, args.from_fn, args.from_file, False)
        reach_set, _, _ = cg.bfs_reachable(start_ids, direct_only=args.direct_only)

    selected = [
        f for f in cg.funcs
        if (reach_set is None or f["id"] in reach_set)
        and (mod_filter is None or f["module"] == mod_filter)
        and (not args.at_only or f.get("is_at", False))
    ]

    if args.format == "json":
        print(json.dumps(selected, indent=2))
    else:
        for f in selected:
            print(f"{f['name']} {f['addr'][2:]} {f['module']} {f.get('instr_count', 0)}")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="syspart_post.py",
        description="Post-processing queries over compact SysPart callgraph JSON.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common_out(p):
        p.add_argument("-f", "--format", choices=["text", "json"], default="text")
        p.add_argument("-o", "--output", help="Write output to file (default: stdout)")

    # syscalls
    p_sys = sub.add_parser("syscalls", help="Compute reachable syscalls (with optional shortest-path log)")
    p_sys.add_argument("callgraph", help="Callgraph JSON file (or '-' for stdin)")
    p_sys.add_argument("--from", "--entry", dest="from_fn", action="append", help="Start function (repeatable)")
    p_sys.add_argument("--from-file", "--entry-file", dest="from_file", help="File containing start functions (one per line)")
    p_sys.add_argument("--all", "--all-entries", dest="all", action="store_true", help="Compute union across all functions in callgraph")
    p_sys.add_argument("--direct-only", action="store_true", help="Traverse only DIRECT edges")
    p_sys.add_argument("--log", help="Write one shortest call path per reachable syscall to file")
    add_common_out(p_sys)
    p_sys.set_defaults(handler=cmd_syscalls)

    # diff (-a 3)
    p_diff = sub.add_parser("diff", help="Syscall difference: syscalls(from) - syscalls(exclude)")
    p_diff.add_argument("callgraph", help="Callgraph JSON file (or '-' for stdin)")
    p_diff.add_argument("--from", "--entry", dest="from_fn", action="append", help="Base function(s) (default: roots)")
    p_diff.add_argument("--exclude", required=True, help="Function whose syscalls to subtract")
    p_diff.add_argument("--direct-only", action="store_true", help="Traverse only DIRECT edges")
    add_common_out(p_diff)
    p_diff.set_defaults(handler=cmd_diff)

    # aict (-a 5)
    p_aict = sub.add_parser("aict", help="Compute Average Indirect Call Target (AICT) statistics")
    p_aict.add_argument("callgraph", help="Callgraph JSON file (or '-' for stdin)")
    add_common_out(p_aict)
    p_aict.set_defaults(handler=cmd_aict)

    # edges (-a 9)
    p_edges = sub.add_parser("edges", help="Filter and export callgraph edges")
    p_edges.add_argument("callgraph", help="Callgraph JSON file (or '-' for stdin)")
    p_edges.add_argument("--type", choices=["all", "direct", "indirect", "resolved", "unresolved"], default="all")
    p_edges.add_argument("--module", help="Filter edges by caller module name or unique substring")
    p_edges.add_argument("--no-expand-at", action="store_true", help="Do not expand global_at hub in text output")
    add_common_out(p_edges)
    p_edges.set_defaults(handler=cmd_edges)

    # trace (-a 10)
    p_trace = sub.add_parser("trace", help="Trace direct-parent call paths upward toward root")
    p_trace.add_argument("callgraph", help="Callgraph JSON file (or '-' for stdin)")
    p_trace.add_argument("funcs", nargs="+", help="Function(s) to trace")
    p_trace.add_argument("--stop-at-executable", action="store_true", help="Stop ascending once reaching module-(executable)")
    p_trace.add_argument("-f", "--format", choices=["text", "json", "mermaid"], default="text")
    p_trace.add_argument("-o", "--output", help="Write output to file (default: stdout)")
    p_trace.set_defaults(handler=cmd_trace)

    # at-syscalls (-a 14)
    p_at = sub.add_parser("at-syscalls", help="List syscalls reachable from AT functions via direct edges")
    p_at.add_argument("callgraph", help="Callgraph JSON file (or '-' for stdin)")
    add_common_out(p_at)
    p_at.set_defaults(handler=cmd_at_syscalls)

    # path (-a 15)
    p_path = sub.add_parser("path", help="Check reachability and shortest path between two functions")
    p_path.add_argument("callgraph", help="Callgraph JSON file (or '-' for stdin)")
    p_path.add_argument("--from", dest="from_fn", required=True, help="Start function")
    p_path.add_argument("--to", dest="to_fn", required=True, help="Target function")
    p_path.add_argument("--direct-only", action="store_true", help="Traverse only DIRECT edges")
    add_common_out(p_path)
    p_path.set_defaults(handler=cmd_path)

    # module-syscalls (-a 16)
    p_ms = sub.add_parser("module-syscalls", help="List direct syscalls of a module")
    p_ms.add_argument("callgraph", help="Callgraph JSON file (or '-' for stdin)")
    p_ms.add_argument("--module", required=True, help="Module name or unique substring")
    add_common_out(p_ms)
    p_ms.set_defaults(handler=cmd_module_syscalls)

    # partition-size (-a 18)
    p_ps = sub.add_parser("partition-size", help="Count total instructions reachable from a function")
    p_ps.add_argument("callgraph", help="Callgraph JSON file (or '-' for stdin)")
    p_ps.add_argument("--func", required=True, help="Function to measure")
    p_ps.add_argument("--direct-only", action="store_true", help="Traverse only DIRECT edges")
    add_common_out(p_ps)
    p_ps.set_defaults(handler=cmd_partition_size)

    # functions
    p_fn = sub.add_parser("functions", help="List functions (optionally filtered by reachability, module, or AT status)")
    p_fn.add_argument("callgraph", help="Callgraph JSON file (or '-' for stdin)")
    p_fn.add_argument("--reachable", action="store_true", help="Only list functions reachable from the callgraph roots (or --from)")
    p_fn.add_argument("--from", "--entry", dest="from_fn", action="append", help="Only list functions reachable from start function (repeatable)")
    p_fn.add_argument("--from-file", "--entry-file", dest="from_file", help="File containing start functions (one per line)")
    p_fn.add_argument("--direct-only", action="store_true", help="Traverse only DIRECT edges (implies --reachable)")
    p_fn.add_argument("--module", help="Filter by module name or unique substring")
    p_fn.add_argument("--at-only", action="store_true", help="Only list address-taken functions")
    add_common_out(p_fn)
    p_fn.set_defaults(handler=cmd_functions)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fp:
                old_stdout = sys.stdout
                sys.stdout = fp
                try:
                    args.handler(args)
                finally:
                    sys.stdout = old_stdout
        except OSError as exc:
            print(f"Error: cannot write '{args.output}': {exc}", file=sys.stderr)
            sys.exit(1)
    else:
        args.handler(args)


if __name__ == "__main__":
    main()
