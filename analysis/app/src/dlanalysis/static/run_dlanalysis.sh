#!/bin/bash
set -euo pipefail

if [[ $# -lt 2 || "$1" == "-h" || "$1" == "--help" ]]; then
    echo "Usage: $0 <binary> <output_dir>" >&2
    exit $([[ "${1:-}" == "-h" || "${1:-}" == "--help" ]] && echo 0 || echo 2)
fi

script_dir=$(dirname "$(realpath "$0")")
syspart_bin="$script_dir/../../../syspart"

if [[ ! -x "$syspart_bin" ]]; then
    echo "Error: syspart binary not found at '$syspart_bin' (build analysis/app first)" >&2
    exit 1
fi

BINARY=$(realpath "$1")
DLOUT=$(realpath -m "$2")
mkdir -p "$DLOUT"

echo "Dlanalysis for ${BINARY}"

# Single-pass VFA for both dlopen (arg 1 / rdi) and dlsym (arg 2 / rsi)
"$syspart_bin" args "$BINARY" --dlopen --dlsym --no-nss --format json -o "$DLOUT/dl_args.json"

python3 - "$DLOUT/dl_args.json" "$DLOUT" <<'PYEOF'
import json, os, sys

data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
outdir = sys.argv[2]

def format_query(q, raw_path, table_path):
    with open(raw_path, "w", encoding="utf-8") as rf, open(table_path, "w", encoding="utf-8") as tf:
        tf.write("==================================================\n")
        tf.write("Callsite_func\t|\tCallsite_addr\t|\tArgs\n")
        tf.write("==================================================\n")
        tf.write(f"No: of callsites : {len(q.get('callsites', []))}\n")
        for cs in q.get("callsites", []):
            caller = cs["caller"]
            addr = cs["callsite"].removeprefix("0x")
            vals = cs.get("values", [])
            syms = []
            for v in vals:
                if v.get("unknown") or v.get("type") != 1:
                    syms.append("UNKNOWN")
                elif "symbol" in v:
                    syms.append(v["symbol"])
                else:
                    syms.append(v.get("desc", "UNKNOWN"))
            if not syms:
                syms = ["UNKNOWN"]
            for s in syms:
                rf.write(f"FUNC {q['function']} CALLINGFN {caller} CALLINGADDR {addr} SYM {s}\n")
                tf.write(f"{caller}\t\t{addr}\t\t{s}\n")

queries = data.get("queries", [])
if len(queries) >= 1:
    format_query(queries[0], os.path.join(outdir, "dlopen_static.txt"), os.path.join(outdir, "dlopen_args.txt"))
if len(queries) >= 2:
    format_query(queries[1], os.path.join(outdir, "dlsym_static.txt"), os.path.join(outdir, "dlsym_args.txt"))
PYEOF

"$script_dir/generate_libnames.sh" "$BINARY" "$DLOUT"
"$script_dir/match_libs_with_syms.sh" "$DLOUT/dlsym_args.txt" "$DLOUT/unique_libs.txt" > "$DLOUT/libraries_matching_syms.txt"
