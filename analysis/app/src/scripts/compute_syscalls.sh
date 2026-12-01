#!/bin/bash
set -euo pipefail

show_help() {
    cat << EOF
Usage: $0 <binary> <out_dir> [<start_funcs_file> | --all-entries] [options]

Arguments:
  binary            ELF binary to be analyzed
  out_dir           Directory to store outputs
  start_funcs_file  File containing one or more start functions (one per line),
                    unless --all-entries is specified

Options:
  --all-entries     Compute syscalls reachable from all functions across all modules
  --log             Log shortest call paths to each reachable syscall in logfile.txt
  --no-callgraph    Skip exporting callgraph.json (faster; incompatible with --log)
  -h, --help        Show this help message and exit

Outputs:
  syscalls.txt      Sorted list of reachable system calls
  callgraph.json    Compact callgraph JSON (unless --no-callgraph)
  logfile.txt       Shortest call paths to each syscall (with --log)
EOF
}

for arg in "$@"; do
    if [[ "$arg" == "-h" || "$arg" == "--help" ]]; then
        show_help
        exit 0
    fi
done

if [[ $# -lt 3 ]]; then
    show_help >&2
    exit 2
fi

SCRIPT_DIR=$(dirname "$(realpath "$0")")
APP_DIR=$(realpath "$SCRIPT_DIR/../..")
SYSPART="$APP_DIR/syspart"
POST="$SCRIPT_DIR/syspart_post.py"

if [[ ! -x "$SYSPART" ]]; then
    echo "Error: syspart binary not found at '$SYSPART' (build analysis/app first)" >&2
    exit 1
fi

APP=$(realpath "$1")
OUT=$(realpath -m "$2")
shift 2

STARTFILE=""
all_entries=false
log_flag=false
no_callgraph=false

if [[ "$1" != --* ]]; then
    STARTFILE=$(realpath "$1")
    shift
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --all-entries)  all_entries=true ;;
        --log)          log_flag=true ;;
        --no-callgraph) no_callgraph=true ;;
        *) echo "Error: unknown option '$1'" >&2; exit 2 ;;
    esac
    shift
done

if [[ "$all_entries" = true && -n "$STARTFILE" ]]; then
    echo "Error: cannot combine <start_funcs_file> with --all-entries" >&2
    exit 2
fi
if [[ "$all_entries" = false && -z "$STARTFILE" ]]; then
    echo "Error: specify either <start_funcs_file> or --all-entries" >&2
    exit 2
fi
if [[ "$log_flag" = true && "$no_callgraph" = true ]]; then
    echo "Error: --log requires callgraph.json (cannot combine with --no-callgraph)" >&2
    exit 2
fi

mkdir -p "$OUT"

ROOT_ARGS=()
if [[ "$all_entries" = true ]]; then
    ROOT_ARGS=(--all-entries)
else
    ROOT_ARGS=(--entry-file "$STARTFILE")
fi

if [[ "$log_flag" = true ]]; then
    "$SYSPART" callgraph "$APP" "${ROOT_ARGS[@]}" -o "$OUT/callgraph.json"
    if [[ "$all_entries" = true ]]; then
        python3 "$POST" syscalls "$OUT/callgraph.json" --all --log "$OUT/logfile.txt" -o "$OUT/syscalls.txt"
    else
        python3 "$POST" syscalls "$OUT/callgraph.json" --log "$OUT/logfile.txt" -o "$OUT/syscalls.txt"
    fi
elif [[ "$no_callgraph" = true ]]; then
    "$SYSPART" syscalls "$APP" "${ROOT_ARGS[@]}" | LC_ALL=C sort > "$OUT/syscalls.txt"
else
    "$SYSPART" syscalls "$APP" "${ROOT_ARGS[@]}" --save-callgraph "$OUT/callgraph.json" | LC_ALL=C sort > "$OUT/syscalls.txt"
fi
