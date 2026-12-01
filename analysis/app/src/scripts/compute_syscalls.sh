#!/bin/bash
set -euo pipefail

show_help() {
    cat << EOF
Usage: $0 <binary> <out_dir> <start_funcs_file> [--log]

Arguments:
  binary            ELF binary to be analyzed
  out_dir           Directory to store outputs
  start_funcs_file  Path to a file containing one or more start functions (one per line)

Options:
  --log             Log shortest call paths to each reachable syscall in logfile.txt
  -h, --help        Show this help message and exit

Outputs:
  syscalls.txt      List of system calls reachable from the start functions
  callgraph.json    Compact callgraph JSON (with direct_syscalls & global_at hub)
  logfile.txt       Shortest call paths from start functions to system calls (with --log)
EOF
}

if [[ $# -lt 3 || "$1" == "-h" || "$1" == "--help" ]]; then
    show_help
    exit 0
fi

APP=$1
OUT=$(realpath -m "$2")
STARTFILE=$(realpath "$3")
shift 3

log_flag=false
while [[ $# -gt 0 ]]; do
    case $1 in
        --log) log_flag=true ;;
        -h|--help) show_help; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

mkdir -p "$OUT"

if [ "$log_flag" = true ]; then
    ./syspart callgraph "$APP" --entry-file "$STARTFILE" -o "$OUT/callgraph.json"
    python3 src/scripts/syspart_post.py syscalls "$OUT/callgraph.json" --log "$OUT/logfile.txt" > "$OUT/syscalls.txt"
else
    ./syspart syscalls "$APP" --entry-file "$STARTFILE" --save-callgraph "$OUT/callgraph.json" -o "$OUT/syscalls.txt"
fi
