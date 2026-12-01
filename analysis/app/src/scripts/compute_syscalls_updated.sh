#!/bin/bash
set -euo pipefail

show_help() {
    cat << EOF
Usage: $0 <binary> <out_dir> <start_funcs_file>

Arguments:
  binary            ELF binary to be analyzed
  out_dir           Directory to store outputs
  start_funcs_file  Path to a file containing one or more start functions (one per line)

Options:
  -h, --help        Show this help message and exit

Outputs:
  syscalls.txt      List of system calls reachable from the start functions
EOF
}

if [[ $# -lt 3 || "$1" == "-h" || "$1" == "--help" ]]; then
    show_help
    exit 0
fi

APP=$1
OUT=$(realpath -m "$2")
STARTFILE=$(realpath "$3")

mkdir -p "$OUT"
./syspart syscalls "$APP" --entry-file "$STARTFILE" -o "$OUT/syscalls.txt"
