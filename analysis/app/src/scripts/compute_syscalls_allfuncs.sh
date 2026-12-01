#!/bin/bash
set -euo pipefail

show_help() {
    cat << EOF
Usage: $0 <binary> <out_dir>

Arguments:
  binary            ELF binary to be analyzed
  out_dir           Directory to store outputs

Options:
  -h, --help        Show this help message and exit

Outputs:
  syscalls.txt      List of system calls reachable from all functions in the binary and libraries
EOF
}

if [[ $# -lt 2 || "$1" == "-h" || "$1" == "--help" ]]; then
    show_help
    exit 0
fi

APP=$1
OUT=$(realpath -m "$2")

mkdir -p "$OUT"
./syspart syscalls "$APP" --all-entries -o "$OUT/syscalls.txt"
