#!/bin/bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <binary>" >&2
    exit 2
fi

binaryfile="$1"
reloc_addr=$(readelf -r "$binaryfile" | awk '/__libc_start_main/ { sub(/^0+/, "", $1); print $1; exit }')
if [[ -z "$reloc_addr" ]]; then
    echo "Error: __libc_start_main relocation not found in '$binaryfile'" >&2
    exit 1
fi

prev_line=$(objdump -d "$binaryfile" | grep -B 1 -m 1 "$reloc_addr" | head -1 || true)
if [[ "$prev_line" =~ %rdi ]]; then
    # Handles both RIP-relative LEA ("# 401100 <main>" or "# 401100" when stripped) and immediate MOV ("$0x401100,%rdi")
    addr=$(echo "$prev_line" | grep -oE '# [0-9a-fA-F]+' | awk '{print "0x"$2}' || true)
    if [[ -z "$addr" ]]; then
        addr=$(echo "$prev_line" | grep -oE '\$0x[0-9a-fA-F]+' | tr -d '$' || true)
    fi
    if [[ -n "$addr" ]]; then
        echo "$addr"
        exit 0
    fi
fi

echo "Error: could not determine main() address in '$binaryfile'" >&2
exit 1
