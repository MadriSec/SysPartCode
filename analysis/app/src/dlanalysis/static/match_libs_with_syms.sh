#!/bin/bash
set -euo pipefail

f="$1"
script_dir=$(dirname "$(realpath "$0")")
myfile="${2:-$script_dir/../unique_libs.txt}"

if [[ ! -f "$myfile" ]]; then
    exit 0
fi

tail -n +5 "$f" | while read -r func addr sym _rest; do
    [[ -z "${sym:-}" ]] && continue
    if [[ "$sym" != "UNKNOWN" && "$sym" != "NULL" ]]; then
        while IFS= read -r libpath; do
            [[ -z "$libpath" ]] && continue
            if readelf -s "$libpath" 2>/dev/null | grep -w "$sym" | grep -qv 'UND'; then
                echo "$func $addr $sym $libpath"
            fi
        done < "$myfile"
    fi
done
