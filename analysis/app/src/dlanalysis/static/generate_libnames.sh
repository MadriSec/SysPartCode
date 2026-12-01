#!/bin/bash
set -euo pipefail

script_dir=$(dirname "$(realpath "$0")")
pathfile="$script_dir/../pathlist.txt"
out_dir="${2:-$script_dir/..}"
mkdir -p "$out_dir"

file1="$out_dir/all_libs.txt"
file2="$out_dir/unique_libs.txt"
: > "$file1"
: > "$file2"

while IFS= read -r line; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    find "$line" -type f -name '*.so' 2>/dev/null >> "$file1" || true
done < "$pathfile"

declare -A fnames
while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    filename=$(basename "$line")
    fnames[$filename]="$line"
done < "$file1"

for key in "${!fnames[@]}"; do
    echo "${fnames[$key]}" >> "$file2"
done
