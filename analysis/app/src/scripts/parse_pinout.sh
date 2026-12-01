#!/bin/bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <pin_output_dir>" >&2
    exit 2
fi

indir="$1"
outdir="$(dirname "$indir")"
multiprocess=0
multithread=0
i=0
ppid=""
ttid=""

for f in "$indir"/*; do
    [[ -f "$f" ]] || continue
    fname=$(basename "$f")
    tid=$(echo "$fname" | cut -d_ -f1)
    pid=$(echo "$fname" | cut -d_ -f2)
    if [[ $i -ne 0 ]]; then
        if [[ "$ppid" != "$pid" ]]; then
            multiprocess=1
        elif [[ "$ttid" != "$tid" ]]; then
            multithread=1
        fi
    fi
    top_line=$(sort -rn -k 1,1 "$f" | head -1)
    offset=$(echo "$top_line" | awk '{print $3}')
    funcname=$(echo "$top_line" | awk '{print $4}')
    out1=$(echo "$top_line" | awk '{print $4 "\t" $3}')
    startaddr=$(grep -w "$funcname" "$outdir/functions.out" | head -1 | awk '{print $3}')
    out=$(printf "(%s+0x%x)\n" "$funcname" $((16#$offset - 16#$startaddr)))
    echo "$out1 $out" >> "$outdir/pin.out"
    ppid="$pid"
    ttid="$tid"
    ((i = i + 1))
done

echo ""
echo "***** OUTPUT ********"
echo "Output written to $outdir/pin.out"
echo ""

if [[ $multiprocess -eq 0 && $multithread -eq 0 ]]; then
    summary="The server is single process and single-threaded"
elif [[ $multiprocess -eq 1 && $multithread -eq 1 ]]; then
    summary="The server is multi-process and multi-threaded"
elif [[ $multiprocess -eq 0 && $multithread -eq 1 ]]; then
    summary="The server is single process and multi-threaded"
else
    summary="The server is multi-process and single-threaded"
fi
echo "$summary" | tee -a "$outdir/pin.out"
