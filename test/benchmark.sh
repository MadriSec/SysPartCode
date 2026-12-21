#!/usr/bin/env bash
# benchmark.sh - Measure syspart performance (informational).
#
# Usage: ./test/benchmark.sh [--iterations N] [--output-dir DIR] [--verbose]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SYSPART_BIN="${REPO_ROOT}/analysis/app/syspart"
OUTPUT_DIR="${SCRIPT_DIR}/results"
ITERATIONS=3
VERBOSE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iterations) ITERATIONS="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --verbose)    VERBOSE=1;       shift ;;
    *)            echo "Unknown: $1" >&2; exit 2 ;;
  esac
done

[[ -x "${SYSPART_BIN}" ]] || { echo "Build syspart first." >&2; exit 2; }
source "${SCRIPT_DIR}/lib.sh"
mkdir -p "${OUTPUT_DIR}"

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
CSV_OUT="${OUTPUT_DIR}/benchmark_${TIMESTAMP}.csv"
JSON_OUT="${OUTPUT_DIR}/benchmark_${TIMESTAMP}.json"

run_timed() {
  local binary="$1" mode_args="$2"
  local tmp_out; tmp_out="$(mktemp)"
  local start_file=""
  local wall user sys rss_kb

  if [[ -x /usr/bin/time ]]; then
    local tmp_time; tmp_time="$(mktemp)"
    if [[ "${mode_args}" == *"-a 23"* || "${mode_args}" == *"-a 27"* ]]; then
      start_file="$(mktemp)"; echo "main" > "${start_file}"
      /usr/bin/time -v -o "${tmp_time}" timeout 1800 "${SYSPART_BIN}" \
        -p "${binary}" -s "${start_file}" ${mode_args} > "${tmp_out}" 2>/dev/null || true
      rm -f "${start_file}"
    else
      /usr/bin/time -v -o "${tmp_time}" timeout 1800 "${SYSPART_BIN}" \
        -p "${binary}" -s main ${mode_args} > "${tmp_out}" 2>/dev/null || true
    fi
    wall=$(awk '/Elapsed \(wall clock\)/ {split($8,t,":"); if (length(t)==3) print t[1]*3600+t[2]*60+t[3]; else if (length(t)==2) print t[1]*60+t[2]; else print t[1]}' "${tmp_time}")
    user=$(awk '/User time/{print $4}' "${tmp_time}")
    sys=$(awk '/System time/{print $4}' "${tmp_time}")
    rss_kb=$(awk '/Maximum resident set size/{print $6}' "${tmp_time}")
    rm -f "${tmp_time}"
  else
    local t0 t1
    t0=$(date +%s.%N)
    if [[ "${mode_args}" == *"-a 23"* || "${mode_args}" == *"-a 27"* ]]; then
      start_file="$(mktemp)"; echo "main" > "${start_file}"
      timeout 1800 "${SYSPART_BIN}" -p "${binary}" -s "${start_file}" ${mode_args} > "${tmp_out}" 2>/dev/null || true
      rm -f "${start_file}"
    else
      timeout 1800 "${SYSPART_BIN}" -p "${binary}" -s main ${mode_args} > "${tmp_out}" 2>/dev/null || true
    fi
    t1=$(date +%s.%N)
    wall=$(awk "BEGIN{printf \"%.2f\", ${t1}-${t0}}")
    user="0"; sys="0"; rss_kb="0"
  fi

  rm -f "${tmp_out}"
  echo "${wall:-0}|${user:-0}|${sys:-0}|${rss_kb:-0}"
}

median() {
  local -a arr=("$@"); local n=${#arr[@]}
  [[ ${n} -eq 0 ]] && { echo 0; return; }
  IFS=$'\n' sorted=($(sort -n <<<"${arr[*]}")); unset IFS
  local mid=$((n/2))
  if [[ $((n%2)) -eq 1 ]]; then
    echo "${sorted[$mid]}"
  else
    awk "BEGIN{printf \"%.2f\", (${sorted[$((mid-1))]}+${sorted[$mid]})/2}"
  fi
}

echo "binary,mode,wall_s,user_s,sys_s,rss_kb,rss_mb" > "${CSV_OUT}"
echo '{"results":[' > "${JSON_OUT}"
FIRST=1

while IFS= read -r binary; do
  [[ "${binary}" != /* ]] && binary="${REPO_ROOT}/${binary}"
  [[ ! -f "${binary}" ]] && continue
  bin_tag="$(basename "${binary}")"

  while IFS= read -r mode_args; do
    [[ "${VERBOSE}" == "1" ]] && echo "[BENCH] ${bin_tag} ${mode_args}" >&2

    walls=(); users=(); syss=(); rsss=()
    for ((i=1; i<=ITERATIONS; i++)); do
      IFS='|' read -r w u s r <<< "$(run_timed "${binary}" "${mode_args}")"
      walls+=("${w}"); users+=("${u}"); syss+=("${s}"); rsss+=("${r}")
    done

    mw=$(median "${walls[@]}"); mu=$(median "${users[@]}")
    ms=$(median "${syss[@]}"); mr=$(median "${rsss[@]}")
    mr_mb=$(awk "BEGIN{printf \"%.2f\", ${mr}/1024}")

    echo "${bin_tag},${mode_args},${mw},${mu},${ms},${mr},${mr_mb}" >> "${CSV_OUT}"
    [[ ${FIRST} -eq 0 ]] && echo "," >> "${JSON_OUT}"; FIRST=0
    echo "{\"binary\":\"${bin_tag}\",\"mode\":\"${mode_args}\",\"wall_s\":${mw},\"rss_mb\":${mr_mb}}" >> "${JSON_OUT}"
  done < <(matrix_entries "${SCRIPT_DIR}/matrix/modes.txt")
done < <(matrix_entries "${SCRIPT_DIR}/matrix/binaries.txt")

echo "]}" >> "${JSON_OUT}"
echo ""
echo "Results: ${CSV_OUT}"
echo "         ${JSON_OUT}"
