#!/usr/bin/env bash
# compare.sh - Compare main and candidate syspart outputs in one environment.
#
# Exit 0: comparable outputs match
# Exit 1: outputs differ
# Exit 2: setup error or no comparable results

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MAIN_SYSPART=""
CANDIDATE_SYSPART=""
OUTPUT_DIR=""
VERBOSE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --main-syspart)      MAIN_SYSPART="$2";      shift 2 ;;
    --candidate-syspart) CANDIDATE_SYSPART="$2"; shift 2 ;;
    --repo-root)         REPO_ROOT="$2";         shift 2 ;;
    --output-dir)        OUTPUT_DIR="$2";        shift 2 ;;
    --verbose)           VERBOSE=1;              shift ;;
    *)                   echo "Unknown: $1" >&2; exit 2 ;;
  esac
done

[[ -x "${MAIN_SYSPART}" ]] || { echo "Invalid main syspart: ${MAIN_SYSPART}" >&2; exit 2; }
[[ -x "${CANDIDATE_SYSPART}" ]] || { echo "Invalid candidate syspart: ${CANDIDATE_SYSPART}" >&2; exit 2; }
[[ -f "${REPO_ROOT}/test/matrix/binaries.txt" ]] || { echo "Missing binary matrix" >&2; exit 2; }
[[ -f "${REPO_ROOT}/test/matrix/modes.txt" ]] || { echo "Missing mode matrix" >&2; exit 2; }

source "${SCRIPT_DIR}/lib.sh"

CLEANUP=0
if [[ -z "${OUTPUT_DIR}" ]]; then
  OUTPUT_DIR="$(mktemp -d)"
  CLEANUP=1
fi
trap '[[ "${CLEANUP}" -eq 1 ]] && rm -rf "${OUTPUT_DIR}"' EXIT
mkdir -p "${OUTPUT_DIR}"

if ! run_matrix "${MAIN_SYSPART}" "${REPO_ROOT}" "${OUTPUT_DIR}/main" "${VERBOSE}"; then
  echo "Main matrix setup failed" >&2
  exit 2
fi

if ! run_matrix "${CANDIDATE_SYSPART}" "${REPO_ROOT}" "${OUTPUT_DIR}/candidate" "${VERBOSE}"; then
  echo "Candidate matrix setup failed" >&2
  exit 2
fi

BINARY_COUNT=$(matrix_entries "${REPO_ROOT}/test/matrix/binaries.txt" | wc -l)
MODE_COUNT=$(matrix_entries "${REPO_ROOT}/test/matrix/modes.txt" | wc -l)
TOTAL=$((BINARY_COUNT * MODE_COUNT))

PASS=0
DIFF=0

for main_out in "${OUTPUT_DIR}/main"/*.out; do
  [[ -f "${main_out}" ]] || continue
  tag="$(basename "${main_out}" .out)"
  candidate_out="${OUTPUT_DIR}/candidate/${tag}.out"

  if [[ ! -f "${candidate_out}" ]]; then
    echo "  [SKIP] ${tag} (candidate analysis failed)"
  elif diff <(normalize_output "${main_out}") <(normalize_output "${candidate_out}") \
    > "${OUTPUT_DIR}/${tag}.diff" 2>&1; then
    [[ "${VERBOSE}" == "1" ]] && echo "  [OK] ${tag}"
    PASS=$((PASS + 1))
    rm -f "${OUTPUT_DIR}/${tag}.diff"
  else
    echo "  [DIFF] ${tag}"
    DIFF=$((DIFF + 1))
  fi
done

for candidate_out in "${OUTPUT_DIR}/candidate"/*.out; do
  [[ -f "${candidate_out}" ]] || continue
  tag="$(basename "${candidate_out}" .out)"
  if [[ ! -f "${OUTPUT_DIR}/main/${tag}.out" ]]; then
    echo "  [SKIP] ${tag} (main analysis failed)"
  fi
done

INVALID=$((TOTAL - PASS - DIFF))
echo ""
echo "  Match: ${PASS}  Diff: ${DIFF}  Invalid: ${INVALID}"

if [[ $((PASS + DIFF)) -eq 0 ]]; then
  echo "  No comparable results" >&2
  echo "  Outputs preserved in: ${OUTPUT_DIR}"
  trap - EXIT
  exit 2
fi

if [[ "${DIFF}" -gt 0 ]]; then
  echo "  Outputs preserved in: ${OUTPUT_DIR}"
  trap - EXIT
  exit 1
fi

exit 0
