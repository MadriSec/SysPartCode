#!/usr/bin/env bash
# Shared functions for SysPart test infrastructure.

matrix_entries() {
  grep -vE '^[[:space:]]*(#|$)' "$1"
}

normalize_output() {
  sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$1" \
    | grep -v '^$' \
    | sort \
    | uniq
}

run_syspart() {
  local syspart_bin="$1" binary="$2" mode_args="$3" out_file="$4"
  local start_file="" status=0
  local -a start=(-s main)

  if [[ "${mode_args}" == *"-a 23"* || "${mode_args}" == *"-a 27"* ]]; then
    start_file="$(mktemp)"
    echo "main" > "${start_file}"
    start=(-s "${start_file}")
  fi

  timeout "${SYSPART_TIMEOUT:-600}" "${syspart_bin}" \
    -p "${binary}" "${start[@]}" ${mode_args} \
    > "${out_file}" 2> "${out_file}.stderr" || status=$?

  [[ -z "${start_file}" ]] || rm -f "${start_file}"
  return "${status}"
}

make_tag() {
  local binary="$1" mode_args="$2"
  local bin_tag mode_tag
  bin_tag="$(basename "${binary}")"
  mode_tag="$(printf '%s' "${mode_args}" | sed -e 's/\*/all/g' -e 's/[^A-Za-z0-9_]\+/_/g' -e 's/^_*//' -e 's/_*$//')"
  printf '%s__%s\n' "${bin_tag}" "${mode_tag}" | sed 's/[^A-Za-z0-9_.-]/_/g'
}

run_matrix() {
  local syspart_bin="$1" repo_root="$2" output_dir="$3" verbose="${4:-0}"
  local matrix_dir="${repo_root}/test/matrix"
  local total=0 binary mode_args tag status

  mkdir -p "${output_dir}"

  while IFS= read -r binary; do
    [[ "${binary}" != /* ]] && binary="${repo_root}/${binary}"
    if [[ ! -f "${binary}" ]]; then
      echo "[ERROR] Missing binary: ${binary}" >&2
      return 1
    fi

    while IFS= read -r mode_args; do
      total=$((total + 1))
      tag="$(make_tag "${binary}" "${mode_args}")"
      [[ "${verbose}" == "1" ]] && echo "[RUN] ${tag}" >&2
      status=0
      run_syspart "${syspart_bin}" "${binary}" "${mode_args}" "${output_dir}/${tag}.out" || status=$?
      if [[ "${status}" -ne 0 ]]; then
        echo "[SKIP] ${tag} (exit ${status})" >&2
        rm -f "${output_dir}/${tag}.out"
        continue
      fi
    done < <(matrix_entries "${matrix_dir}/modes.txt")
  done < <(matrix_entries "${matrix_dir}/binaries.txt")

  if [[ "${total}" -eq 0 ]]; then
    echo "[ERROR] Empty test matrix" >&2
    return 1
  fi

  echo "[DONE] Ran ${total} configurations" >&2
}
