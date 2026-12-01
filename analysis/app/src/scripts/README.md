# Analysis Orchestration & Post-Processing Scripts (`analysis/app/src/scripts`)

This directory contains shell and Python scripts that wrap `./syspart` for scalable syscall extraction, compress large call graphs, parse Intel Pin outputs, and perform quick ELF/syscall utility lookups.

> **Working Directory Note:** The `compute_syscalls*.sh` scripts invoke `./syspart` and `src/scripts/...` using relative paths, so they **must** be executed from `analysis/app/` (e.g., `cd analysis/app && src/scripts/compute_syscalls.sh ...`).

## Script Index

| Script | Language | Primary Role |
| --- | --- | --- |
| `syspart_post.py` | Python 3 | Unified zero-dependency post-processing CLI for compact `syspart callgraph` JSON (10 subcommands). |
| `compute_syscalls.sh` | Bash | Main scalable pipeline: generates compact `callgraph.json` + reachable syscalls (with optional `--log` shortest-path tracing). |
| `compute_syscalls_updated.sh` | Bash | Fast single-invocation C++ pipeline using `syspart syscalls --entry-file`. |
| `compute_syscalls_allfuncs.sh` | Bash | Computes syscalls reachable from **all** functions in the binary and its libraries (`syspart syscalls --all-entries`). |
| `parse_callgraph_to_json.py` | Python 3 | *(Legacy)* Streaming compressor for 8-column text callgraphs; superseded by native `syspart callgraph` JSON. |
| `getsyscalls.py` | Python 3 | *(Legacy)* BFS reachability over legacy `parse_callgraph_to_json.py` JSON; superseded by `syspart_post.py syscalls`. |
| `parse_pinout.sh` | Bash | Post-processes per-thread Pin output files to extract the dominant serving loop and concurrency model. |
| `findmain.sh` | Bash | Recovers the address of `main()` in stripped binaries via `__libc_start_main` relocation + `objdump`. |
| `convert_sysno_to_name.py` | Python 3 | Translates a file of x86-64 syscall numbers (one per line) into syscall names. |

---

## Detailed Component Reference

### 1. Unified Callgraph Post-Processing (`syspart_post.py`)

```bash
python3 src/scripts/syspart_post.py <subcommand> <callgraph.json|-> [options]
```

Operates directly on the compact JSON emitted by `syspart callgraph` (or `--save-callgraph`), using a virtual AT hub during BFS so queries run in `O(|V| + |E_compact|)` without expanding `|unresolved_icalls| x |global_at|` edges. All subcommands support `-f, --format text|json`, `-o, --output <path>`, and `-` for `stdin`.

| Subcommand | Purpose | Key Options |
| --- | --- | --- |
| `syscalls` | Reachable syscalls from roots, `--from`/`--entry`, `--from-file`/`--entry-file`, or `--all`/`--all-entries`. | `--log <path>` (shortest witness paths), `--from`/`--entry`, `--from-file`/`--entry-file`, `--all`, `--direct-only` |
| `diff` | Filtered syscalls: `syscalls(--from) - syscalls(--exclude)`. | `--from`/`--entry <fn>`, `--exclude <fn>`, `--direct-only` |
| `aict` | Average Indirect Call Target (overall + executable-only) and global AT count (safe on 0 indirect calls). | `-f text\|json` |
| `edges` | Export edges filtered by type or caller module. | `--type all\|direct\|indirect\|resolved\|unresolved`, `--module <name>`, `--no-expand-at` |
| `trace` | Trace direct-parent call paths from positional `<func>...` upward toward root, flagging AT and indirect callers. | `<func> [<func> ...]` |
| `at-syscalls` | Direct syscalls reachable via direct edges from each function in `global_at`. | `-f text\|json` |
| `path` | Reachability check and shortest call path between `--from` and `--to`. | `--from`, `--to`, `--direct-only` |
| `module-syscalls` | Direct syscalls of a specific module (within the callgraph). | `--module <name>` |
| `partition-size` | Total instruction count across `--func` and all transitively reachable functions. | `--func <name>`, `--direct-only` |
| `functions` | List functions in the callgraph, optionally filtered by `--module` or `--at-only`. | `--module`, `--at-only` |

---

### 2. Syscall Extraction Pipelines

#### `compute_syscalls.sh`
```bash
cd analysis/app
src/scripts/compute_syscalls.sh <BINARY> <OUT_DIR> <START_FUNCS_FILE> [--log]
```
- Without `--log`: runs a single pass `./syspart syscalls "$APP" --entry-file "$STARTFILE" --save-callgraph "$OUT/callgraph.json" -o "$OUT/syscalls.txt"`.
- With `--log`: runs `./syspart callgraph "$APP" --entry-file "$STARTFILE" -o "$OUT/callgraph.json"` followed by `python3 src/scripts/syspart_post.py syscalls "$OUT/callgraph.json" --log "$OUT/logfile.txt" > "$OUT/syscalls.txt"`.

#### `compute_syscalls_updated.sh`
```bash
cd analysis/app
src/scripts/compute_syscalls_updated.sh <BINARY> <OUT_DIR> <START_FUNCS_FILE>
```
Runs `./syspart syscalls "$APP" --entry-file "$STARTFILE" -o "$OUT/syscalls.txt"`. Faster when `callgraph.json` and `--log` path traces are not needed.

#### `compute_syscalls_allfuncs.sh`
```bash
cd analysis/app
src/scripts/compute_syscalls_allfuncs.sh <BINARY> <OUT_DIR>
```
Runs `./syspart syscalls "$APP" --all-entries -o "$OUT/syscalls.txt"`.

---

### 3. Legacy Callgraph Serialization & Reachability

*(Kept for backward compatibility with older workflows; prefer `syspart callgraph` JSON + `syspart_post.py` for new analyses.)*

#### `parse_callgraph_to_json.py`
```bash
python3 src/scripts/parse_callgraph_to_json.py <input_file_or_-> <output.json>
```
Reads 8-column `syspart` callgraph lines (`EDGE_TYPE caller_mod callsite caller_fn callee_addr callee_fn callee_mod caller_addr`) and writes a compact JSON schema:
```json
{
  "functions": [
    {"id": "func_1", "name": "...", "module": "...", "addr": "..."}
  ],
  "callee_groups": {
    "group_1": ["func_2", "func_3"]
  },
  "call_graph": [
    {"caller_id": "func_1", "callee_type": "group", "callee_ref": "group_1", "edge_type": "INDIRECT", "callsite": "..."},
    {"caller_id": "func_1", "callee_type": "individual", "callee_id": "func_4", "edge_type": "DIRECT", "callsite": "..."}
  ]
}
```
Any `(caller_fn, callsite)` callee set with `len > 1` appearing `>= 2` times (`min_group_occurrences=2`) is factored into `callee_groups`, massively shrinking output for large binaries with many unresolved indirect callsites.
- **Caveat:** Functions are keyed solely by `fn` name (`func_to_id[fn]`), so two distinct static functions sharing a name across modules will share one ID.

#### `getsyscalls.py`
```bash
python3 src/scripts/getsyscalls.py <callgraph.json> <syscalls_with_callsites.txt> <startfuncs_with_addr.txt> [--log <logfile.txt>]
```
Loads the callgraph into a `DirectedGraph` (nodes formatted as `<func_name>_<hex_addr>`), attaches `"syscall"` edges from `syscalls_with_callsites.txt`, and runs BFS from `startfuncs_with_addr.txt`. Prints each reachable syscall name to `stdout`; with `--log`, writes one shortest call path per reachable syscall to `<logfile.txt>`.
- **Quirk:** `main()` calls **both** `generate_callgraph(callgraphfile)` (text parser, silently skips JSON lines with `< 8` tokens) and `generate_callgraph_from_json(callgraphfile)` (strict JSON loader), so the input file must be valid JSON.

---

### 4. Dynamic Profiling Helper

#### `parse_pinout.sh`
```bash
analysis/app/src/scripts/parse_pinout.sh <OUTDIR>/pin
```
Iterates over per-thread Pin trace files (`<tid>_<pid>`) inside `<OUTDIR>/pin`:
- Picks the loop with the largest duration (`sort -r -k 1,1 | head -1`) for each thread/process.
- Looks up the function's start address in `<OUTDIR>/functions.out` (3rd column, matching `funcname`) to compute `(<funcname>+0x<rel_offset>)`.
- Appends `<funcname> <entry_hex> (<funcname>+0x<rel_offset>)` to `<OUTDIR>/pin.out`.
- Infers whether the server is single/multi-process and single/multi-threaded from the distinct `pid` and `tid` filenames.
- **Prerequisite & Quirk:** Expects `<OUTDIR>/functions.out` to exist (e.g., generated from `grep '^FUNC' loops_output.out > $OUTDIR/functions.out` — note column 3 of `FUNC <name> <hex_addr>` is the function's hex address). Also, only the single-process/single-threaded summary line is appended to `pin.out`; the other three concurrency messages print to `stdout`.

---

### 5. Standalone Utilities

#### `findmain.sh`
```bash
analysis/app/src/scripts/findmain.sh <BINARY>
```
Finds the relocation entry for `__libc_start_main` via `readelf -r`, inspects the preceding instruction in `objdump -d` loading `%rdi`, and extracts the address of `main()` (useful for stripped binaries where `--entry main` fails and `--entry 0x<addr>` is needed).

#### `convert_sysno_to_name.py`
```bash
python3 analysis/app/src/scripts/convert_sysno_to_name.py <syscall_numbers.txt>
```
Reads one decimal x86-64 syscall number per line from `<syscall_numbers.txt>` and prints the corresponding Linux x86-64 syscall name (covers 0–334, 424–435, and x32 512–547).
