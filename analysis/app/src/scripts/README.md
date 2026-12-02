# Analysis Orchestration & Post-Processing Scripts (`analysis/app/src/scripts`)

This directory contains the unified Python post-processing CLI for compact SysPart callgraph JSON, the end-to-end syscall pipeline wrapper, the Intel Pin loop parser, and a stripped-binary `main()` locator.

## Script Index

| Script | Language | Primary Role |
| --- | --- | --- |
| `syspart_post.py` | Python 3 | Unified zero-dependency post-processing CLI for compact `syspart callgraph` JSON (10 subcommands). |
| `compute_syscalls.sh` | Bash | End-to-end syscall pipeline: generates compact `callgraph.json` + sorted reachable `syscalls.txt` (supports `--all-entries`, `--log`, `--no-callgraph`; runnable from any directory). |
| `parse_pinout.sh` | Bash | Post-processes per-thread Pin output files to extract the dominant serving loop and concurrency model. |
| `findmain.sh` | Bash | Recovers the address of `main()` in stripped binaries via `__libc_start_main` relocation + `objdump`. |

---

## Detailed Component Reference

### 1. Unified Callgraph Post-Processing (`syspart_post.py`)

```bash
python3 analysis/app/src/scripts/syspart_post.py <subcommand> <callgraph.json|-> [options]
```

Operates directly on the compact JSON emitted by `syspart callgraph` (or `--save-callgraph`), using a virtual AT hub during BFS so queries run in `O(|V| + |E_compact|)` without expanding `|unresolved_icalls| x |global_at|` edges. All subcommands support `-f, --format text|json`, `-o, --output <path>`, and `-` for `stdin`.

| Subcommand | Purpose | Key Options |
| --- | --- | --- |
| `syscalls` | Reachable syscalls from roots, `--from`/`--entry`, `--from-file`/`--entry-file`, or `--all`/`--all-entries`. | `--log <path>` (shortest witness paths), `--from`/`--entry`, `--from-file`/`--entry-file`, `--all`, `--direct-only` |
| `diff` | Filtered syscalls: `syscalls(--from) - syscalls(--exclude)`. | `--from`/`--entry <fn>`, `--exclude <fn>`, `--direct-only` |
| `aict` | Average Indirect Call Target (overall + executable-only) and global AT count (safe on 0 indirect calls). | `-f text\|json` |
| `edges` | Export edges filtered by type or caller module. | `--type all\|direct\|indirect\|resolved\|unresolved`, `--module <name>`, `--no-expand-at` |
| `trace` | Trace direct-parent call paths from positional `<func>...` upward toward root (or export Mermaid diagram). | `<func> [<func> ...]`, `--stop-at-executable`, `-f text\|json\|mermaid` |
| `at-syscalls` | Direct syscalls reachable via direct edges from each function in `global_at`. | `-f text\|json` |
| `path` | Reachability check and shortest call path between `--from` and `--to`. | `--from`, `--to`, `--direct-only` |
| `module-syscalls` | Direct syscalls of a specific module (within the callgraph). | `--module <name>` |
| `partition-size` | Total instruction count across `--func` and all transitively reachable functions. | `--func <name>`, `--direct-only` |
| `functions` | List functions in the callgraph, optionally filtered by reachability (`--reachable`/`--from`), `--module`, or `--at-only`. | `--reachable`, `--from`/`--entry`, `--from-file`/`--entry-file`, `--direct-only`, `--module`, `--at-only` |

---

### 2. Syscall Extraction Pipeline (`compute_syscalls.sh`)

```bash
analysis/app/src/scripts/compute_syscalls.sh <BINARY> <OUT_DIR> [<START_FUNCS_FILE> | --all-entries] [--log] [--no-callgraph]
```

- Default: single-pass `./syspart syscalls` with `--save-callgraph "$OUT/callgraph.json"`, writing sorted reachable syscalls to `$OUT/syscalls.txt`.
- `--log`: runs `./syspart callgraph` then `syspart_post.py syscalls --log "$OUT/logfile.txt"` to record one shortest call path per reachable syscall.
- `--no-callgraph`: skips writing `callgraph.json` for fastest syscall-only runs (incompatible with `--log`).
- `--all-entries`: computes reachable syscalls across all functions in the binary and its loaded libraries.

---

### 3. Dynamic Profiling Helper (`parse_pinout.sh`)

```bash
analysis/app/src/scripts/parse_pinout.sh <OUTDIR>/pin
```

Iterates over per-thread Pin trace files (`<tid>_<pid>`) inside `<OUTDIR>/pin`:
- Picks the loop with the largest numeric duration (`sort -rn -k 1,1 | head -1`) for each thread/process.
- Looks up the function's start address in `<OUTDIR>/functions.out` (3rd column, matching `funcname`) to compute `(<funcname>+0x<rel_offset>)`.
- Appends `<funcname> <entry_hex> (<funcname>+0x<rel_offset>)` and the concurrency summary (single/multi-process, single/multi-threaded) to `<OUTDIR>/pin.out`.
- **Prerequisite:** `<OUTDIR>/functions.out` must exist (generated from `grep '^FUNC' loops_output.out > $OUTDIR/functions.out`).

---

### 4. Standalone Utility (`findmain.sh`)

```bash
analysis/app/src/scripts/findmain.sh <BINARY>
```

Finds the relocation entry for `__libc_start_main` via `readelf -r`, inspects the preceding instruction in `objdump -d` loading `%rdi`, and prints `0x<addr>` of `main()` (useful for stripped binaries where `--entry main` fails and `--entry 0x<addr>` is needed).
