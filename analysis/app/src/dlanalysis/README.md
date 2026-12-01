# Dynamic Library & Symbol Analysis (`analysis/app/src/dlanalysis`)

This component resolves shared libraries and symbols loaded dynamically at runtime via `dlopen()` and `dlsym()`. It combines **static value-flow analysis** (using `syspart args --dlopen` / `--dlsym`) with heuristic symbol-to-library matching, plus two **dynamic runtime tracers** (`LD_PRELOAD` interposition and `LD_AUDIT` dynamic-linker auditing) to verify observed loads.

## Directory Layout

```text
dlanalysis/
├── pathlist.txt                    # Library search directories for heuristic symbol matching
├── static/
│   ├── run_dlanalysis.sh           # Main single-pass static DL analysis pipeline
│   ├── generate_libnames.sh        # Enumerates unique *.so files under pathlist.txt
│   └── match_libs_with_syms.sh     # Matches resolved dlsym() names against exported symbols
└── dynamic/
    ├── fninterposition/            # LD_PRELOAD wrapper (libmydl.so) for dlopen/dlsym
    │   ├── libmydl.c
    │   ├── Makefile
    │   └── process_output.sh
    └── ldaudit/                    # LD_AUDIT tracer (libaudit.so) with libunwind stack traces
        ├── dynamictrack.c
        ├── getstacktrace.c
        ├── Makefile
        └── process_output.sh
```

---

## Configuration Files

- **`pathlist.txt`:** Newline-separated directories scanned by `generate_libnames.sh` (defaults to `/lib/x86_64-linux-gnu`). Add application plugin directories here if `dlopen()` arguments cannot be statically resolved.

---

## 1. Static Analysis (`static/`)

### Main Pipeline — `run_dlanalysis.sh`

```bash
analysis/app/src/dlanalysis/static/run_dlanalysis.sh <BINARY> <OUTPUT_DIR>
```

Step-by-step workflow:
1. Runs a single-pass backward interprocedural VFA (`./syspart args <BINARY> --dlopen --dlsym --no-nss --format json -o <OUTPUT_DIR>/dl_args.json`), automatically resolving libc's `dlopen` (arg 1 / `%rdi`) and `dlsym` (arg 2 / `%rsi`) symbols.
2. Extracts `<OUTPUT_DIR>/dlopen_static.txt`, `<OUTPUT_DIR>/dlsym_static.txt`, and tabular `<OUTPUT_DIR>/dlopen_args.txt` / `<OUTPUT_DIR>/dlsym_args.txt` directly from `dl_args.json`.
3. Runs `generate_libnames.sh` -> scans directories in `../pathlist.txt` for `*.so` files and writes `<OUTPUT_DIR>/all_libs.txt` and deduplicated `<OUTPUT_DIR>/unique_libs.txt`.
4. Runs `match_libs_with_syms.sh` on `dlsym_args.txt`: for every resolved symbol (skipping `UNKNOWN` and `NULL`), checks each `.so` in `<OUTPUT_DIR>/unique_libs.txt` via `readelf -s` and writes matches (`<caller_func> <callsite_addr> <sym> <lib_path>`) to `<OUTPUT_DIR>/libraries_matching_syms.txt`.

> **Feeding Results Back into SysPart:** The 4-column format of `libraries_matching_syms.txt` (`caller_fn callsite_hex_addr sym lib_path`) can be passed to any FCG-building subcommand via `--dlsym-file <file>`, e.g. `./syspart syscalls <BINARY> --dlsym-file <file>` or `./syspart callgraph <BINARY> --dlsym-file <file>`.

### Visualizing `dlopen`/`dlsym` Call Paths (Mermaid)

To render a Mermaid `graph LR` diagram tracing `dlopen` / `dlsym` back to `module-(executable)`, use `syspart_post.py trace`:

```bash
python3 analysis/app/src/scripts/syspart_post.py trace callgraph.json dlopen dlsym --stop-at-executable -f mermaid
```

---

## 2. Dynamic Analysis (`dynamic/`)

### Option A: `LD_PRELOAD` Function Interposition (`dynamic/fninterposition/`)

Intercepts `dlopen()` and `dlsym()` directly via `libmydl.so` (which resolves the real functions using glibc's internal `_dl_sym(RTLD_NEXT, ...)` to avoid infinite recursion on `dlsym`).

```bash
cd analysis/app/src/dlanalysis/dynamic/fninterposition
make
mkdir -p output
LD_PRELOAD=$PWD/libmydl.so <APP_RUN_COMMAND>
./process_output.sh output/ <OUTPUT_FOLDER>
```

- **Runtime Output:** Constructor opens `output/fninterp_<pid>.txt` (relative to the target process's working directory!). Logs `mydlopen (<filename>) : <ret_addr>(<handle>)` and `mydlsym (<name>) (<handle>) : <ret_addr>(<addr>)`.
- **Post-Processing (`process_output.sh`):** Extracts unique library names into `<OUTPUT_FOLDER>/fninterp_dlopen.txt`, unique symbol names into `<OUTPUT_FOLDER>/fninterp_dlsym.txt`, and moves `fninterp_*.txt` into `<OUTPUT_FOLDER>`.
- **Quirks:**
  - The `output/` directory must exist in the working directory of the launched application, otherwise `fopen()` returns `NULL` and `fprintf()` segfaults.
  - `Makefile`'s `clean` target says `rm libmydl` instead of `rm -f libmydl.so`.
  - `_dl_sym` is a private glibc symbol and may be unavailable on newer glibc versions (use `ldaudit/` as an alternative).

### Option B: `LD_AUDIT` Dynamic Linker Auditing (`dynamic/ldaudit/`)

Uses glibc's standard rtld-audit interface (`<link.h>`) plus `libunwind` stack traces (`getstacktrace.c`) to trace shared object searches, loads, and `dlsym` symbol bindings without overriding `dlopen`/`dlsym`.

```bash
cd analysis/app/src/dlanalysis/dynamic/ldaudit
make                 # requires libunwind-dev; builds libaudit.so
mkdir -p output
LD_AUDIT=$PWD/libaudit.so <APP_RUN_COMMAND>
./process_output.sh <OUTPUT_FOLDER>
```

- **Audit Callbacks (`dynamictrack.c`):**
  - `la_version`: opens `output/ldout_<pid>.txt` and returns `LAV_CURRENT`.
  - `la_preinit`: marks the boundary between startup (`before`) and runtime (`after`) dynamic loads.
  - `la_objsearch` / `la_objopen`: logs every searched/loaded shared object with its `cookie` and a `libunwind` stack trace (`show_backtrace`).
  - `la_symbind64`: logs bindings where `*flags == LA_SYMB_DLSYM` along with `symname`, `refcook`, `defcook`, and stack trace.
- **Post-Processing (`process_output.sh`):** Parses every `output/*.txt` after `la_preinit`, matches `la_objopen()` cookies to `defcook` in `la_symbind64()` entries, prints `<lib> <sym>` pairs to `stdout`, and moves raw logs to `<OUTPUT_FOLDER>`.
- **Quirk:** Like `fninterposition`, `output/` must exist before running the target binary.
