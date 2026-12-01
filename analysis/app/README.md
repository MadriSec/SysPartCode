# Core Analysis Engine (`analysis/app`)

This component builds the two core C++ static analysis executables — **`syspart`** and **`loops`** — on top of Egalito (`libegalito.so`). It implements interprocedural function call graph (FCG) construction, indirect-call target resolution, address-taken (AT) function pruning, glibc NSS backend resolution, non-return function analysis, natural loop detection, and temporal system call reachability.

## Subcomponents

- [src/scripts/README.md](src/scripts/README.md) — Scalable syscall pipelines, JSON callgraph serializer, BFS reachability, Pin parser.
- [src/dlanalysis/README.md](src/dlanalysis/README.md) — Static & dynamic `dlopen()`/`dlsym()` argument resolution.
- [src/pintool/README.md](src/pintool/README.md) — Intel Pin serving-phase loop profiler and server workload generators.

## Build Targets (`Makefile`)

Running `make` in `analysis/app/` produces two binaries in `build_x86_64/` and symlinks them into `analysis/app/`:

| Binary | Entry Point | Linked Sources | Purpose |
| --- | --- | --- | --- |
| `./syspart` | `src/testSyspart.cpp` | `cli.cpp`, `syspart.cpp`, `ipcallgraph.cpp`, `syspartUtility.cpp`, `loopanalysis.cpp`, `nonreturnAnalysis.cpp`, `nss.cpp` | Main static analysis CLI (`callgraph`, `syscalls`, `args`, `partition`). |
| `./loops` | `src/testLoops.cpp` | `loopanalysis.cpp` | Detects natural loops across all modules/functions and outputs loop headers, tails, and exit blocks for the Pin profiler. |

### Standalone Files in `analysis/app/`

- `merge_traces.py` — Small ad-hoc Python utility that iterates over regular files in the current directory and writes a `merged_output.txt` (skips line 1, moves line 2 to the end, strips last 2 lines). **Caution:** Line 17 calls `ref_file.writelines(content)` on a file opened in `'r'` mode, which will raise `io.UnsupportedOperation: not writable` if executed as-is.
- `dlopen_static.txt` — Empty placeholder file.

---

## C++ Module Breakdown (`src/`)

### 1. CLI Driver & Parser — `cli.h`, `cli.cpp`, `testSyspart.cpp`

`cli.cpp` parses subcommands and options with POSIX/GNU `getopt_long` (zero external dependencies) and validates all arguments **fail-fast** before Egalito parses the ELF binary (exiting with status `2` on usage errors and writing diagnostics to `stderr`). `testSyspart.cpp` is a thin driver that invokes `parseCli()`, initializes `EgalitoInterface` with shared library parsing (`egalito.parse(binary, true)`), runs `ResolvePLTPass` and `CollapsePLTPass`, populates the syscall table (`populateSyscallMap()`), and dispatches to the selected subcommand. Total elapsed time is printed to `stderr`.

#### Subcommands

```text
./syspart <command> <binary> [options]
```

| Subcommand | Method Called | Behavior & Output |
| --- | --- | --- |
| `callgraph` | `Syspart::runCallgraph` | Builds the FCG via `buildCallGraph()` and exports compact deterministic JSON (`schema_version: 1`, default) or 8-column text (`--format text`). |
| `syscalls` | `Syspart::runSyscalls` | Computes reachable syscalls (`--scope reachable`, default, using `findDerived4()`) or direct syscalls (`--scope direct`). Supports `--func` (repeatable), `--per-function` JSON, `--format text\|json`, and single-pass `--save-callgraph`. |
| `args` | `Syspart::runArgs` | Backward interprocedural VFA for concrete argument values at callsites of target functions. Supports `--func` + `--arg` (`1..6` ABI positions, register names like `rdi`/`rsi`, or explicit `reg:<N>`), repeatable `--query <fn>:<arg>`, `--dlopen` / `--dlsym` presets, `--format text\|json`, and `--save-callgraph`. |
| `partition` | `Syspart::runPartition` | Temporal partitioning at `(--func, --addr)`: runs `NonReturnAnalysis`, computes post-partition syscalls (forward CFG + returning non-thread callers + `.fini`), and outputs structured JSON (default) or legacy text (`--format text`). With `--reachable-to <fn>`, checks instruction-level CFG/callgraph reachability instead. Supports `--save-callgraph`. |

#### Shared Flags

| Flag | Default / Values | Behavior |
| --- | --- | --- |
| `-s, --entry <name\|0xaddr>` | `main` | Root function name or hex address (repeatable). |
| `--entry-file <path>` | *(none)* | File containing root function names or hex addresses (one per line; relative or absolute path). |
| `--all-entries` | `false` | Use all functions across all loaded modules as FCG roots. |
| `--module <name>` | *(none)* | Root on (or filter direct syscalls to) a single module (exact match or `module-<name>` match). |
| `--indirect <mode>` | `refine` | Indirect edge model: `refine` (AT pruning + iterative backward VFA; alias `-i`/`--refine`), `at` (unrefined global AT list), or `none` (direct edges only; alias `-g`/`--direct-only`). |
| `--no-nss` | NSS enabled | Disables glibc NSS backend resolution. |
| `--dlsym-file <path>` | *(none)* | Reads 4-column records (`caller_fn callsite_hex_addr sym lib_path`), loads extra libraries via `setup->addExtraLibraries()`, re-resolves PLTs, and adds resolved symbols/vtables into the FCG before refinement. |
| `--save-callgraph <path>` | *(none)* | Exports the constructed FCG in the same pass (`syscalls`, `args`, `partition`). Controlled by `--callgraph-format <json\|text>` and `--no-json-syscalls`. |
| `-f, --format <fmt>` | per-command | Output format (`json` or `text`). |
| `-o, --output <path>` | `stdout` | Write primary output to file. |
| `-v, --verbose` | `false` | Enables Egalito verbose logging. |

#### Compact Callgraph JSON Schema (`schema_version: 1`)

Instead of materializing `|unresolved_icalls| x |global_at|` duplicate edges, `writeCallGraphJson()` assigns deterministic dense integer IDs `0..N-1` (sorted by `(module, addr, name)`) and factors unresolved indirect edges through a shared `"global_at"` target list:

```json
{
  "schema_version": 1,
  "binary": "...",
  "indirect_mode": "refine",
  "nss": true,
  "roots": [0],
  "functions": [
    {"id": 0, "name": "main", "module": "module-(executable)", "addr": "0x401100", "instr_count": 42, "is_at": false, "direct_syscalls": ["write"]}
  ],
  "global_at": [12, 45],
  "edges": [
    {"caller": 0, "callsite": "0x401120", "type": "DIRECT", "callee": 1},
    {"caller": 0, "callsite": "0x401130", "type": "INDIRECT_RESOLVED", "callee": 2},
    {"caller": 0, "callsite": "0x401140", "type": "INDIRECT", "target": "global_at"}
  ]
}
```

Offline graph post-processing queries (`syscalls`, `diff`, `aict`, `edges`, `trace`, `at-syscalls`, `path`, `module-syscalls`, `partition-size`, `functions`) operate directly on this JSON via [`src/scripts/syspart_post.py`](src/scripts/README.md).

#### Migrating from Legacy `-a` Modes

*(For `syspart_post.py` commands below, first generate `cg.json` with `./syspart callgraph <bin> -o cg.json` or `--save-callgraph cg.json`. Legacy flags: `-p <bin>` -> positional `<bin>`, `-s <fn>` -> `--entry <fn>`, `-i` -> `--indirect refine` [default], `-g` -> `--indirect none`, `-l` -> `-v`, `-t` TypeArmor -> removed.)*

| Legacy `-a` | Equivalent New Usage |
| --- | --- |
| `1` | `./syspart callgraph <bin> --format text` (or default compact JSON) |
| `2,<addr>,<fn>` | `./syspart partition <bin> --func <fn> --addr <addr> [--format text]` |
| `3,<fn>` | `syspart_post.py diff cg.json --from main --exclude <fn>` |
| `4` | `syspart_post.py functions cg.json --at-only` *(per-instruction AT sites deferred)* |
| `5` | `syspart_post.py aict cg.json` |
| `6,<fn>,<reg>` | `./syspart args <bin> --func <fn> --arg <1..6\|name\|reg:<reg>>` |
| `7,<fn>` / `7,*` | `./syspart syscalls <bin> --func <fn>` / `./syspart syscalls <bin> --per-function` |
| `8` | Removed (use `--dlsym-file <file>`) |
| `9` | `syspart_post.py edges cg.json --type indirect` |
| `10,<fn>` | `syspart_post.py trace cg.json <fn>` |
| `11,<addr>,<f1>,<f2>` | `./syspart partition <bin> --func <f1> --addr <addr> --reachable-to <f2>` |
| `12,<file>` | `./syspart syscalls <bin> --dlsym-file <file>` *(also valid on `callgraph`, `args`, `partition`)* |
| `13` | Deferred (noreturn analysis still runs automatically in `partition`) |
| `14` | `syspart_post.py at-syscalls cg.json` |
| `15,<f1>,<f2>` | `syspart_post.py path cg.json --from <f1> --to <f2>` |
| `16,<mod>` | `./syspart syscalls <bin> --scope direct --module <mod>` or `syspart_post.py module-syscalls cg.json --module <mod>` |
| `17,<mod>` | `./syspart callgraph <bin> --module <mod>` |
| `18,<fn>` | `syspart_post.py partition-size cg.json --func <fn>` |
| `19` | `syspart_post.py trace cg.json pthread_create` + `./syspart args <bin> --func pthread_create --arg 3` *(combined report deferred)* |
| `20` | Removed (duplicate of `25`; use `syspart_post.py functions cg.json`) |
| `21` / `22` | `./syspart args <bin> --dlopen` / `./syspart args <bin> --dlsym` |
| `23` (with `-s /file`) | `./syspart callgraph <bin> --entry-file <file> [--format text]` |
| `24` | `./syspart syscalls <bin> --scope direct` |
| `25` | `syspart_post.py functions cg.json` (from `callgraph --all-entries`) |
| `26,<fn>` | Deferred (use `objdump -d`) |
| `27` (with `-s /file`) | `./syspart syscalls <bin> --entry-file <file>` |
| `28` | `./syspart syscalls <bin> --all-entries` |
| `100,<f1>,<r1>,<f2>,<r2>` | `./syspart args <bin> --query <f1>:reg:<r1> --query <f2>:reg:<r2> --save-callgraph cg.json` |

---

### 2. Core Orchestrator & Syscall Reachability — `syspart.h`, `syspart.cpp`

`class Syspart` owns an `IPCallGraph`, maps `IPCallGraphNode*` -> `SysNode*`, and resolves syscall numbers to names.

- **Shared FCG Builder (`buildCallGraph`):** Unified entry point driven by `AnalysisConfig`. Resolves roots (`--entry`, `--entry-file`, `--all-entries`, `--module`), runs NSS resolution (unless `--no-nss`), loads optional `--dlsym-file` extra libraries/symbols with PLT re-resolution, and runs `IPCallGraph::generate()` or `generateDirectCallGraph()`.
- **Syscall Name Mapping (`populateSyscallMap`):** Parses `#define __NR_<name> <num>` from `/usr/include/asm-generic/unistd.h` and `/usr/include/x86_64-linux-gnu/asm/unistd_64.h`, falling back to `populateDefaultSyscalls()` (hardcoded x86-64 table up to 547).
- **Direct Syscall Extraction (`findDirectSyscalls`):** Runs Egalito's `FindSyscalls` pass on every function in `ip_callgraph.nodeMap`, recording direct syscalls in `SysNode::direct_syscalls`, `SysNode::syscallMap` (per-instruction), and a `bitset<600>` in `syscall_info[s]`.
- **Derived Syscall Propagation (`findDerived4`):** Iterative fixed-point OR of `bitset<600>` over `nodeMap` until convergence (sharing `globalATList` via `allATListPtr`). Used uniformly by both `syscalls` and `partition`.
- **Temporal Partitioning (`runPartition`, `findSyscallsAccessible`, `findFunctionsReachable`):**
  - Identifies `pthread_create` thread entry functions (`getThreadStartFunction` -> traces 3rd arg `RDX` via `find_thread_function`).
  - Starting at `(func_name, addr)`, collects syscalls from all CFG blocks forward-reachable from `addr`'s block (note: starts from **forward successors** of `start_bl`, not instructions inside `start_bl` itself).
  - If `cur_func->returns()` and `cur_func` is not a thread entry function, pushes every parent callsite `(parent_node, callsite_addr)` onto the worklist so post-return syscalls are included.
  - Unions with `.fini` / `.fini_array` / `.dtors` / `_fini` syscalls (`getSyscallsofFini`).

---

### 3. Interprocedural Call Graph & Refinement — `ipcallgraph.h`, `ipcallgraph.cpp`

Builds a callsite-aware interprocedural call graph across the executable and all loaded shared libraries.

#### Key Classes

- **`ChildListManager`:** Hash-consing flyweight cache (`unordered_map<vector<IPCallGraphNode*>, shared_ptr<const vector<IPCallGraphNode*>>>`). Dramatically reduces memory when thousands of unresolved indirect callsites share the same `globalATList` target vector.
- **`IPCallGraphNode`:** Stores a `Function*`, `direct_children` & `indirect_children` (keyed by callsite address), `parent` & `parentType` (`true`=direct, `false`=indirect), `indirectCalls` sites, `ATFunctions` (address-taken targets per instruction), `icallResolved` flags, and `atreturns` (AT functions returned via `RAX`).
- **`IPCallGraph`:** Main builder and query interface.

#### `IPCallGraph::generate()` Pipeline

1. **`checkForSymbols()`:** Records which modules have a non-null `.symtab` (`modulesWithSymbols`).
2. **`findData()`:** Scans all regions/data sections; registers functions referenced in `.preinit_array`, `.init_array`, `.ctors`, `_init` (`initFuncs`) and `.fini`, `.fini_array`, `.dtors`, `_fini` (`finiFuncs`) as additional `functionRoots`.
3. **Direct Edge Discovery (`findDirectEdges`):** Worklist BFS over `functionRoots` inspecting `ControlFlowInstruction` targets (local `Function*`, `PLTTrampoline*`, or inter-function `Instruction*`).
4. **Address-Taken & Indirect-Site Discovery (`findATList`):** Worklist over all reachable functions:
   - Inspects `LinkedInstruction` and `DataLinkedControlFlowInstruction`.
   - Direct code references to a `Function*` or `PLTTrampoline*` are added as AT roots; if `-i` is enabled, **`forwardDataFlow()`** (`searchDownDef`) traces the function pointer forward through registers, memory (`MemUse`), calls (`handleArgumentFnPtr`), and returns (`handleReturnInstruction`). If the pointer only reaches resolved/direct uses (or directly resolves an indirect callsite via `handleIcallOrIjump`), it is **pruned** from `globalATList`.
   - References to a `DataSection*` (skipping `MOV`/`CMP` stores to memory) invoke `parseData()` (precise global-variable bounds when the module has symbols) or `parseDataWithNoSymbols()` (conservative scan of all reachable data sections when stripped).
   - Records `IndirectCallInstruction`, non-jump-table `IndirectJumpInstruction`, and `DataLinkedControlFlowInstruction` as indirect callsites.
5. **Iterative Backward Indirect-Call Resolution (if `-i`):** Instantiates `SyspartUtility(program, this, 1)` and loops `findIndirectCallTargets()` over `nodeMap` until a fixed point (no new callsites resolved).
6. **Fallback Indirect Edges (`generateIndirectEdges`):** Any unresolved indirect callsite receives `allAT` (all `globalATList` nodes).

#### Callgraph Output Format (`printCallGraphWithCallsites`)

Each line has 8 whitespace-separated fields:
```text
<EDGE_TYPE> <caller_module> <callsite_hex> <caller_fn> <callee_hex_addr> <callee_fn> <callee_module> <caller_hex_addr>
```
Where `<EDGE_TYPE>` is `DIRECT`, `INDIRECT`, or `INDIRECT_RESOLVED`.

*(Note: `writeCallgraphToBinaryFile()` / `buildCallgraphFromBinaryFile()` implement an experimental binary serialization format.)*

---

### 4. Backward Value-Flow & Indirect Call Target Resolution — `syspartUtility.h`, `syspartUtility.cpp`

`class SyspartUtility` performs backward interprocedural register/memory value-flow analysis using Egalito's `DataFlow` / `UseDef` working sets, bounded by `MAX_ITER = 100` recursion depth and memoized via `found_results` (`Inter_result`) and `found_state_results` (`Intra_result`).

- **`UDResult`:** `{ type, addr, desc, func }` where `type` is:
  - `0` — Unknown / unresolvable
  - `1` — Concrete constant or resolved address (e.g., RIP-relative constant or function address)
  - `2` — Dereferenced address (`val(0x...)`)
  - `3` — Complex symbolic expression (`a + b`, `val(base + 0xoff)`)
- **Analysis Modes (`analysisType`):**
  - `0` (Argument resolution, `syspart args`): Prints `FUNC <callee> CALLINGFN <caller> CALLINGADDR <hex>`, each unique `UDResult` (`TYPE ... ADDRESS ... DESC ... FUNC ... MODULE ...`), safely reads a NUL-terminated string from `.rodata` if `tr.addr` lies within `.rodata` (emitting `SYM <str>`), and ends with `END`; also captures structured `ArgCallsiteResult` records for `--format json`.
  - `1` (Indirect call target resolution, `--indirect refine`): Resolves register-indirect `call`/`jmp` instructions via `findRegDef()` (also handling callee return values via `IPCallGraphNode::getATReturn()`). If **all** resolved `UDResult`s are known function addresses (`type == 1`, neither unknown nor global), marks the callsite resolved and adds edges. Tracks `FPath` so subsequent fixed-point iterations only re-analyze callsites whose backward slice includes a newly resolved function. Memory-operand indirect calls compute the address expression but currently push an unknown target so they remain unresolved.
- **x86-64 Argument & Register Mapping (`syspart args --arg`):**
  - Positional ABI arguments `1`–`6` map to `1`=`RDI` (7), `2`=`RSI` (6), `3`=`RDX` (2), `4`=`RCX` (1), `5`=`R8` (8), `6`=`R9` (9).
  - Register names (`rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`, `rax`, `rbx`, `rsp`, `rbp`, `r10`–`r15`) are accepted case-insensitively.
  - Raw Egalito physical register IDs can be passed explicitly as `reg:<N>` (e.g., `reg:7` for `RDI`).
- **`matchLoadMemoryToStores()`:** Performs backward intra-procedural CFG traversal from a memory load to find the nearest reaching store `UDState`s matching the same `MemLocation`.

---

### 5. Natural Loop Detection — `loopanalysis.h`, `loopanalysis.cpp`, `testLoops.cpp`

`class LoopAnalysis` builds an Egalito `ControlFlowGraph` per function, computes block dominators via an iterative worklist intersection algorithm, identifies back-edges `(tail -> header)` where `header ∈ dom(tail)`, and computes each natural loop body (`naturalLoops`) and exit blocks (`exitBlocks`). Multiple back-edges to the same header are merged into one `Loop` keyed by `(entry_addr, module)`.

- **`./loops <binary>` (`testLoops.cpp`):** Runs `detectLoops` on every function of every module, prints `FUNC <name> <hex_addr>` lines during traversal, then calls `printLoops()`:
  ```text
  <resolved_library_path> <entry_hex> <num_tails> <tail1_last_instr_hex ...> <num_exits> <exit1_hex ...> <func_name>
  ```
  Filter out `^FUNC` lines before passing to the Pin tool (`grep -v '^FUNC' loops_output.out > loops.out`).
- **`findNonLoopParent(func, loop)`:** Used by `enforcement/src/syspart_enforce.cpp` to find CFG predecessors of the loop header that lie outside `loopBody` (for safe filter injection before the loop).

---

### 6. Non-Return Analysis — `nonreturnAnalysis.h`, `nonreturnAnalysis.cpp`

`class NonReturnAnalysis` runs a program-wide fixed-point pass over all modules/functions to identify functions that never return to their caller (improving temporal partitioning precision in `syspart partition`).

- **Seed List (`knownList`):** `exit`, `_exit`, `abort`, `__libc_fatal`, `__assert_fail`, `__stack_chk_fail`, `__malloc_assert`, `_dl_signal_error`, `__cxa_throw`, and four `libstdc++` throw helpers.
- **Algorithm:** For each function CFG, `isNonReturn()` recursively checks if every control-flow path either hits a non-returning call/jump or loops (cycle returns `-1` and does not taint `ret`); any block with no forward links returns `0` (returning). Functions where `isNonReturn == 1` are marked `func->setNonreturn()`, repeating until no new non-returning functions are discovered.

---

### 7. glibc NSS Resolution — `nss.h`, `nss.cpp`

Adapted from Brown University's Sysfilter (`NSSFuncsPass : public ChunkPass`). Because glibc's Name Service Switch (`getpwnam`, `gethostbyname`, etc.) dynamically `dlopen`s `libnss_<backend>.so.2` at runtime, static callgraphs would otherwise miss NSS syscalls.

- **Configuration:** Reads `/etc/nsswitch.conf` (via `ConductorFilesystem`) and discovers installed `libnss_*.so*` backends in `$USER_LIBRARY_PATH` (colon-separated) or default system library paths (`/lib/x86_64-linux-gnu`, `/usr/lib`, `/lib64`, `/usr/lib64`, `/usr/local/musl/lib`).
- **Callgraph Wiring (`IPCallGraph::resolveNss` & `addNssEdges`):** Scans each module's `ExternalSymbolList` against ~84 known glibc NSS APIs (`setupFuncs()`), adds needed `libnss_<backend>.so.2` dependencies to libc via `ElfDynamic`, re-parses libraries and PLTs, seeds `_nss_<backend>_<sym>` (or `..._r`) as FCG roots, and adds direct call edges from callers of the glibc NSS function to the resolved NSS backend functions.

---

## Known Quirks & Notes

1. **`findSyscallsAccessible` starts after `start_bl`:** `syspart partition` collects syscalls starting from the CFG successors of the block containing `--addr`, not earlier instructions inside that same block.
2. **Egalito extra library module naming:** Libraries added via `--dlsym-file` are named `module-(extra)-<fullpath>` by Egalito's `ConductorSetup::addExtraLibraries()`.
3. **Debug symbols for glibc (`libc6-dbg`):** Binaries using versioned glibc symbols (e.g., `dlopen`/`dlsym`) may require `libc6-dbg` installed (or `EGALITO_SYSROOT`) for accurate symbol resolution.
