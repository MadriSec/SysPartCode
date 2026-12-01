# SysPart

SysPart is the implementation of **"SYSPART: Automated Temporal System Call Filtering for Binaries,"** published at the ACM Conference on Computer and Communications Security (CCS) 2023. Read the paper on the [ACM Digital Library](https://dl.acm.org/doi/10.1145/3576915.3623207).

This repository is intended for running and exploring the tool's functionality. To reproduce the results from the paper, use the [SysPartArtifact repository](https://github.com/vidyalakshmir/SysPartArtifact) instead.

The repository is updated with new features and bug fixes. For questions or issues, contact vrajagop@stevens.edu.

## Codebase Map & Component Documentation

Each functional unit in the repository has its own `README.md` detailing architecture, source files, inputs/outputs, CLI modes, and known quirks:

| Component | Path | What It Covers |
| --- | --- | --- |
| Analysis Subsystem | [analysis/README.md](analysis/README.md) | High-level architecture and end-to-end static/dynamic analysis data flow. |
| Core Analysis Engine | [analysis/app/README.md](analysis/app/README.md) | `syspart` & `loops` C++ engine (`cli`, `testSyspart`, `syspart`, `ipcallgraph`, `syspartUtility`, `loopanalysis`, `nonreturnAnalysis`, `nss`) and subcommand CLI reference. |
| Workflow & Helper Scripts | [analysis/app/src/scripts/README.md](analysis/app/src/scripts/README.md) | Unified post-processing CLI (`syspart_post.py`), scalable syscall pipelines (`compute_syscalls*.sh`), Pin parser, `findmain.sh`. |
| Dynamic Library Analysis | [analysis/app/src/dlanalysis/README.md](analysis/app/src/dlanalysis/README.md) | Static `dlopen`/`dlsym` VFA & symbol-to-library matching, Mermaid FCG tracer, and `LD_PRELOAD` / `LD_AUDIT` dynamic tracers. |
| Serving-Phase Loop Profiler | [analysis/app/src/pintool/README.md](analysis/app/src/pintool/README.md) | Intel Pin tool (`timeofouterloop.cpp`) and server workload scripts (`server_request_scripts/`). |
| External Tools | [analysis/tools/README.md](analysis/tools/README.md) | Egalito submodule build variants and Intel Pin 3.11 setup. |
| Enforcement Component | [enforcement/README.md](enforcement/README.md) | Seccomp-BPF skip-list filter generator (`seccomp.py`, `skip_list_filter.py`, `filter_template.c`) and Egalito binary rewriter (`sysenforce`). |
| Integration Tests | [test/Readme.md](test/Readme.md) | `hello`, `helloIndirect`, and `helloDynamic` test suite and runner. |

## What's New

### Scalable analysis

The latest version includes improved scalability for larger binaries, along with scripts that simplify and accelerate the analysis process. See [Compute system calls](#compute-system-calls) for the main workflow.

### Support for newer operating systems

SysPart has been upgraded from its original Ubuntu 18.04 environment. It has been successfully built on:

- Debian 13 (trixie)
- Debian 12 (bookworm)
- Ubuntu 22.04 LTS
- Ubuntu 24.04 LTS

See [Build the tool](#build-the-tool) for the appropriate build command.

## Requirements

- Linux ELF binaries running on the x86-64 architecture.
- ELF binaries with symbols are recommended for both applications and libraries. Stripped binaries are supported, but results such as the callgraph may be overapproximated.
- The tool was initially tested on Ubuntu 18.04 and has since been upgraded for newer Ubuntu and Debian versions.

## Capabilities

### Applications

- Create a callgraph for an application and its dependent libraries.
- Find system calls invoked by different functions.
- Find system calls reachable from any function or instruction.
- Produce targets of indirect calls.
- Print address-taken functions, noreturn functions, and loops.
- Resolve libraries and functions loaded with `dlopen()` and `dlsym()`.
- Resolve arguments passed to functions such as `execve()`.
- Enforce a system call filter at a program point.

### Server applications

- Determine where server initialization ends and the serving phase begins.
- Determine the system calls reachable from the serving phase.

## Setup

### Clone the repository

This repository uses Git submodules for benchmarking. You must have SSH access configured for [GitHub](https://github.com). See GitHub's [SSH key documentation](https://docs.github.com/en/authentication/connecting-to-github/using-ssh/adding-a-new-ssh-key-to-your-github-account) if needed.

Clone the repository and its submodules with:

```bash
git clone https://github.com/MadriSec/SysPartCode.git
cd SysPartCode
git checkout syspart-wogramma
git submodule update --init --recursive
```

### Install dependencies

```bash
sudo apt-get install make g++ libreadline-dev gdb lsb-release unzip libc6-dbg libstdc++6-7-dbg
sudo apt install libunwind-dev python3
```

### Build the tool

For the original environment, up to Ubuntu 18.04:

```bash
./build.sh
```

For newer Ubuntu and Debian versions:

```bash
./build_upgraded_egalito.sh
```

## Using SysPart

The commands below assume that the tool has been built successfully.

### Compute system calls

To generate a callgraph and compute the system calls reachable from a list of start functions:

```bash
cd analysis/app
src/scripts/compute_syscalls.sh $BINARY $OUT $STARTFILE --log
```

Where:

- `$BINARY` is the ELF binary to analyze.
- `$OUT` is the output directory.
- `$STARTFILE` contains one or more start functions.
- `--log` is optional and records paths from the start functions to system calls in `$OUT/logfile.txt`.

The script writes the callgraph and reachable system calls to separate files in the output directory. Run `src/scripts/compute_syscalls.sh --help` for details about the script and its output files.

This workflow does not produce results for dynamically loaded libraries. See [Dynamic library profiling](#dynamic-library-profiling).

### Generate a callgraph

Use static analysis to generate the interprocedural function call graph (FCG) of an application and its dependent libraries:

```bash
./syspart callgraph $BINARY --entry $MAIN -o callgraph.json
```

Here, `$BINARY` is the binary path, and `$MAIN` is the name or hex address (`0x...`) of the root function (defaults to `main`). By default, `callgraph` enables SysPart's indirect-call refinement (`--indirect refine`) and glibc NSS resolution, and writes a compact, deterministic JSON representation (`schema_version: 1`). Pass `--format text` for the 8-column edge listing, `--indirect at` for unrefined address-taken targets, or `--indirect none` (`-g`) for direct edges only.

### Subcommands & Post-Processing

`syspart` uses a subcommand-based CLI:

```bash
./syspart <command> <binary> [options]
```

| Command | Purpose | Key Options |
| --- | --- | --- |
| `callgraph` | Build and export the FCG (`json` default, or `text`). | `--entry`, `--entry-file`, `--all-entries`, `--module`, `--indirect`, `--no-nss`, `--dlsym-file`, `--format`, `-o` |
| `syscalls` | Compute reachable or direct system calls. | `--scope <reachable\|direct>`, `--func`, `--per-function`, `--save-callgraph`, `--format <text\|json>`, `-o` |
| `args` | Resolve concrete argument values passed to functions via backward VFA. | `--func` + `--arg` (`1..6`, register name, or `reg:<N>`), `--query <fn>:<arg>`, `--dlopen`, `--dlsym`, `--save-callgraph`, `--format` |
| `partition` | Compute temporal post-partition syscalls or instruction-level CFG reachability. | `--func`, `--addr <0xaddr>`, `--reachable-to <fn>`, `--save-callgraph`, `--format <json\|text>`, `-o` |

#### Shared analysis flags

| Option | Purpose |
| --- | --- |
| `-s, --entry <name\|0xaddr>` | Root function name or hex address (repeatable; defaults to `main`). |
| `--entry-file <path>` | File with root function names or hex addresses (one per line; relative paths supported). |
| `--all-entries` | Use all functions across all loaded modules as FCG roots. |
| `--module <name>` | Restrict roots (or direct syscalls) to a single module. |
| `--indirect <refine\|at\|none>` | Indirect edge model: `refine` (default, `-i`), unrefined `at`, or direct-only `none` (`-g`). |
| `--no-nss` | Disable glibc NSS backend resolution (enabled by default). |
| `--dlsym-file <path>` | Load extra `dlsym` libraries and symbols (4-column format) into the FCG. |
| `--save-callgraph <path>` | Export the constructed FCG in the same pass (supported on `syscalls`, `args`, `partition`). |
| `-o, --output <path>` | Write primary output to a file instead of `stdout`. |
| `-v, --verbose` | Enable verbose Egalito logging. |
| `-h, --help` | Print command-line help (`./syspart <command> --help` for details). |

#### Graph post-processing (`syspart_post.py`)

Pure graph queries run offline over the compact `callgraph.json` without re-invoking Egalito:

```bash
python3 src/scripts/syspart_post.py <subcommand> callgraph.json [options]
```

Supported subcommands: `syscalls` (with `--log` shortest-path tracing), `diff`, `aict`, `edges`, `trace`, `at-syscalls`, `path`, `module-syscalls`, `partition-size`, and `functions`. See [analysis/app/src/scripts/README.md](analysis/app/src/scripts/README.md) for usage details, and [Migrating from Legacy `-a` Modes](analysis/app/README.md#migrating-from-legacy--a-modes) for a mapping from old `-a <mode>` invocations.

### Dynamic library profiling

SysPart combines static and dynamic analysis to determine the names of libraries and functions loaded with `dlopen()` and `dlsym()`.

#### Configure `dlopen()` and `dlsym()` names

In the tested Ubuntu 18.04 and libc-2.27 environment, the functions are in `libdl.so` and are named `dlopen@@GLIBC_2.2.5` and `dlsym`. Check the names in your environment and update:

- `analysis/app/src/dlanalysis/dlopen.txt` with the `dlopen` function name.
- `analysis/app/src/dlanalysis/dlsym.txt` with the `dlsym` function name.

#### Static analysis

```bash
cd analysis/app/src/dlanalysis/static
./run_dlanalysis.sh $BINARY $OUTPUT_DIR
```

`$BINARY` is the binary name and `$OUTPUT_DIR` is the directory where results are stored.

This script uses value-flow analysis (VFA). It writes `dlopen_static.txt` and `dlsym_static.txt`. Each line contains the function that invokes `dlopen()` or `dlsym()`, the callsite address, and the resolved argument. For `dlopen()`, the first argument is the shared library name. For `dlsym()`, the second argument is the requested function name.

When values flowing into `dlsym()` are resolved but values flowing into `dlopen()` are not, heuristics search for system libraries exporting the resolved symbols. Potential matching libraries are written to `libraries_matching_syms.txt` in the output directory. By default, the search uses the paths listed in `analysis/app/src/dlanalysis/pathlist.txt`; add application-specific library directories to that file when needed.

#### Dynamic analysis

Dynamic analysis verifies the `dlopen()` and `dlsym()` arguments observed at runtime:

```bash
cd analysis/app/src/dlanalysis/dynamic/fninterposition
make
LD_PRELOAD=./libmydl.so $APP_RUN_COMMAND
```

`$APP_RUN_COMMAND` is the command used to run the application. If root permissions are required, use:

```bash
sudo LD_PRELOAD=./libmydl.so $APP_RUN_COMMAND
```

The run writes `output/fninterp_$pid.txt`, where `$pid` is the process ID. Process the results with:

```bash
./process_output.sh output/ $OUTPUT_FOLDER
```

This creates `fninter_dlopen.txt` and `fninterp_dlsym.txt` in `$OUTPUT_FOLDER`, containing the arguments passed to `dlopen()` and `dlsym()`. It also moves `fninterp_$pid.txt` files from `output/` to `$OUTPUT_FOLDER`.

### Serving-phase detection

SysPart determines a server's serving phase using static and dynamic analysis. Let `$OUTDIR` be the directory where the server's outputs are stored:

```bash
mkdir $OUTDIR/pin
```

#### Find all loops statically

Egalito statically analyzes the server binary and its dependent libraries. It disassembles the binary and extracts its control-flow graph (CFG). For each function, loops are identified with a worklist algorithm based on dominance.

```bash
cd analysis/app
./loops $BINARY > $OUTDIR/loops_output.out
grep -v '^FUNC' $OUTDIR/loops_output.out > $OUTDIR/loops.out
```

#### Find the dominant loop dynamically

Intel Pin determines the dominant loop: the top-level loop where the server spends the most time. The pintool uses the statically collected loop start and exit-node addresses to measure how much time each top-level loop encompasses for every process and thread.

Let `$COMMAND_TO_RUN_SERVER` be the command used to run the server. For example, a BIND server can be started with:

```bash
$BIND_BINARY -f -u bind
```

Set up the Pin environment, where `$base_dir` is the repository location:

```bash
cd analysis/tools
tar -xvf pin-3.11-97998-g7ecce2dac-gcc-linux.tar.gz
export PIN_ROOT="$base_dir/analysis/tools/pin-3.11-97998-g7ecce2dac-gcc-linux"
```

Run the pintool:

```bash
cd analysis/app/src/pintool
sudo $PIN_ROOT/pin -follow_execv -t obj-intel64/timeofouterloop.so -i $OUTDIR/loops.out -p $OUTDIR/pin/ -o pin.out -- $COMMAND_TO_RUN_SERVER
```

After about 30 seconds, stop the server process. You may be able to use `Ctrl+C`; otherwise use the server-specific stop command. For Httpd, for example:

```bash
sudo $HTTPD_BINARY -k graceful-stop
```

Stopping the server is essential for correct output. Finally, parse the results:

```bash
analysis/app/src/scripts/parse_pinout.sh $OUTDIR/pin
```

This produces `$OUTDIR/pin.out`, with one line for the serving phase of each server process or thread.

### Find system calls from `main()` and the main loop

To find system calls reachable from a program point at address `$addr` within function `$func`:

```bash
./syspart partition $BINARY --func $func --addr $addr -o partition.json
```

The JSON output contains `allowed_syscall_numbers` (for `skip_list_filter.py`), `allowed_syscalls`, `main_syscalls`, `filtered_syscalls`, `at_syscalls`, and `partition_size`. To extract the JSON array of allowed syscall numbers for the enforcement filter generator:

```bash
python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["allowed_syscall_numbers"]))' partition.json > syscalls.json
```

For legacy line-oriented output (`MAINLOOP`, `JSON [...]`, `MAIN`, `AT`, `PARTITION_SIZE`), pass `--format text`:

```bash
./syspart partition $BINARY --func $func --addr $addr --format text > syscalls.out

grep 'JSON' syscalls.out | awk '{print $2}' > syscalls.json
grep 'PARTITION_SIZE' syscalls.out | awk '{print $2}' > partition_size.out
grep -w 'MAIN' syscalls.out | awk '{print $2}' > main_syscalls.out
grep -w 'MAINLOOP' syscalls.out | awk '{print $2}' > mainloop_syscalls.out
```

To find system calls reachable from a specific function `$func`:

```bash
./syspart syscalls $BINARY --func $func
```

To emit per-function direct and reachable system calls as JSON for every function in the FCG:

```bash
./syspart syscalls $BINARY --per-function -o per_func_syscalls.json
```

### Enforce a system call filter

The [enforcement component](enforcement/README.md) creates a Seccomp-BPF filter containing the allowed system calls and inserts it at the partition boundary.

#### Generate the filter

```bash
cd enforcement/src/scripts
python3 skip_list_filter.py <syscalls_json_file> > ../filter/filter.c
cd ../filter
make
```

These commands create `sysfilter.so`, which contains the system call filter.

#### Insert the filter into a binary

Build the enforcement component and transform the binary at the partition boundary:

```bash
cd enforcement
make
./sysenforce $BINARY <func_name> <partition_addr> $OUTPUT_BINARY sysfilter.so install_filter
```

The `(<func_name>, <partition_addr>)` pairs come from `$OUTDIR/pin.out` and must match the values used to produce the JSON file containing the allowed system calls. The command produces `$OUTPUT_BINARY` with the filter installed by invoking `install_filter()` from `libsyspart.so` at the partition boundary.

Only one active filter is currently supported. See the [enforcement README](enforcement/README.md) for a complete example.

## Tests

Build and run the test suite with:

```bash
cd test
make
```

The tests cover symbol and library relationships in three small examples:

- `hello/` verifies that a direct call to `printHello` is linked to `libhello.so`, and that `libhello.so` is linked to `libstdc++.so.6`.
- `helloIndirect/` checks the same library chain while keeping the `printHello` link indirect.
- `helloDynamic/` runs the dynamic analysis helper and confirms that `dlsym_static.txt` contains `printHello` and `dlopen_static.txt` contains `libhello.so`.