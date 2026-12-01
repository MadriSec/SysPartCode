#ifndef SYSPART_CLI_H
#define SYSPART_CLI_H

#include <cstdint>
#include <string>
#include <vector>

namespace syspart_cli {

enum class Command {
    Callgraph,
    Syscalls,
    Args,
    Partition,
};

enum class RootMode {
    DefaultMain,
    Entries,
    EntryFile,
    AllEntries,
    Module,
};

enum class IndirectMode {
    Refine,
    AT,
    None,
};

enum class OutputFormat {
    Json,
    Text,
};

enum class SyscallScope {
    Reachable,
    Direct,
};

struct ArgQuery {
    std::string funcSpec;
    int regId = -1;
    std::string argLabel;
    bool isDlopenPreset = false;
    bool isDlsymPreset = false;
};

struct AnalysisConfig {
    Command command = Command::Callgraph;
    std::string binary;

    // Root selection
    RootMode rootMode = RootMode::DefaultMain;
    std::vector<std::string> entries;
    std::string entryFile;
    std::string moduleName;

    // FCG construction options
    IndirectMode indirectMode = IndirectMode::Refine;
    bool resolveNss = true;
    std::string dlsymFile;
    bool verbose = false;

    // Primary output
    OutputFormat format = OutputFormat::Json;
    std::string outputPath; // empty => stdout

    // Callgraph options
    bool includeDirectSyscalls = true;

    // Syscalls options
    SyscallScope syscallScope = SyscallScope::Reachable;
    std::vector<std::string> queryFuncs;
    bool perFunction = false;

    // Args options
    std::vector<ArgQuery> argQueries;

    // Partition options
    std::string partitionFunc;
    uint64_t partitionAddr = 0;
    std::string partitionAddrStr;
    std::string reachableToFunc; // non-empty => instruction-level reachability mode

    // Optional single-pass FCG sidecar output (for syscalls, args, partition)
    std::string saveCallgraphPath;
    OutputFormat saveCallgraphFormat = OutputFormat::Json;
    bool saveCallgraphDirectSyscalls = true;
};

struct CliParseResult {
    bool shouldRun = false;
    int exitCode = 0;
    AnalysisConfig config;
};

const char* indirectModeToString(IndirectMode mode);
void printTopLevelHelp(const char* progName);
void printCallgraphHelp(const char* progName);
void printSyscallsHelp(const char* progName);
void printArgsHelp(const char* progName);
void printPartitionHelp(const char* progName);
CliParseResult parseCli(int argc, char* argv[]);

} // namespace syspart_cli

#endif // SYSPART_CLI_H
