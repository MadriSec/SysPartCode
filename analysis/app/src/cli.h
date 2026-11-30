#ifndef SYSPART_CLI_H
#define SYSPART_CLI_H

#include <string>
#include <vector>

namespace syspart_cli {

enum class Command {
    Callgraph,
    Syscalls,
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

    // Optional single-pass FCG sidecar output (for syscalls)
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
CliParseResult parseCli(int argc, char* argv[]);

} // namespace syspart_cli

#endif // SYSPART_CLI_H
