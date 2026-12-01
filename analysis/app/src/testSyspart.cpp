#include <cerrno>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "cli.h"
#include "syspart.h"
#include "conductor/interface.h"
#include "conductor/setup.h"
#include "pass/collapseplt.h"
#include "pass/resolveplt.h"

namespace {
bool checkOutputPathWritable(const std::string& path)
{
    if(path.empty()) return true;
    struct stat st{};
    if(stat(path.c_str(), &st) == 0)
    {
        if(S_ISDIR(st.st_mode))
        {
            std::cerr << "Error: output path '" << path << "' is a directory\n";
            return false;
        }
        if(access(path.c_str(), W_OK) != 0)
        {
            std::cerr << "Error: cannot write to '" << path << "': " << std::strerror(errno) << "\n";
            return false;
        }
        return true;
    }
    size_t slash = path.find_last_of('/');
    std::string dir = (slash == std::string::npos) ? "." : (slash == 0 ? "/" : path.substr(0, slash));
    if(access(dir.c_str(), W_OK | X_OK) != 0)
    {
        std::cerr << "Error: cannot create '" << path << "': " << std::strerror(errno) << "\n";
        return false;
    }
    return true;
}
} // namespace

int main(int argc, char* argv[])
{
    using namespace std::chrono;
    using syspart_cli::Command;
    using syspart_cli::OutputFormat;

    auto parsed = syspart_cli::parseCli(argc, argv);
    if(!parsed.shouldRun)
    {
        return parsed.exitCode;
    }

    const auto& cfg = parsed.config;

    if(!checkOutputPathWritable(cfg.outputPath))
        return 1;
    if(!checkOutputPathWritable(cfg.saveCallgraphPath))
        return 1;

    auto start = high_resolution_clock::now();

    EgalitoInterface egalito(/*verboseLogging=*/cfg.verbose, /*useLoggingEnvVar=*/true);
    egalito.initializeParsing();
    egalito.parse(cfg.binary.c_str(), true); // include shared libraries

    Program* prog = egalito.getProgram();
    ResolvePLTPass resolvePLT(egalito.getConductor());
    prog->accept(&resolvePLT);

    CollapsePLTPass collapsePLT(egalito.getConductor());
    prog->accept(&collapsePLT);

    Syspart sp;
    sp.setConductorSetup(egalito.getSetup());
    sp.setProgram(prog);

    bool needSaveCgSyscalls = (!cfg.saveCallgraphPath.empty() &&
                               cfg.saveCallgraphFormat == OutputFormat::Json &&
                               cfg.saveCallgraphDirectSyscalls);
    bool needSyscallMap = (cfg.command == Command::Syscalls) ||
                          (cfg.command == Command::Callgraph && cfg.format == OutputFormat::Json && cfg.includeDirectSyscalls) ||
                          (cfg.command == Command::Partition && cfg.reachableToFunc.empty()) ||
                          needSaveCgSyscalls;
    if(needSyscallMap)
    {
        sp.populateSyscallMap();
    }

    int rc = 0;
    switch(cfg.command)
    {
        case Command::Callgraph:
            rc = sp.runCallgraph(cfg);
            break;
        case Command::Syscalls:
            rc = sp.runSyscalls(cfg);
            break;
        case Command::Args:
            rc = sp.runArgs(cfg);
            break;
        case Command::Partition:
            rc = sp.runPartition(cfg);
            break;
    }

    auto stop = high_resolution_clock::now();
    auto duration = duration_cast<seconds>(stop - start);
    std::cerr << "Time taken for the analysis: " << std::dec << duration.count() << " seconds\n";
    return rc;
}
