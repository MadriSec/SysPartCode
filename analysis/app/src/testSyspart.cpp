#include <chrono>
#include <fstream>
#include <iostream>

#include "cli.h"
#include "syspart.h"
#include "conductor/interface.h"
#include "conductor/setup.h"
#include "pass/collapseplt.h"
#include "pass/resolveplt.h"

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

    std::ofstream outFile;
    std::ostream* out = &std::cout;
    if(!cfg.outputPath.empty())
    {
        outFile.open(cfg.outputPath);
        if(!outFile.is_open())
        {
            std::cerr << "Error: cannot open '" << cfg.outputPath << "' for writing\n";
            return 1;
        }
        out = &outFile;
    }

    if(!cfg.saveCallgraphPath.empty())
    {
        std::ofstream probe(cfg.saveCallgraphPath);
        if(!probe.is_open())
        {
            std::cerr << "Error: cannot open '" << cfg.saveCallgraphPath << "' for writing\n";
            return 1;
        }
    }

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
            rc = sp.runCallgraph(*out, cfg);
            break;
        case Command::Syscalls:
            rc = sp.runSyscalls(*out, cfg);
            break;
        case Command::Args:
            rc = sp.runArgs(*out, cfg);
            break;
        case Command::Partition:
            rc = sp.runPartition(*out, cfg);
            break;
    }

    if(!cfg.outputPath.empty())
    {
        outFile.close();
        if(!outFile)
        {
            std::cerr << "Error: failed writing output to '" << cfg.outputPath << "'\n";
            return 1;
        }
    }

    auto stop = high_resolution_clock::now();
    auto duration = duration_cast<seconds>(stop - start);
    std::cerr << "Time taken for the analysis: " << std::dec << duration.count() << " seconds\n";
    return rc;
}
