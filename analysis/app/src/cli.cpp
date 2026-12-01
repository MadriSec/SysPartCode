#include "cli.h"

#include <getopt.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

namespace syspart_cli {

namespace {

enum OptId {
    OPT_ENTRY_FILE = 1000,
    OPT_ALL_ENTRIES,
    OPT_MODULE,
    OPT_INDIRECT,
    OPT_NO_NSS,
    OPT_DLSYM_FILE,
    OPT_NO_SYSCALLS,
    OPT_SCOPE,
    OPT_FUNC,
    OPT_PER_FUNCTION,
    OPT_SAVE_CALLGRAPH,
    OPT_CALLGRAPH_FORMAT,
    OPT_NO_JSON_SYSCALLS,
    OPT_ARG,
    OPT_QUERY,
    OPT_DLOPEN,
    OPT_DLSYM,
    OPT_ADDR,
    OPT_REACHABLE_TO,
};

bool parseIndirectMode(const std::string& val, IndirectMode& out) {
    if (val == "refine") {
        out = IndirectMode::Refine;
        return true;
    }
    if (val == "at") {
        out = IndirectMode::AT;
        return true;
    }
    if (val == "none") {
        out = IndirectMode::None;
        return true;
    }
    return false;
}

bool parseOutputFormat(const std::string& val, OutputFormat& out) {
    if (val == "json") {
        out = OutputFormat::Json;
        return true;
    }
    if (val == "text") {
        out = OutputFormat::Text;
        return true;
    }
    return false;
}

bool parseSyscallScope(const std::string& val, SyscallScope& out) {
    if (val == "reachable") {
        out = SyscallScope::Reachable;
        return true;
    }
    if (val == "direct") {
        out = SyscallScope::Direct;
        return true;
    }
    return false;
}

bool parseHexAddress(const std::string& spec, uint64_t& out) {
    if (spec.empty()) return false;
    std::string s = spec;
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s = s.substr(2);
    }
    if (s.empty()) return false;
    for (unsigned char c : s) {
        if (!std::isxdigit(c)) return false;
    }
    char* endPtr = nullptr;
    errno = 0;
    unsigned long long val = std::strtoull(s.c_str(), &endPtr, 16);
    if (errno != 0 || endPtr == nullptr || *endPtr != '\0') return false;
    out = static_cast<uint64_t>(val);
    return true;
}

// Parse x86-64 ABI argument index (1..6), register name (rdi, rsi, rdx, rcx, r8, r9, rax, ...),
// or explicit raw Egalito register ID ("reg:<N>").
bool parseArgSpec(const std::string& raw, int& regIdOut, std::string& labelOut) {
    if (raw.empty()) return false;

    std::string s = raw;
    if (!s.empty() && s[0] == '%') {
        s = s.substr(1);
    }
    std::string lower = s;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    // Explicit raw Egalito register ID: reg:<N>
    if (lower.rfind("reg:", 0) == 0) {
        std::string numStr = lower.substr(4);
        if (numStr.empty() || numStr.size() > 2) return false;
        for (unsigned char c : numStr) {
            if (!std::isdigit(c)) return false;
        }
        int id = std::stoi(numStr);
        if (id < 0 || id > 31) return false;
        regIdOut = id;
        labelOut = "reg:" + numStr;
        return true;
    }

    // ABI argument positions (System V AMD64)
    if (lower == "1" || lower == "rdi") { regIdOut = 7; labelOut = "rdi"; return true; }
    if (lower == "2" || lower == "rsi") { regIdOut = 6; labelOut = "rsi"; return true; }
    if (lower == "3" || lower == "rdx") { regIdOut = 2; labelOut = "rdx"; return true; }
    if (lower == "4" || lower == "rcx") { regIdOut = 1; labelOut = "rcx"; return true; }
    if (lower == "5" || lower == "r8")  { regIdOut = 8; labelOut = "r8";  return true; }
    if (lower == "6" || lower == "r9")  { regIdOut = 9; labelOut = "r9";  return true; }

    // Other GPR names (Egalito x86-64 register numbering)
    if (lower == "rax") { regIdOut = 0;  labelOut = "rax"; return true; }
    if (lower == "rbx") { regIdOut = 3;  labelOut = "rbx"; return true; }
    if (lower == "rsp") { regIdOut = 4;  labelOut = "rsp"; return true; }
    if (lower == "rbp") { regIdOut = 5;  labelOut = "rbp"; return true; }
    if (lower == "r10") { regIdOut = 10; labelOut = "r10"; return true; }
    if (lower == "r11") { regIdOut = 11; labelOut = "r11"; return true; }
    if (lower == "r12") { regIdOut = 12; labelOut = "r12"; return true; }
    if (lower == "r13") { regIdOut = 13; labelOut = "r13"; return true; }
    if (lower == "r14") { regIdOut = 14; labelOut = "r14"; return true; }
    if (lower == "r15") { regIdOut = 15; labelOut = "r15"; return true; }

    return false;
}

bool parseQuerySpec(const std::string& spec, ArgQuery& out) {
    // Support both "<fn>:<arg>" and "<fn>:reg:<N>", preserving C++ "::" in <fn>.
    size_t splitPos = std::string::npos;
    size_t regTag = spec.rfind(":reg:");
    if (regTag != std::string::npos && regTag > 0) {
        splitPos = regTag;
    } else {
        splitPos = spec.rfind(':');
    }
    if (splitPos == std::string::npos || splitPos == 0 || splitPos + 1 >= spec.size()) {
        return false;
    }
    std::string fn = spec.substr(0, splitPos);
    std::string argStr = spec.substr(splitPos + 1);
    int regId = -1;
    std::string label;
    if (!parseArgSpec(argStr, regId, label)) {
        return false;
    }
    out.funcSpec = fn;
    out.regId = regId;
    out.argLabel = label;
    return true;
}

bool setRootMode(RootMode& current, bool& explicitSet, RootMode next, const char* flagName) {
    if (explicitSet && current != next) {
        std::cerr << "Error: conflicting root selection flag '" << flagName
                  << "' (choose only one of --entry, --entry-file, --all-entries, --module)\n";
        return false;
    }
    current = next;
    explicitSet = true;
    return true;
}

bool setIndirectMode(IndirectMode& current, bool& explicitSet, IndirectMode next, const char* flagName) {
    if (explicitSet && current != next) {
        std::cerr << "Error: conflicting indirect-call mode flag '" << flagName << "'\n";
        return false;
    }
    current = next;
    explicitSet = true;
    return true;
}

bool validateBinaryReadable(const std::string& path) {
    if (access(path.c_str(), R_OK) != 0) {
        std::cerr << "Error: cannot read binary '" << path << "': " << std::strerror(errno) << "\n";
        return false;
    }
    return true;
}

bool validateInputFileReadable(const std::string& path, const char* label) {
    if (access(path.c_str(), R_OK) != 0) {
        std::cerr << "Error: cannot read " << label << " '" << path << "': " << std::strerror(errno) << "\n";
        return false;
    }
    return true;
}

bool validateSaveCallgraphOptions(const AnalysisConfig& cfg, bool cgFormatExplicit, bool noJsonSyscallsExplicit) {
    if (cfg.saveCallgraphPath.empty() && (cgFormatExplicit || noJsonSyscallsExplicit)) {
        std::cerr << "Error: --callgraph-format / --no-json-syscalls require --save-callgraph\n";
        return false;
    }
    if (!cfg.saveCallgraphPath.empty()) {
        if (cfg.saveCallgraphPath == "-") {
            std::cerr << "Error: --save-callgraph requires a file path (cannot write both outputs to stdout)\n";
            return false;
        }
        if (!cfg.outputPath.empty() && cfg.outputPath == cfg.saveCallgraphPath) {
            std::cerr << "Error: --output and --save-callgraph cannot refer to the same path\n";
            return false;
        }
    }
    return true;
}

void reportUnknownOption(int argc, char* argv[], const char* progName, const char* subcmd) {
    if (optopt > 0 && optopt < 128 && std::isprint(static_cast<unsigned char>(optopt))) {
        std::cerr << "Error: unknown or incomplete option '-" << static_cast<char>(optopt) << "'\n";
    } else if (optind > 1 && optind - 1 < argc) {
        std::cerr << "Error: unknown or incomplete option '" << argv[optind - 1] << "'\n";
    } else {
        std::cerr << "Error: invalid option\n";
    }
    std::cerr << "Run '" << progName << " " << subcmd << " --help' for usage.\n";
}

CliParseResult parseCallgraph(int argc, char* argv[], const char* progName) {
    CliParseResult res;
    res.config.command = Command::Callgraph;
    res.config.format = OutputFormat::Json;

    static const struct option longOpts[] = {
        {"entry",        required_argument, nullptr, 's'},
        {"entry-file",   required_argument, nullptr, OPT_ENTRY_FILE},
        {"all-entries",  no_argument,       nullptr, OPT_ALL_ENTRIES},
        {"module",       required_argument, nullptr, OPT_MODULE},
        {"indirect",     required_argument, nullptr, OPT_INDIRECT},
        {"refine",       no_argument,       nullptr, 'i'},
        {"direct-only",  no_argument,       nullptr, 'g'},
        {"no-nss",       no_argument,       nullptr, OPT_NO_NSS},
        {"dlsym-file",   required_argument, nullptr, OPT_DLSYM_FILE},
        {"format",       required_argument, nullptr, 'f'},
        {"output",       required_argument, nullptr, 'o'},
        {"no-syscalls",  no_argument,       nullptr, OPT_NO_SYSCALLS},
        {"verbose",      no_argument,       nullptr, 'v'},
        {"help",         no_argument,       nullptr, 'h'},
        {nullptr,        0,                 nullptr, 0}
    };

    bool rootExplicit = false;
    bool indirectExplicit = false;

    optind = 1;
    opterr = 0;
    int opt = 0;
    while ((opt = getopt_long(argc, argv, "s:igf:o:vh", longOpts, nullptr)) != -1) {
        switch (opt) {
            case 's':
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::Entries, "--entry")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.entries.emplace_back(optarg);
                break;
            case OPT_ENTRY_FILE:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::EntryFile, "--entry-file")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.entryFile = optarg;
                break;
            case OPT_ALL_ENTRIES:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::AllEntries, "--all-entries")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case OPT_MODULE:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::Module, "--module")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.moduleName = optarg;
                break;
            case OPT_INDIRECT: {
                IndirectMode mode;
                if (!parseIndirectMode(optarg, mode)) {
                    std::cerr << "Error: invalid --indirect value '" << optarg
                              << "' (expected: refine, at, none)\n";
                    res.exitCode = 2;
                    return res;
                }
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, mode, "--indirect")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            }
            case 'i':
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, IndirectMode::Refine, "-i/--refine")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case 'g':
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, IndirectMode::None, "-g/--direct-only")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case OPT_NO_NSS:
                res.config.resolveNss = false;
                break;
            case OPT_DLSYM_FILE:
                res.config.dlsymFile = optarg;
                break;
            case 'f':
                if (!parseOutputFormat(optarg, res.config.format)) {
                    std::cerr << "Error: invalid --format value '" << optarg
                              << "' (expected: json, text)\n";
                    res.exitCode = 2;
                    return res;
                }
                break;
            case 'o':
                res.config.outputPath = (std::strcmp(optarg, "-") == 0) ? "" : optarg;
                break;
            case OPT_NO_SYSCALLS:
                res.config.includeDirectSyscalls = false;
                break;
            case 'v':
                res.config.verbose = true;
                break;
            case 'h':
                printCallgraphHelp(progName);
                res.exitCode = 0;
                return res;
            case '?':
            default:
                reportUnknownOption(argc, argv, progName, "callgraph");
                res.exitCode = 2;
                return res;
        }
    }

    if (optind >= argc) {
        std::cerr << "Error: missing required <binary> argument\n"
                  << "Run '" << progName << " callgraph --help' for usage.\n";
        res.exitCode = 2;
        return res;
    }
    if (optind + 1 < argc) {
        std::cerr << "Error: unexpected extra argument '" << argv[optind + 1] << "'\n"
                  << "Run '" << progName << " callgraph --help' for usage.\n";
        res.exitCode = 2;
        return res;
    }

    res.config.binary = argv[optind];
    if (!validateBinaryReadable(res.config.binary)) {
        res.exitCode = 1;
        return res;
    }
    if (res.config.rootMode == RootMode::EntryFile &&
        !validateInputFileReadable(res.config.entryFile, "entry file")) {
        res.exitCode = 1;
        return res;
    }
    if (!res.config.dlsymFile.empty() &&
        !validateInputFileReadable(res.config.dlsymFile, "dlsym file")) {
        res.exitCode = 1;
        return res;
    }

    res.shouldRun = true;
    return res;
}

CliParseResult parseSyscalls(int argc, char* argv[], const char* progName) {
    CliParseResult res;
    res.config.command = Command::Syscalls;
    res.config.format = OutputFormat::Text;

    static const struct option longOpts[] = {
        {"entry",             required_argument, nullptr, 's'},
        {"entry-file",        required_argument, nullptr, OPT_ENTRY_FILE},
        {"all-entries",       no_argument,       nullptr, OPT_ALL_ENTRIES},
        {"module",            required_argument, nullptr, OPT_MODULE},
        {"indirect",          required_argument, nullptr, OPT_INDIRECT},
        {"refine",            no_argument,       nullptr, 'i'},
        {"direct-only",       no_argument,       nullptr, 'g'},
        {"no-nss",            no_argument,       nullptr, OPT_NO_NSS},
        {"dlsym-file",        required_argument, nullptr, OPT_DLSYM_FILE},
        {"scope",             required_argument, nullptr, OPT_SCOPE},
        {"func",              required_argument, nullptr, OPT_FUNC},
        {"per-function",      no_argument,       nullptr, OPT_PER_FUNCTION},
        {"format",            required_argument, nullptr, 'f'},
        {"output",            required_argument, nullptr, 'o'},
        {"save-callgraph",    required_argument, nullptr, OPT_SAVE_CALLGRAPH},
        {"callgraph-format",  required_argument, nullptr, OPT_CALLGRAPH_FORMAT},
        {"no-json-syscalls",  no_argument,       nullptr, OPT_NO_JSON_SYSCALLS},
        {"verbose",           no_argument,       nullptr, 'v'},
        {"help",              no_argument,       nullptr, 'h'},
        {nullptr,             0,                 nullptr, 0}
    };

    bool rootExplicit = false;
    bool indirectExplicit = false;
    bool formatExplicit = false;
    bool noNssExplicit = false;
    bool cgFormatExplicit = false;
    bool noJsonSyscallsExplicit = false;

    optind = 1;
    opterr = 0;
    int opt = 0;
    while ((opt = getopt_long(argc, argv, "s:igf:o:vh", longOpts, nullptr)) != -1) {
        switch (opt) {
            case 's':
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::Entries, "--entry")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.entries.emplace_back(optarg);
                break;
            case OPT_ENTRY_FILE:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::EntryFile, "--entry-file")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.entryFile = optarg;
                break;
            case OPT_ALL_ENTRIES:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::AllEntries, "--all-entries")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case OPT_MODULE:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::Module, "--module")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.moduleName = optarg;
                break;
            case OPT_INDIRECT: {
                IndirectMode mode;
                if (!parseIndirectMode(optarg, mode)) {
                    std::cerr << "Error: invalid --indirect value '" << optarg
                              << "' (expected: refine, at, none)\n";
                    res.exitCode = 2;
                    return res;
                }
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, mode, "--indirect")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            }
            case 'i':
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, IndirectMode::Refine, "-i/--refine")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case 'g':
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, IndirectMode::None, "-g/--direct-only")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case OPT_NO_NSS:
                res.config.resolveNss = false;
                noNssExplicit = true;
                break;
            case OPT_DLSYM_FILE:
                res.config.dlsymFile = optarg;
                break;
            case OPT_SCOPE:
                if (!parseSyscallScope(optarg, res.config.syscallScope)) {
                    std::cerr << "Error: invalid --scope value '" << optarg
                              << "' (expected: reachable, direct)\n";
                    res.exitCode = 2;
                    return res;
                }
                break;
            case OPT_FUNC:
                res.config.queryFuncs.emplace_back(optarg);
                break;
            case OPT_PER_FUNCTION:
                res.config.perFunction = true;
                break;
            case 'f':
                if (!parseOutputFormat(optarg, res.config.format)) {
                    std::cerr << "Error: invalid --format value '" << optarg
                              << "' (expected: text, json)\n";
                    res.exitCode = 2;
                    return res;
                }
                formatExplicit = true;
                break;
            case 'o':
                res.config.outputPath = (std::strcmp(optarg, "-") == 0) ? "" : optarg;
                break;
            case OPT_SAVE_CALLGRAPH:
                res.config.saveCallgraphPath = optarg;
                break;
            case OPT_CALLGRAPH_FORMAT:
                if (!parseOutputFormat(optarg, res.config.saveCallgraphFormat)) {
                    std::cerr << "Error: invalid --callgraph-format value '" << optarg
                              << "' (expected: json, text)\n";
                    res.exitCode = 2;
                    return res;
                }
                cgFormatExplicit = true;
                break;
            case OPT_NO_JSON_SYSCALLS:
                res.config.saveCallgraphDirectSyscalls = false;
                noJsonSyscallsExplicit = true;
                break;
            case 'v':
                res.config.verbose = true;
                break;
            case 'h':
                printSyscallsHelp(progName);
                res.exitCode = 0;
                return res;
            case '?':
            default:
                reportUnknownOption(argc, argv, progName, "syscalls");
                res.exitCode = 2;
                return res;
        }
    }

    if (optind >= argc) {
        std::cerr << "Error: missing required <binary> argument\n"
                  << "Run '" << progName << " syscalls --help' for usage.\n";
        res.exitCode = 2;
        return res;
    }
    if (optind + 1 < argc) {
        std::cerr << "Error: unexpected extra argument '" << argv[optind + 1] << "'\n"
                  << "Run '" << progName << " syscalls --help' for usage.\n";
        res.exitCode = 2;
        return res;
    }

    if (res.config.perFunction && !res.config.queryFuncs.empty()) {
        std::cerr << "Error: --per-function cannot be combined with --func\n";
        res.exitCode = 2;
        return res;
    }
    if (res.config.perFunction) {
        if (formatExplicit && res.config.format != OutputFormat::Json) {
            std::cerr << "Error: --per-function requires JSON format\n";
            res.exitCode = 2;
            return res;
        }
        res.config.format = OutputFormat::Json;
    }

    if (res.config.syscallScope == SyscallScope::Direct) {
        if (res.config.perFunction) {
            std::cerr << "Error: --per-function is only valid with --scope reachable\n";
            res.exitCode = 2;
            return res;
        }
        if (rootExplicit && res.config.rootMode != RootMode::Module) {
            std::cerr << "Error: --entry, --entry-file, and --all-entries are not valid with --scope direct\n";
            res.exitCode = 2;
            return res;
        }
        if (indirectExplicit || noNssExplicit || !res.config.dlsymFile.empty() ||
            !res.config.saveCallgraphPath.empty() || cgFormatExplicit || noJsonSyscallsExplicit) {
            std::cerr << "Error: FCG options (--indirect/-i/-g, --no-nss, --dlsym-file, --save-callgraph) are not valid with --scope direct\n";
            res.exitCode = 2;
            return res;
        }
    } else if (!validateSaveCallgraphOptions(res.config, cgFormatExplicit, noJsonSyscallsExplicit)) {
        res.exitCode = 2;
        return res;
    }

    res.config.binary = argv[optind];
    if (!validateBinaryReadable(res.config.binary)) {
        res.exitCode = 1;
        return res;
    }
    if (res.config.rootMode == RootMode::EntryFile &&
        !validateInputFileReadable(res.config.entryFile, "entry file")) {
        res.exitCode = 1;
        return res;
    }
    if (!res.config.dlsymFile.empty() &&
        !validateInputFileReadable(res.config.dlsymFile, "dlsym file")) {
        res.exitCode = 1;
        return res;
    }

    res.shouldRun = true;
    return res;
}

CliParseResult parseArgs(int argc, char* argv[], const char* progName) {
    CliParseResult res;
    res.config.command = Command::Args;
    res.config.format = OutputFormat::Text;

    static const struct option longOpts[] = {
        {"entry",             required_argument, nullptr, 's'},
        {"entry-file",        required_argument, nullptr, OPT_ENTRY_FILE},
        {"all-entries",       no_argument,       nullptr, OPT_ALL_ENTRIES},
        {"module",            required_argument, nullptr, OPT_MODULE},
        {"indirect",          required_argument, nullptr, OPT_INDIRECT},
        {"refine",            no_argument,       nullptr, 'i'},
        {"direct-only",       no_argument,       nullptr, 'g'},
        {"no-nss",            no_argument,       nullptr, OPT_NO_NSS},
        {"dlsym-file",        required_argument, nullptr, OPT_DLSYM_FILE},
        {"func",              required_argument, nullptr, OPT_FUNC},
        {"arg",               required_argument, nullptr, OPT_ARG},
        {"query",             required_argument, nullptr, OPT_QUERY},
        {"dlopen",            no_argument,       nullptr, OPT_DLOPEN},
        {"dlsym",             no_argument,       nullptr, OPT_DLSYM},
        {"format",            required_argument, nullptr, 'f'},
        {"output",            required_argument, nullptr, 'o'},
        {"save-callgraph",    required_argument, nullptr, OPT_SAVE_CALLGRAPH},
        {"callgraph-format",  required_argument, nullptr, OPT_CALLGRAPH_FORMAT},
        {"no-json-syscalls",  no_argument,       nullptr, OPT_NO_JSON_SYSCALLS},
        {"verbose",           no_argument,       nullptr, 'v'},
        {"help",              no_argument,       nullptr, 'h'},
        {nullptr,             0,                 nullptr, 0}
    };

    bool rootExplicit = false;
    bool indirectExplicit = false;
    bool cgFormatExplicit = false;
    bool noJsonSyscallsExplicit = false;
    std::string singleFunc;
    std::string singleArg;

    optind = 1;
    opterr = 0;
    int opt = 0;
    while ((opt = getopt_long(argc, argv, "s:igf:o:vh", longOpts, nullptr)) != -1) {
        switch (opt) {
            case 's':
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::Entries, "--entry")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.entries.emplace_back(optarg);
                break;
            case OPT_ENTRY_FILE:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::EntryFile, "--entry-file")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.entryFile = optarg;
                break;
            case OPT_ALL_ENTRIES:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::AllEntries, "--all-entries")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case OPT_MODULE:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::Module, "--module")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.moduleName = optarg;
                break;
            case OPT_INDIRECT: {
                IndirectMode mode;
                if (!parseIndirectMode(optarg, mode)) {
                    std::cerr << "Error: invalid --indirect value '" << optarg
                              << "' (expected: refine, at, none)\n";
                    res.exitCode = 2;
                    return res;
                }
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, mode, "--indirect")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            }
            case 'i':
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, IndirectMode::Refine, "-i/--refine")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case 'g':
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, IndirectMode::None, "-g/--direct-only")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case OPT_NO_NSS:
                res.config.resolveNss = false;
                break;
            case OPT_DLSYM_FILE:
                res.config.dlsymFile = optarg;
                break;
            case OPT_FUNC:
                if (!singleFunc.empty()) {
                    std::cerr << "Error: multiple --func options; use repeatable --query <fn>:<arg> for multiple queries\n";
                    res.exitCode = 2;
                    return res;
                }
                singleFunc = optarg;
                break;
            case OPT_ARG:
                if (!singleArg.empty()) {
                    std::cerr << "Error: multiple --arg options; use repeatable --query <fn>:<arg> for multiple queries\n";
                    res.exitCode = 2;
                    return res;
                }
                singleArg = optarg;
                break;
            case OPT_QUERY: {
                ArgQuery q;
                if (!parseQuerySpec(optarg, q)) {
                    std::cerr << "Error: invalid --query '" << optarg
                              << "' (expected <func>:<1..6|reg|reg:N>)\n";
                    res.exitCode = 2;
                    return res;
                }
                res.config.argQueries.push_back(q);
                break;
            }
            case OPT_DLOPEN: {
                ArgQuery q;
                q.isDlopenPreset = true;
                q.regId = 7;
                q.argLabel = "rdi";
                res.config.argQueries.push_back(q);
                break;
            }
            case OPT_DLSYM: {
                ArgQuery q;
                q.isDlsymPreset = true;
                q.regId = 6;
                q.argLabel = "rsi";
                res.config.argQueries.push_back(q);
                break;
            }
            case 'f':
                if (!parseOutputFormat(optarg, res.config.format)) {
                    std::cerr << "Error: invalid --format value '" << optarg
                              << "' (expected: text, json)\n";
                    res.exitCode = 2;
                    return res;
                }
                break;
            case 'o':
                res.config.outputPath = (std::strcmp(optarg, "-") == 0) ? "" : optarg;
                break;
            case OPT_SAVE_CALLGRAPH:
                res.config.saveCallgraphPath = optarg;
                break;
            case OPT_CALLGRAPH_FORMAT:
                if (!parseOutputFormat(optarg, res.config.saveCallgraphFormat)) {
                    std::cerr << "Error: invalid --callgraph-format value '" << optarg
                              << "' (expected: json, text)\n";
                    res.exitCode = 2;
                    return res;
                }
                cgFormatExplicit = true;
                break;
            case OPT_NO_JSON_SYSCALLS:
                res.config.saveCallgraphDirectSyscalls = false;
                noJsonSyscallsExplicit = true;
                break;
            case 'v':
                res.config.verbose = true;
                break;
            case 'h':
                printArgsHelp(progName);
                res.exitCode = 0;
                return res;
            case '?':
            default:
                reportUnknownOption(argc, argv, progName, "args");
                res.exitCode = 2;
                return res;
        }
    }

    if (optind >= argc) {
        std::cerr << "Error: missing required <binary> argument\n"
                  << "Run '" << progName << " args --help' for usage.\n";
        res.exitCode = 2;
        return res;
    }
    if (optind + 1 < argc) {
        std::cerr << "Error: unexpected extra argument '" << argv[optind + 1] << "'\n"
                  << "Run '" << progName << " args --help' for usage.\n";
        res.exitCode = 2;
        return res;
    }

    if (!singleFunc.empty() || !singleArg.empty()) {
        if (singleFunc.empty() || singleArg.empty()) {
            std::cerr << "Error: --func and --arg must be specified together\n";
            res.exitCode = 2;
            return res;
        }
        ArgQuery q;
        q.funcSpec = singleFunc;
        if (!parseArgSpec(singleArg, q.regId, q.argLabel)) {
            std::cerr << "Error: invalid --arg value '" << singleArg
                      << "' (expected 1..6, rdi/rsi/rdx/rcx/r8/r9/rax/..., or reg:<N>)\n";
            res.exitCode = 2;
            return res;
        }
        res.config.argQueries.insert(res.config.argQueries.begin(), q);
    }

    if (res.config.argQueries.empty()) {
        std::cerr << "Error: at least one query is required (--func/--arg, --query, --dlopen, or --dlsym)\n"
                  << "Run '" << progName << " args --help' for usage.\n";
        res.exitCode = 2;
        return res;
    }

    if (!validateSaveCallgraphOptions(res.config, cgFormatExplicit, noJsonSyscallsExplicit)) {
        res.exitCode = 2;
        return res;
    }

    res.config.binary = argv[optind];
    if (!validateBinaryReadable(res.config.binary)) {
        res.exitCode = 1;
        return res;
    }
    if (res.config.rootMode == RootMode::EntryFile &&
        !validateInputFileReadable(res.config.entryFile, "entry file")) {
        res.exitCode = 1;
        return res;
    }
    if (!res.config.dlsymFile.empty() &&
        !validateInputFileReadable(res.config.dlsymFile, "dlsym file")) {
        res.exitCode = 1;
        return res;
    }

    res.shouldRun = true;
    return res;
}

CliParseResult parsePartition(int argc, char* argv[], const char* progName) {
    CliParseResult res;
    res.config.command = Command::Partition;
    res.config.format = OutputFormat::Json;

    static const struct option longOpts[] = {
        {"entry",             required_argument, nullptr, 's'},
        {"entry-file",        required_argument, nullptr, OPT_ENTRY_FILE},
        {"all-entries",       no_argument,       nullptr, OPT_ALL_ENTRIES},
        {"module",            required_argument, nullptr, OPT_MODULE},
        {"indirect",          required_argument, nullptr, OPT_INDIRECT},
        {"refine",            no_argument,       nullptr, 'i'},
        {"direct-only",       no_argument,       nullptr, 'g'},
        {"no-nss",            no_argument,       nullptr, OPT_NO_NSS},
        {"dlsym-file",        required_argument, nullptr, OPT_DLSYM_FILE},
        {"func",              required_argument, nullptr, OPT_FUNC},
        {"addr",              required_argument, nullptr, OPT_ADDR},
        {"reachable-to",      required_argument, nullptr, OPT_REACHABLE_TO},
        {"format",            required_argument, nullptr, 'f'},
        {"output",            required_argument, nullptr, 'o'},
        {"save-callgraph",    required_argument, nullptr, OPT_SAVE_CALLGRAPH},
        {"callgraph-format",  required_argument, nullptr, OPT_CALLGRAPH_FORMAT},
        {"no-json-syscalls",  no_argument,       nullptr, OPT_NO_JSON_SYSCALLS},
        {"verbose",           no_argument,       nullptr, 'v'},
        {"help",              no_argument,       nullptr, 'h'},
        {nullptr,             0,                 nullptr, 0}
    };

    bool rootExplicit = false;
    bool indirectExplicit = false;
    bool cgFormatExplicit = false;
    bool noJsonSyscallsExplicit = false;
    bool addrExplicit = false;

    optind = 1;
    opterr = 0;
    int opt = 0;
    while ((opt = getopt_long(argc, argv, "s:igf:o:vh", longOpts, nullptr)) != -1) {
        switch (opt) {
            case 's':
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::Entries, "--entry")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.entries.emplace_back(optarg);
                break;
            case OPT_ENTRY_FILE:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::EntryFile, "--entry-file")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.entryFile = optarg;
                break;
            case OPT_ALL_ENTRIES:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::AllEntries, "--all-entries")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case OPT_MODULE:
                if (!setRootMode(res.config.rootMode, rootExplicit, RootMode::Module, "--module")) {
                    res.exitCode = 2;
                    return res;
                }
                res.config.moduleName = optarg;
                break;
            case OPT_INDIRECT: {
                IndirectMode mode;
                if (!parseIndirectMode(optarg, mode)) {
                    std::cerr << "Error: invalid --indirect value '" << optarg
                              << "' (expected: refine, at, none)\n";
                    res.exitCode = 2;
                    return res;
                }
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, mode, "--indirect")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            }
            case 'i':
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, IndirectMode::Refine, "-i/--refine")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case 'g':
                if (!setIndirectMode(res.config.indirectMode, indirectExplicit, IndirectMode::None, "-g/--direct-only")) {
                    res.exitCode = 2;
                    return res;
                }
                break;
            case OPT_NO_NSS:
                res.config.resolveNss = false;
                break;
            case OPT_DLSYM_FILE:
                res.config.dlsymFile = optarg;
                break;
            case OPT_FUNC:
                res.config.partitionFunc = optarg;
                break;
            case OPT_ADDR:
                res.config.partitionAddrStr = optarg;
                if (!parseHexAddress(optarg, res.config.partitionAddr)) {
                    std::cerr << "Error: invalid --addr hex address '" << optarg << "'\n";
                    res.exitCode = 2;
                    return res;
                }
                addrExplicit = true;
                break;
            case OPT_REACHABLE_TO:
                res.config.reachableToFunc = optarg;
                break;
            case 'f':
                if (!parseOutputFormat(optarg, res.config.format)) {
                    std::cerr << "Error: invalid --format value '" << optarg
                              << "' (expected: json, text)\n";
                    res.exitCode = 2;
                    return res;
                }
                break;
            case 'o':
                res.config.outputPath = (std::strcmp(optarg, "-") == 0) ? "" : optarg;
                break;
            case OPT_SAVE_CALLGRAPH:
                res.config.saveCallgraphPath = optarg;
                break;
            case OPT_CALLGRAPH_FORMAT:
                if (!parseOutputFormat(optarg, res.config.saveCallgraphFormat)) {
                    std::cerr << "Error: invalid --callgraph-format value '" << optarg
                              << "' (expected: json, text)\n";
                    res.exitCode = 2;
                    return res;
                }
                cgFormatExplicit = true;
                break;
            case OPT_NO_JSON_SYSCALLS:
                res.config.saveCallgraphDirectSyscalls = false;
                noJsonSyscallsExplicit = true;
                break;
            case 'v':
                res.config.verbose = true;
                break;
            case 'h':
                printPartitionHelp(progName);
                res.exitCode = 0;
                return res;
            case '?':
            default:
                reportUnknownOption(argc, argv, progName, "partition");
                res.exitCode = 2;
                return res;
        }
    }

    if (optind >= argc) {
        std::cerr << "Error: missing required <binary> argument\n"
                  << "Run '" << progName << " partition --help' for usage.\n";
        res.exitCode = 2;
        return res;
    }
    if (optind + 1 < argc) {
        std::cerr << "Error: unexpected extra argument '" << argv[optind + 1] << "'\n"
                  << "Run '" << progName << " partition --help' for usage.\n";
        res.exitCode = 2;
        return res;
    }

    if (res.config.partitionFunc.empty() || !addrExplicit) {
        std::cerr << "Error: partition requires both --func <name|0xaddr> and --addr <0xaddr>\n"
                  << "Run '" << progName << " partition --help' for usage.\n";
        res.exitCode = 2;
        return res;
    }

    if (!validateSaveCallgraphOptions(res.config, cgFormatExplicit, noJsonSyscallsExplicit)) {
        res.exitCode = 2;
        return res;
    }

    res.config.binary = argv[optind];
    if (!validateBinaryReadable(res.config.binary)) {
        res.exitCode = 1;
        return res;
    }
    if (res.config.rootMode == RootMode::EntryFile &&
        !validateInputFileReadable(res.config.entryFile, "entry file")) {
        res.exitCode = 1;
        return res;
    }
    if (!res.config.dlsymFile.empty() &&
        !validateInputFileReadable(res.config.dlsymFile, "dlsym file")) {
        res.exitCode = 1;
        return res;
    }

    res.shouldRun = true;
    return res;
}

} // namespace

const char* indirectModeToString(IndirectMode mode) {
    switch (mode) {
        case IndirectMode::Refine: return "refine";
        case IndirectMode::AT:     return "at";
        case IndirectMode::None:   return "none";
    }
    return "refine";
}

void printTopLevelHelp(const char* progName) {
    std::cout
        << "Usage: " << progName << " <command> <binary> [options]\n\n"
        << "Commands:\n"
        << "  callgraph   Build and export the interprocedural function call graph (FCG)\n"
        << "  syscalls    Compute reachable or direct system calls\n"
        << "  args        Resolve concrete argument values passed to functions via VFA\n"
        << "  partition   Compute temporal post-partition syscalls or CFG reachability\n\n"
        << "Run '" << progName << " <command> --help' for command-specific options.\n";
}

void printCallgraphHelp(const char* progName) {
    std::cout
        << "Usage: " << progName << " callgraph <binary> [options]\n\n"
        << "Build and export the interprocedural function call graph.\n\n"
        << "Root Selection (default: --entry main):\n"
        << "  -s, --entry <name|0xaddr>    Root function name or hex address (repeatable)\n"
        << "      --entry-file <path>      File with root function names/addresses (one per line)\n"
        << "      --all-entries            Include all functions from all loaded modules as roots\n"
        << "      --module <name>          Use all functions of a single module as roots\n\n"
        << "FCG Construction:\n"
        << "      --indirect <mode>        Indirect edge model: refine (default), at, none\n"
        << "  -i, --refine                 Alias for --indirect refine\n"
        << "  -g, --direct-only            Alias for --indirect none\n"
        << "      --no-nss                 Disable glibc NSS backend resolution\n"
        << "      --dlsym-file <path>      Load extra dlsym libraries/symbols into FCG\n\n"
        << "Output:\n"
        << "  -f, --format <json|text>     Output format (default: json)\n"
        << "  -o, --output <path>          Write output to file (default: stdout)\n"
        << "      --no-syscalls            Omit direct_syscalls metadata from JSON output\n"
        << "  -v, --verbose                Enable verbose Egalito logging\n"
        << "  -h, --help                   Show this help message\n";
}

void printSyscallsHelp(const char* progName) {
    std::cout
        << "Usage: " << progName << " syscalls <binary> [options]\n\n"
        << "Compute reachable or direct system calls.\n\n"
        << "Scope & Query:\n"
        << "      --scope <reachable|direct>  Syscall scope (default: reachable)\n"
        << "      --func <name|0xaddr>        Query specific function(s) (repeatable)\n"
        << "      --per-function              Emit per-function JSON map (reachable scope)\n\n"
        << "Root Selection (reachable scope; default: --entry main):\n"
        << "  -s, --entry <name|0xaddr>       Root function name or hex address (repeatable)\n"
        << "      --entry-file <path>         File with root function names/addresses (one per line)\n"
        << "      --all-entries               Use all functions across all modules as roots\n"
        << "      --module <name>             Root on (or filter direct syscalls to) a module\n\n"
        << "FCG Construction (reachable scope):\n"
        << "      --indirect <mode>           Indirect edge model: refine (default), at, none\n"
        << "  -i, --refine                    Alias for --indirect refine\n"
        << "  -g, --direct-only               Alias for --indirect none\n"
        << "      --no-nss                    Disable glibc NSS backend resolution\n"
        << "      --dlsym-file <path>         Load extra dlsym libraries/symbols into FCG\n\n"
        << "Output:\n"
        << "  -f, --format <text|json>        Output format (default: text; json for --per-function)\n"
        << "  -o, --output <path>             Write syscall output to file (default: stdout)\n"
        << "      --save-callgraph <path>     Also save the constructed FCG in the same pass\n"
        << "      --callgraph-format <f>      Format for --save-callgraph: json (default), text\n"
        << "      --no-json-syscalls          Omit direct_syscalls in saved JSON callgraph\n"
        << "  -v, --verbose                   Enable verbose Egalito logging\n"
        << "  -h, --help                      Show this help message\n";
}

void printArgsHelp(const char* progName) {
    std::cout
        << "Usage: " << progName << " args <binary> [options]\n\n"
        << "Resolve concrete argument values passed to functions via backward VFA.\n\n"
        << "Queries (at least one required; repeatable in a single pass):\n"
        << "      --func <name|0xaddr>        Target function to resolve arguments for\n"
        << "      --arg <spec>                Argument register: 1..6 (ABI position),\n"
        << "                                  register name (rdi,rsi,rdx,rcx,r8,r9,rax,...),\n"
        << "                                  or raw Egalito ID (reg:<N>)\n"
        << "      --query <fn>:<spec>         Repeatable <func>:<arg> query shorthand\n"
        << "      --dlopen                    Preset: resolve arg 1 (rdi) of libc dlopen\n"
        << "      --dlsym                     Preset: resolve arg 2 (rsi) of libc dlsym\n\n"
        << "Root Selection (default: --entry main):\n"
        << "  -s, --entry <name|0xaddr>       Root function name or hex address (repeatable)\n"
        << "      --entry-file <path>         File with root function names/addresses (one per line)\n"
        << "      --all-entries               Use all functions across all modules as roots\n"
        << "      --module <name>             Use all functions of a single module as roots\n\n"
        << "FCG Construction:\n"
        << "      --indirect <mode>           Indirect edge model: refine (default), at, none\n"
        << "  -i, --refine                    Alias for --indirect refine\n"
        << "  -g, --direct-only               Alias for --indirect none\n"
        << "      --no-nss                    Disable glibc NSS backend resolution\n"
        << "      --dlsym-file <path>         Load extra dlsym libraries/symbols into FCG\n\n"
        << "Output:\n"
        << "  -f, --format <text|json>        Output format (default: text)\n"
        << "  -o, --output <path>             Write output to file (default: stdout)\n"
        << "      --save-callgraph <path>     Also save the constructed FCG in the same pass\n"
        << "      --callgraph-format <f>      Format for --save-callgraph: json (default), text\n"
        << "      --no-json-syscalls          Omit direct_syscalls in saved JSON callgraph\n"
        << "  -v, --verbose                   Enable verbose Egalito logging\n"
        << "  -h, --help                      Show this help message\n";
}

void printPartitionHelp(const char* progName) {
    std::cout
        << "Usage: " << progName << " partition <binary> --func <fn> --addr <0xaddr> [options]\n\n"
        << "Compute temporal post-partition system calls (or instruction-level reachability)\n"
        << "starting from a program point (func, addr).\n\n"
        << "Partition Point (required):\n"
        << "      --func <name|0xaddr>        Function containing the partition point\n"
        << "      --addr <0xaddr>             Hex instruction address of the partition point\n"
        << "      --reachable-to <fn|0xaddr>  Check if target function is reachable from point\n\n"
        << "Root Selection (default: --entry main):\n"
        << "  -s, --entry <name|0xaddr>       Root function name or hex address (repeatable)\n"
        << "      --entry-file <path>         File with root function names/addresses (one per line)\n"
        << "      --all-entries               Use all functions across all modules as roots\n"
        << "      --module <name>             Use all functions of a single module as roots\n\n"
        << "FCG Construction:\n"
        << "      --indirect <mode>           Indirect edge model: refine (default), at, none\n"
        << "  -i, --refine                    Alias for --indirect refine\n"
        << "  -g, --direct-only               Alias for --indirect none\n"
        << "      --no-nss                    Disable glibc NSS backend resolution\n"
        << "      --dlsym-file <path>         Load extra dlsym libraries/symbols into FCG\n\n"
        << "Output:\n"
        << "  -f, --format <json|text>        Output format (default: json)\n"
        << "  -o, --output <path>             Write output to file (default: stdout)\n"
        << "      --save-callgraph <path>     Also save the constructed FCG in the same pass\n"
        << "      --callgraph-format <f>      Format for --save-callgraph: json (default), text\n"
        << "      --no-json-syscalls          Omit direct_syscalls in saved JSON callgraph\n"
        << "  -v, --verbose                   Enable verbose Egalito logging\n"
        << "  -h, --help                      Show this help message\n";
}

CliParseResult parseCli(int argc, char* argv[]) {
    CliParseResult res;
    const char* progName = (argc > 0 && argv[0] != nullptr) ? argv[0] : "syspart";

    if (argc < 2) {
        printTopLevelHelp(progName);
        res.exitCode = 2;
        return res;
    }

    std::string cmd = argv[1];
    if (cmd == "-h" || cmd == "--help") {
        printTopLevelHelp(progName);
        res.exitCode = 0;
        return res;
    }

    if (cmd == "callgraph") {
        return parseCallgraph(argc - 1, argv + 1, progName);
    }
    if (cmd == "syscalls") {
        return parseSyscalls(argc - 1, argv + 1, progName);
    }
    if (cmd == "args") {
        return parseArgs(argc - 1, argv + 1, progName);
    }
    if (cmd == "partition") {
        return parsePartition(argc - 1, argv + 1, progName);
    }

    std::cerr << "Error: unknown command '" << cmd << "'\n"
              << "Run '" << progName << " --help' for available commands.\n";
    res.exitCode = 2;
    return res;
}

} // namespace syspart_cli
