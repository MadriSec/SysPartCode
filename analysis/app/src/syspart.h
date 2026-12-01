#ifndef SYSPART
#define SYSPART

#include<map>
#include<set>
#include<tuple>
#include<bits/stdc++.h>
using namespace std;

#include "conductor/setup.h"
#include "chunk/concrete.h"
#include "ipcallgraph.h"
#include "analysis/usedef.h"
#include "syspartUtility.h"
#include "cli.h"


class Syspart
{
	public :
		struct SysNode
		{
			Function *func;
    		set<int> direct_syscalls;           //System calls directly invoked by this function
    		bitset<600> reachable_syscalls;     //All system calls reachable from this function
    		std::map<Instruction *, std::set<unsigned long>> syscallMap;
		};

	private :
		int partitionSize=0;
		set<Function*> partitionFns;
		map<IPCallGraphNode*, SysNode*> syscall_mapping;	//IPCallGraphNode to SysNode mapping (IPCallGraph)
		IPCallGraph ip_callgraph;						//Object of IPCallGraph
		vector<Function*> finiFuncs;
		std::map<int, string> system_calls;
		Program *program=NULL;
		ConductorSetup *setup;
	public :
		//Initialization and general functionalities
		void setProgram(Program *program);
		void setConductorSetup(ConductorSetup *setup);
	    Function* findFunctionByAddress(address_t addr);
	    Function* resolveFunctionSpec(const std::string& spec, Module* constrainMod = nullptr);
	    Function* resolveDlPresetFunction(const std::string& baseName);
	    Module* resolveModule(const std::string& name);
	    bool buildCallGraph(const syspart_cli::AnalysisConfig& cfg, std::vector<Function*>& resolvedRoots);
	    void writeCallGraphJson(std::ostream& out, const syspart_cli::AnalysisConfig& cfg,
	                            const std::vector<Function*>& resolvedRoots, bool includeDirectSyscalls);
	    bool saveCallGraphIfRequested(const syspart_cli::AnalysisConfig& cfg,
	                                  const std::vector<Function*>& resolvedRoots,
	                                  bool directSyscallsComputed);
	    int runCallgraph(const syspart_cli::AnalysisConfig& cfg);
	    int runSyscalls(const syspart_cli::AnalysisConfig& cfg);
	    int runArgs(const syspart_cli::AnalysisConfig& cfg);
	    int runPartition(const syspart_cli::AnalysisConfig& cfg);
		//System call related methods
		
		void populateSyscallMap();
		void populateDefaultSyscalls();
		bool populateFromHeaders();
		void findDirectSyscalls();
		void findDerived4();

		SysNode* getSysNode(Function *f);
		set<int> findSyscallsAccessible(address_t addr, Function* f);
		set<int> getSyscalls(SysNode* sysnode);
		set<int> getSyscallsofFini();
		bool findFunctionsReachable(address_t addr, Function* func, Function* targetFunc,
		                            std::unordered_set<IPCallGraphNode*>& visitedNodes,
		                            bool& allATExpanded);

		//Thread related functions
		Function* find_thread_function(Function *f, address_t addr, address_t &thread_start_func);
		Function* findRegDef(UDState* state, int reg, address_t &thread_start_func);
		set<Function*> getThreadStartFunction();
};
#endif
