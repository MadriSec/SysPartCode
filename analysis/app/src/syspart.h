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
    		set<int> derived_syscalls;
    		set<int> all_syscalls;
    		int color;
    		std::map<SysNode*,bitset<600>> syscall_info;   //All system calls from the function <Node,bitset>, where node is one among the children
    		std::map<Instruction *, std::set<unsigned long>> syscallMap;
		};

	private :
		int partitionSize=0;
		set<Function*> partitionFns;
		map<IPCallGraphNode*, SysNode*> syscall_mapping;	//IPCallGraphNode to SysNode mapping (IPCallGraph)
		map<int, vector<SysNode*>> who_invokes_syscalls;
		IPCallGraph ip_callgraph;						//Object of IPCallGraph
		Function *start_func=NULL;
		string startFuncFile;
		vector<Function*> finiFuncs;
		vector<Function*> initFuncs;
		std::map<int, string> system_calls;
		Program *program=NULL;
		ConductorSetup *setup;
		vector<IPCallGraphNode*> stack_of_nodes_visited_nodes;
	public :
		//Initialization and general functionalities
		void setStartFunc(Function *func);
		void setStartFuncFile(string file);
		void setProgram(Program *program);
		void setConductorSetup(ConductorSetup *setup);
	    Function* findFunctionByName(string fname);
	    Function* findFunctionByAddress(address_t addr);
	    Function* resolveFunctionSpec(const std::string& spec);
	    Function* resolveDlPresetFunction(const std::string& baseName);
	    Module* resolveModule(const std::string& name);
	    bool buildCallGraph(const syspart_cli::AnalysisConfig& cfg, std::vector<Function*>& resolvedRoots);
	    void writeCallGraphJson(std::ostream& out, const syspart_cli::AnalysisConfig& cfg,
	                            const std::vector<Function*>& resolvedRoots, bool includeDirectSyscalls);
	    bool saveCallGraphIfRequested(const syspart_cli::AnalysisConfig& cfg,
	                                  const std::vector<Function*>& resolvedRoots,
	                                  bool directSyscallsComputed);
	    int runCallgraph(std::ostream& out, const syspart_cli::AnalysisConfig& cfg);
	    int runSyscalls(std::ostream& out, const syspart_cli::AnalysisConfig& cfg);
	    int runArgs(std::ostream& out, const syspart_cli::AnalysisConfig& cfg);
	    int runPartition(std::ostream& out, const syspart_cli::AnalysisConfig& cfg);
		void getCallPath(IPCallGraphNode* n, int depth, set<IPCallGraphNode*> *visited, set<Function*> atlist);
		void printAllFunctions();
		void ifPathExists(string start,string end, bool icanalysisFlag);
		//System call related methods
		
		void populateSyscallMap();
		void populateDefaultSyscalls();
		bool populateFromHeaders();
		void findDirectSyscalls();
		void findDirectSyscallsOfModule(Module* m);
		void findCallGraphOfModule(Module* m);		
		void findDerivedSyscalls(Function *func);
		void findDerived4();

		void getSyscallInfo(Function *func);
		SysNode* getSysNode(Function *f);
		set<int> findSyscallsAccessible(address_t addr, Function* f);
		set<int> getSyscalls(SysNode* sysnode);
		set<int> getSyscallsofFini();
		set<int> getSyscallsofInit();
		bool findFunctionsReachable(address_t addr, Function* func, string end);

		//Thread related functions
		Function* find_thread_function(Function *f, address_t addr, address_t &thread_start_func);
		Function* findRegDef(UDState* state, int reg, address_t &thread_start_func);
		set<Function*> getThreadStartFunction();
		bool ifForkInvoked();

		//Methods that implement experimental analysis
		void run5(bool direct, bool icanalysisFlag);

		void run6(bool direct, bool icanalysisFlag);
		
		void run7(bool direct, bool icanalysisFlag, string fname);
		void run8(bool direct, bool icanalysisFlag, vector<string> funcs);
		void run9(bool direct, bool icanalysisFlag);
		void run12(bool direct, bool icanalysisFlag);
		void getPartitionSize(bool direct, bool icanalysisFlag, string fname);
		void printAICT(bool icanalysisFlag);	//Average Indirect Call Target
		void getSyscallsFromDlsym(bool direct, bool icanalysisFlag, string file_name);
		int getNoReturnFnCount();
		void printDirectSyscalls();
		void printDisass(string fname);
};
#endif
