#ifndef IPCALLGRAPH_ANALYSIS
#define IPCALLGRAPH_ANALYSIS

#include <unordered_set>
#include <unordered_map>
#include <vector>
#include <memory>
#include <algorithm>
#include <iostream>
#include <deque>

#include "instr/linked-x86_64.h"
#include "conductor/setup.h"
#include "chunk/concrete.h"
#include "analysis/usedef.h"
#include "analysis/dataflow.h"
#include "nss.h"

class IPCallGraphNode;

struct VectorHash	//A functor which is a callable object (type)
{
	size_t operator()(const std::vector<IPCallGraphNode*>& v) const
	{
		size_t h = 0;
		for(auto* ptr : v)
		{
			h ^= std::hash<IPCallGraphNode*>()(ptr) + 0x9e3779b9 + (h << 6) + (h >> 2); //Hash combine from boost
		}
	        return h;
	}
};

struct VectorEqual    //A functor which is a callable object (type)
{
	bool operator()(const std::vector<IPCallGraphNode*>& a, const std::vector<IPCallGraphNode*>& b) const
	{
		return a == b;
	}
};

class ChildListManager {

	public:
		using ChildListPtr = std::shared_ptr<const std::vector<IPCallGraphNode*>>;

		ChildListPtr getOrCreate(const std::vector<IPCallGraphNode*>& vec)
		{
			auto it = cache.find(vec);

			if(it != cache.end())
			{
				return it->second;
			}
			else
			{
				auto sharedp = std::make_shared<const std::vector<IPCallGraphNode*>>(vec);	//Creates a shared pointer that points to vec
				cache[*sharedp] = sharedp;	//*sharedp dereferences the shared pointer and gives the vector (vec)
				return sharedp;
			}
		}

		ChildListPtr addChild(const ChildListPtr& oldList, IPCallGraphNode* child)
		{
			std::vector<IPCallGraphNode*> newVec(*oldList);
			newVec.push_back(child);
			return getOrCreate(newVec);
		}

	 private:
                std::unordered_map<std::vector<IPCallGraphNode*>, ChildListPtr, VectorHash, VectorEqual> cache;

};

class IPCallGraphNode
{

	public:
		using ChildListPtr = std::shared_ptr<const std::vector<IPCallGraphNode*>>;
	
	private:

	Function* func;
	ChildListManager& listManager;
	map<address_t,IPCallGraphNode*> parent;
	map<address_t, ChildListPtr> direct_children; //Functions which are directly called along with the instruction address where it is called
	map<address_t, ChildListPtr> indirect_children; //Functions which are indirectly called along with the instruction address where it is called
	set<address_t> indirectCalls; //Instruction with an indirect call
	map<address_t, bool> icallResolved;
	map<tuple<address_t, IPCallGraphNode*>, bool> parentType;
	std::set<Function*> atreturns;
	const std::vector<std::pair<address_t, IPCallGraphNode*>>* sharedUnresolvedCallSites = nullptr;
	const std::set<IPCallGraphNode*>* sharedUnresolvedCallers = nullptr;
	public :

		IPCallGraphNode(Function* f, ChildListManager& mgr) : func(f), listManager(mgr) {}
		void insertCallTarget(address_t iaddr, bool isDirect, IPCallGraphNode* t);
		void insertSharedIndirectTargetList(address_t iaddr, const ChildListPtr& sharedList);
		void replaceSharedIndirectTargetList(address_t iaddr, const ChildListPtr& oldShared, const ChildListPtr& newShared);

		void setAllATParentHub(
			const std::vector<std::pair<address_t, IPCallGraphNode*>>* sites,
			const std::set<IPCallGraphNode*>* callers)
		{
			sharedUnresolvedCallSites = sites;
			sharedUnresolvedCallers = callers;
		}

		bool isIcallResolved(address_t addr)
		{
			return icallResolved[addr];
		}
		void setIcallResolved(address_t addr, bool value)
		{
			icallResolved[addr] = value;
		}
		void addIndirectSource(address_t addr)
		{
			indirectCalls.insert(addr);
		}
		
		Function* getFunction();
		
		void insertParent(address_t,IPCallGraphNode* p, bool type);

		map<tuple<address_t, IPCallGraphNode*>, bool> getParentWithType()
		{
			return parentType;
		}

		map<address_t,IPCallGraphNode*> getParentCallSites()
		{
			if(sharedUnresolvedCallSites == nullptr)
			{
				return parent;
			}
			map<address_t, IPCallGraphNode*> res = parent;
			for(const auto& site : *sharedUnresolvedCallSites)
			{
				res.emplace(site.first, site.second);
			}
			return res;
		}
		set<IPCallGraphNode*> getAllCallTargets(); //Get all functions called

		const set<address_t>& getIndirectCallSitesRef() const
		{
			return indirectCalls;
		}

		map<address_t, ChildListPtr> getDirectChildren() {
			return direct_children;
		}

		map<address_t, ChildListPtr> getIndirectChildren(){
			return indirect_children;
		}

		const map<address_t, ChildListPtr>& getDirectChildrenRef() const {
			return direct_children;
		}

		const map<address_t, ChildListPtr>& getIndirectChildrenRef() const {
			return indirect_children;
		}

		void addATReturn(Function* atfunc)
        	{
                	atreturns.insert(atfunc);
        	}

        	set<Function*> getATReturn()
        	{
                	return atreturns;
        	}

};

class IPCallGraph
{
	private:

	bool icanalysisFlag = false;
	Program* program = NULL;
	vector<Function*> initFuncs;
	vector<Function*> finiFuncs;

	NSSFuncsPass nss;

	vector<Module*> modulesWithSymbols;
	map<Module*, map<DataSection*, bool>> isModuleVisited;
	map<Module*, map<DataSection*, set<Function*>>> ATInData;
	void addIndirectSource(address_t addr, Function* func);
	void parseData(Module* module, Instruction* instr, Function* f, DataSection *ds, address_t targetAddress, set<address_t> *visited);
	void parseDataWithNoSymbols(Module* module, address_t instrAddr, Function* f, DataSection *ds);
	void findData();
	void findDirectEdges(Function* f);
	void findATList(Function* f);
	bool searchDownDef(UDState* state, int reg1, Function* atfunc);
	bool handleArgumentFnPtr(int reg, Function* f, Instruction* instr, Function* atfunc);
	void checkForSymbols();
	void generateIndirectEdges(IPCallGraphNode* n);
	struct DataSectionIndex {
		struct GlobalRange {
			address_t start;
			address_t end;
			address_t maxEnd;
			size_t origIdx;
		};
		std::vector<GlobalRange> globals;
		std::vector<std::pair<address_t, DataVariable*>> dataVars;
	};
	struct DataParseKey {
		DataSection* ds;
		address_t start;
		address_t end;
		bool isGlobal;
		bool operator==(const DataParseKey& o) const {
			return ds == o.ds && start == o.start && end == o.end && isGlobal == o.isGlobal;
		}
	};
	struct DataParseKeyHash {
		size_t operator()(const DataParseKey& k) const {
			size_t h = std::hash<DataSection*>()(k.ds);
			h ^= std::hash<address_t>()(k.start) + 0x9e3779b9 + (h << 6) + (h >> 2);
			h ^= std::hash<address_t>()(k.end) + 0x9e3779b9 + (h << 6) + (h >> 2);
			h ^= std::hash<bool>()(k.isGlobal) + 0x9e3779b9 + (h << 6) + (h >> 2);
			return h;
		}
	};
	std::unordered_map<DataSection*, DataSectionIndex> dsIndexCache;
	std::unordered_map<DataParseKey, std::vector<Function*>, DataParseKeyHash> parsedDataATCache;
	const DataSectionIndex& getOrBuildDataSectionIndex(DataSection* ds);
	void collectDataATFuncs(DataSection* ds, address_t targetAddress, set<address_t>* visited, std::vector<Function*>& outFuncs);
	std::deque<Function*> functionRoots;
	std::unordered_set<Function*> functionRootSet;
	std::set<Function *> visited_direct;
	std::set<Function *> visited_AT;
	std::set<tuple<Instruction*,int>> visited_states;
	std::set<Function *> globalATList;
	DataFlow df;
	std::map<std::tuple<int, Function*, Instruction*>, bool> handle_arg_cache;
	ChildListManager listManager;
	set<IPCallGraphNode*> allAT;
	IPCallGraphNode::ChildListPtr allATListPtr;
	std::vector<std::pair<address_t, IPCallGraphNode*>> unresolvedIndirectCallSites;
	std::set<IPCallGraphNode*> unresolvedIndirectCallers;
	public:
	map<Function*, IPCallGraphNode*> nodeMap;
	void addFunctionRoot(Function* func);
	void addATFunction(address_t addr, Function* from, Function* ATfunc);

	IPCallGraph(Program* program)
	{
		this->program = program;

	}

	IPCallGraph()
	{

	}
	
	IPCallGraphNode* getNode(Function* f)
	{
		auto f_iter = nodeMap.find(f);
		if(f_iter == nodeMap.end())
		{
			auto tofind = f->getName();
			auto tofind_mod = (Module*)f->getParent()->getParent();
			for(auto n : nodeMap)
			{
				auto cur_f = n.first;
				auto cur_mod = (Module*)cur_f->getParent()->getParent();
				if(cur_f->getName() == tofind && cur_mod == tofind_mod)
					return n.second; 
			}
			return NULL;
		}
		return f_iter->second;
	}
	void setRoot(Function* func);
	const vector<Function*>& getInitFuncs() const;
	const vector<Function*>& getFiniFuncs() const;

	void setProgram(Program* program)
	{
		this->program = program;
	}
	void setIcanalysis(bool flag) //icanalysisFlag = true, if you want to include indirect call target analysis
	{
		this->icanalysisFlag = flag;
	}
	void addEdge(address_t addr, Function* start, Function* end, bool isDirect);
	void generate();		
	void generateDirectCallGraph();
	void printCallGraphWithCallsites(std::ostream& out = std::cout);
	bool forwardDataFlow(Function* f, Instruction* instr, Function* atfunc);

	Function* getNSSFunctionByName(string name);
	const std::set<Function *>& getGlobalATList() const
	{
		return globalATList;
	}
	const std::set<IPCallGraphNode*>& getAllATNodes() const
	{
		return allAT;
	}
	const IPCallGraphNode::ChildListPtr& getAllATListPtr() const
	{
		return allATListPtr;
	}
	void addtoGlobalATList(Function* func)
	{
		globalATList.insert(func);
	}
	void expandGlobalATList(const std::vector<Function*>& extraATFuncs);
	void resolveNss(ConductorSetup* setup);
	void addNssEdges();
	Instruction* findInstructionInFunction(Function* func, address_t addr);
	bool handleReturnInstruction(UDState* state, int reg1, Function* atfunc);
	bool handleIcallOrIjump(UDState* state, int reg1, Function* atfunc);
	bool handleDirectCall(UDState* state, ControlFlowInstruction* cfi, int reg1, Function* atfunc);
	bool handleDataLinked(UDState* state, int reg1, Function* atfunc);
	bool handleRegisterDefinition(UDState* state, int reg1, Function* atfunc, bool& out_result);
	bool handleMemoryDefinition(UDState* state, int reg1, Function* atfunc);
};

#endif

